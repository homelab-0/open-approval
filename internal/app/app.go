// Package app wires open-approval together: the serve, migrate and token
// commands, and HTTP listeners.
package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/homelab-0/open-approval/internal/announce"
	"github.com/homelab-0/open-approval/internal/api"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/channel/discord"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/inbox"
	"github.com/homelab-0/open-approval/internal/leader"
	"github.com/homelab-0/open-approval/internal/linking"
	"github.com/homelab-0/open-approval/internal/logging"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/press"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/workload"
)

// Options are what Start needs from its environment.
type Options struct {
	Getenv func(string) string
	Clock  clock.Clock
	Logs   io.Writer
	// Stdout receives the Audit Trail's copy when OA_AUDIT_STDOUT is set.
	Stdout io.Writer
	// Channels, when set, are used in place of those configured, as tests
	// use a fake one.
	Channels []channel.Channel
}

// Server is a running open-approval service.
type Server struct {
	sessions  *approval.SessionAuthority
	identity  *workload.SPIFFE
	log       *slog.Logger
	pool      *pgxpool.Pool
	servers   []*http.Server
	listeners map[string]net.Listener
	// jobs run in the background until stopJobs.
	jobs     sync.WaitGroup
	stopJobs context.CancelFunc
}

// Start loads configuration and Policy, migrates the database when
// configured to, and starts the configured listeners.
func Start(ctx context.Context, opts Options) (*Server, error) {
	if opts.Clock == nil {
		opts.Clock = clock.Real{}
	}
	cfg, err := config.Load(opts.Getenv)
	if err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	log := logging.New(opts.Logs, cfg.LogLevel)

	// Policy is validated before anything touches the database.
	load := policy.Load
	if cfg.PolicyDispatch {
		load = policy.LoadDispatch
	}
	initial, err := load(cfg.PolicyDir, cfg.OIDC.Issuer)
	if err != nil {
		log.Error("policy rejected", "error", err.Error())
		return nil, fmt.Errorf("policy: %w", err)
	}
	log.Info("policy loaded", "count", initial.Len())
	if cfg.AutoMigrate {
		if err := store.Migrate(ctx, cfg.Database.MigrationURL(), cfg.Database.URL); err != nil {
			return nil, err
		}
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.Database.URL)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	poolCfg.ConnConfig.RuntimeParams["open_approval.api_version"] = "2"
	poolCfg.ConnConfig.RuntimeParams["open_approval.delegations"] = "1"
	poolCfg.ConnConfig.RuntimeParams["open_approval.interactive"] = "1"
	poolCfg.ConnConfig.RuntimeParams["open_approval.shared"] = "1"
	poolCfg.ConnConfig.RuntimeParams["open_approval.authorization_contract"] = "1"
	if cfg.PolicyDispatch {
		poolCfg.ConnConfig.RuntimeParams["open_approval.authorization_contract"] = "2"
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	switch unprotected, err := store.AuditTrailUnprotected(ctx, pool); {
	case err != nil:
		log.Warn("could not check the service's privileges on the audit trail", "error", err.Error())
	case unprotected:
		log.Warn("the service's database role can change the audit trail; audit verify still detects tampering, " +
			"but set OA_MIGRATION_DATABASE_URL to a separate owner role so the service can only append to it")
	}
	s := &Server{log: log, pool: pool, listeners: map[string]net.Listener{}}
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	supported, err := db.New(pool).AuthorizationContractSupported(ctx)
	if err != nil {
		return nil, fmt.Errorf("check authorization contract: %w", err)
	}
	if !supported {
		return nil, fmt.Errorf("database requires a newer authorization contract")
	}
	if cfg.PolicyDispatch {
		var fenced bool
		if err := pool.QueryRow(ctx, `SELECT row_security_active('runtime_sets') AND row_security_active('authorizations')
 AND row_security_active('sessions') AND row_security_active('idempotency_keys')
 AND NOT has_table_privilege(current_user,'authorization_minimum','INSERT')
 AND NOT has_table_privilege(current_user,'runtime_controls','INSERT')`).Scan(&fenced); err != nil {
			return nil, err
		}
		if !fenced {
			return nil, fmt.Errorf("policy dispatch requires a separate restricted service login")
		}
	}

	jobs, stopJobs := context.WithCancel(context.WithoutCancel(ctx))
	s.stopJobs = stopJobs
	if cfg.Workload != nil {
		s.identity, err = openIdentity(jobs, cfg.Workload)
		if err != nil {
			return nil, fmt.Errorf("workload identity: %w", err)
		}

		if cfg.Workload.SessionID != "" {
			s.sessions, err = approval.NewSessionAuthority(s.identity, cfg.Workload.SessionID, cfg.Workload.SessionURL)
			if err != nil {
				return nil, fmt.Errorf("session authority: %w", err)
			}
		}
	}
	svc := approval.New(pool, opts.Clock, approval.Options{ProtectedOperations: cfg.PolicyDispatch, Sessions: s.sessions, MaxPendingPerRuntime: cfg.MaxPendingPerRuntime, ClaimWindow: cfg.ClaimWindow})
	policies, err := policy.NewLive(ctx, initial, policy.LiveOptions{
		PolicyDispatch: cfg.PolicyDispatch,
		ClientID:       cfg.OIDC.ClientID, SessionIdle: cfg.Sessions.IdleTimeout,
		Dir: cfg.PolicyDir, DeploymentIssuer: cfg.OIDC.Issuer, Pool: pool, Clock: opts.Clock, Log: log,
		Loaded: func(ctx context.Context, t *policy.Tenant) error {
			if err := svc.Recheck(ctx, t); err != nil {
				return fmt.Errorf("re-checking pending requests failed: %w", err)
			}
			return nil
		},
	})
	if err != nil {
		return nil, fmt.Errorf("policy versions: %w", err)
	}
	s.jobs.Go(func() { policies.Run(jobs, cfg.PolicyReloadInterval) })
	s.jobs.Go(func() {
		every(jobs, cfg.SweepInterval, func() {
			if err := svc.Sweep(jobs, policies.Current()); err != nil && jobs.Err() == nil {
				log.Error("expiry sweep failed", "error", err.Error())
			}
		})
	})
	// Anchors are logged whatever OA_LOG_LEVEL hides: audit verify --anchors
	// needs every one. Every replica anchors; a repeated anchor is harmless.
	anchorLog := logging.New(opts.Logs, min(cfg.LogLevel, slog.LevelInfo))
	copying := cfg.Audit.Stdout && opts.Stdout != nil
	s.jobs.Go(func() {
		every(jobs, cfg.Audit.AnchorInterval, func() {
			if err := audit.LogAnchors(jobs, db.New(pool), anchorLog); err != nil && jobs.Err() == nil {
				anchorLog.Error("audit anchor failed", "error", err.Error())
			}
		})
	})
	s.jobs.Go(func() {
		every(jobs, cfg.Audit.RetentionInterval, func() {
			if _, err := audit.Prune(jobs, pool, opts.Clock.Now(), cfg.Audit.Retention, copying); err != nil && jobs.Err() == nil {
				log.Error("audit retention prune failed", "error", err.Error())
			}
			if _, err := svc.Prune(jobs); err != nil && jobs.Err() == nil {
				log.Error("request retention prune failed", "error", err.Error())
			}
		})
	})
	chans := channels(cfg.Discord, opts.Channels, log)
	if len(chans) > 0 {
		announcer := announce.New(announce.Deps{
			Pool: pool, Clock: opts.Clock, Policies: policies, Approvals: svc,
			Channels: chans, PublicURL: cfg.PublicURL, Log: log,
		})
		s.jobs.Go(func() { announcer.Run(jobs, announcePoll) })
		presses := press.New(press.Deps{Pool: pool, Clock: opts.Clock, Policies: policies, Approvals: svc, Channels: chans, PublicURL: cfg.PublicURL, Log: log})
		for _, ch := range chans {
			s.jobs.Go(func() {
				leader.Run(jobs, pool, "open_approval.channel:"+ch.Name(), leaderRetry, log, func(ctx context.Context) {
					log.Info("running the channel", "channel", ch.Name())
					runChannel(ctx, ch, presses.Handle, log)
				})
			})
		}
	}
	if copying {
		s.jobs.Go(func() { audit.CopyToStdout(jobs, pool, opts.Stdout, auditStdoutPoll, log) })
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := httpx.NewMetrics(reg)
	httpx.RegisterEvidence(reg, pool, opts.Clock, copying)

	apiDeps := api.Deps{
		CredentialOperations: cfg.PolicyDispatch,
		Service:              svc, Policies: policies, Pool: pool,
		Clock: opts.Clock, PublicURL: cfg.PublicURL, Log: log,
	}
	apiHandler, err := api.NewHandler(apiDeps)
	if err != nil {
		return nil, err
	}

	inboxHandler, err := inbox.NewHandler(inbox.Deps{
		AuditStdout: copying,
		Policies:    policies, Service: svc, Pool: pool, Clock: opts.Clock,
		PublicURL: cfg.PublicURL, OIDC: cfg.OIDC, Sessions: cfg.Sessions, Log: log,
		Channels: chans, Linking: linking.New(pool, opts.Clock, cfg.PublicURL, map[string]bool{discord.Name: cfg.Discord.RequireMFA}),
	})
	if err != nil {
		return nil, err
	}

	ops := operations(promhttp.HandlerFor(reg, promhttp.HandlerOpts{}), pool, policies)
	listeners := []listener{
		{name: "inbox", addr: cfg.InboxAddr, h: httpx.Wrap(inboxHandler, "inbox", log, metrics)},
		{name: "api", addr: cfg.APIAddr, h: httpx.Wrap(apiHandler, "api", log, metrics)},
		{name: "metrics", addr: cfg.MetricsAddr, h: ops},
	}
	if cfg.Workload != nil {
		workloadProbes(ops, func(context.Context) bool { return s.identity.Ready() }, func(ctx context.Context) bool {
			if !s.identity.Ready() {
				return false
			}
			for _, peer := range cfg.Workload.Peers {
				i, ok := policies.Current().IntegrationByGate(peer)
				if ok && svc.WorkloadReady(ctx, i, nil) {
					return true
				}
			}
			return false
		})
		listeners = append(listeners, listener{name: "workload", addr: cfg.Workload.Addr,
			h: httpx.Wrap(api.ProtectedHandler(apiDeps, s.identity, cfg.Workload.ID), "workload", log, metrics), tlsConfig: s.identity.ServerTLS()})
	}
	// Long-polls wait up to 50 s.
	s.listeners, s.servers, err = listen(log, 75*time.Second, listeners)
	if err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

// InboxAddr is the inbox listener's address.
func (s *Server) InboxAddr() string { return s.listeners["inbox"].Addr().String() }

// APIAddr is the Integration API listener's address.
func (s *Server) APIAddr() string { return s.listeners["api"].Addr().String() }

// WorkloadAddr returns the optional protected listener's address.
func (s *Server) WorkloadAddr() string {
	if l := s.listeners["workload"]; l != nil {
		return l.Addr().String()
	}
	return ""
}

// MetricsAddr is the metrics listener's address.
func (s *Server) MetricsAddr() string { return s.listeners["metrics"].Addr().String() }

// Shutdown stops the listeners gracefully, then closes the database pool. If
// requests are still running when ctx ends, their connections are closed,
// which cancels their contexts and so returns their database connections
// before the pool closes.
func (s *Server) Shutdown(ctx context.Context) error {
	err := shutdown(ctx, s.servers)
	s.stopBackground()
	s.pool.Close()
	return err
}

func (s *Server) close() {
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.stopBackground()
	s.pool.Close()
}

// stopBackground stops the background jobs and waits for them.
func (s *Server) stopBackground() {
	if s.stopJobs != nil {
		s.stopJobs()
	}
	if s.sessions != nil {
		s.sessions.Close()
	}
	if s.identity != nil {
		s.identity.Close()
	}
	s.jobs.Wait()
}

// every runs job now, so a replica restarted more often than the interval
// still runs it, and then every interval until ctx ends.
func every(ctx context.Context, interval time.Duration, job func()) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		job()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// announcePoll is how often the Channels' messages are queued and sent.
const announcePoll = 250 * time.Millisecond

// auditStdoutPoll is how often the Audit Trail's stdout copy looks for new
// events.
const auditStdoutPoll = 250 * time.Millisecond

// leaderRetry is how often a replica tries to take over running a Channel,
// and checks it still holds it.
const leaderRetry = 2 * time.Second

// channelRetry is how long to wait before running a Channel again after it
// stopped with an error.
const channelRetry = 5 * time.Second

// runChannel runs the Channel, passing its presses to handle, until ctx
// ends, starting it again whenever it stops early.
func runChannel(ctx context.Context, ch channel.Channel, handle func(context.Context, channel.Press), log *slog.Logger) {
	for ctx.Err() == nil {
		if err := ch.Run(ctx, handle); err != nil && ctx.Err() == nil {
			log.Error("channel stopped", "channel", ch.Name(), "error", err.Error())
		}
		select {
		case <-ctx.Done():
		case <-time.After(channelRetry):
		}
	}
}

// channels are the Channels the deployment offers: those given, as in
// tests, or else those whose keys are configured.
func channels(d config.Discord, given []channel.Channel, log *slog.Logger) []channel.Channel {
	if given != nil {
		return given
	}
	var out []channel.Channel
	if d.Enabled() {
		out = append(out, discord.New(discord.Config{ClientID: d.ClientID, ClientSecret: d.ClientSecret, BotToken: d.BotToken, Log: log}))
	}
	return out
}
