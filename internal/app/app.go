// Package app wires open-approval together: the serve, migrate and token
// commands, and the three listeners (inbox, Integration API, metrics).
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/homelab-0/open-approval/internal/api"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/logging"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store"
)

// Options are what Start needs from its environment.
type Options struct {
	Getenv func(string) string
	Clock  clock.Clock
	Logs   io.Writer
}

// Server is a running open-approval service.
type Server struct {
	log       *slog.Logger
	pool      *pgxpool.Pool
	servers   []*http.Server
	listeners map[string]net.Listener
}

// Start loads configuration and Policy, migrates the database when
// configured to, and starts the three listeners.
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
	policies, err := policy.Load(cfg.PolicyDir)
	if err != nil {
		log.Error("policy rejected", "error", err.Error())
		return nil, fmt.Errorf("policy: %w", err)
	}
	log.Info("policy loaded", "count", policies.Len())
	if cfg.AutoMigrate {
		if err := store.Migrate(ctx, cfg.Database.MigrationURL(), cfg.Database.URL); err != nil {
			return nil, err
		}
	}

	pool, err := pgxpool.New(ctx, cfg.Database.URL)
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

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := httpx.NewMetrics(reg)

	svc := approval.New(pool, opts.Clock, approval.Options{MaxPendingPerRuntime: cfg.MaxPendingPerRuntime})
	apiHandler, err := api.NewHandler(api.Deps{
		Service: svc, Policies: policies, Pool: pool,
		Clock: opts.Clock, PublicURL: cfg.PublicURL, Log: log,
	})
	if err != nil {
		return nil, err
	}

	handlers := []struct {
		name, addr string
		h          http.Handler
	}{
		{"inbox", cfg.InboxAddr, httpx.Wrap(inboxHandler(), "inbox", log, metrics)},
		{"api", cfg.APIAddr, httpx.Wrap(apiHandler, "api", log, metrics)},
		{"metrics", cfg.MetricsAddr, promhttp.HandlerFor(reg, promhttp.HandlerOpts{})},
	}
	for _, h := range handlers {
		ln, err := net.Listen("tcp", h.addr)
		if err != nil {
			return nil, fmt.Errorf("listen %s on %s: %w", h.name, h.addr, err)
		}
		s.listeners[h.name] = ln
		srv := &http.Server{
			Handler:           h.h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			// Long-polls wait up to 50 s.
			WriteTimeout: 75 * time.Second,
			IdleTimeout:  120 * time.Second,
			ErrorLog:     slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
		s.servers = append(s.servers, srv)
		go func(name string) {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("listener stopped", "listener", name, "error", err.Error())
			}
		}(h.name)
		log.Info("listening", "listener", h.name, "addr", ln.Addr().String())
	}
	ok = true
	return s, nil
}

// InboxAddr is the inbox listener's address.
func (s *Server) InboxAddr() string { return s.listeners["inbox"].Addr().String() }

// APIAddr is the Integration API listener's address.
func (s *Server) APIAddr() string { return s.listeners["api"].Addr().String() }

// MetricsAddr is the metrics listener's address.
func (s *Server) MetricsAddr() string { return s.listeners["metrics"].Addr().String() }

// Shutdown stops the listeners gracefully, then closes the database pool. If
// requests are still running when ctx ends, their connections are closed,
// which cancels their contexts and so returns their database connections
// before the pool closes.
func (s *Server) Shutdown(ctx context.Context) error {
	var errs []error
	for _, srv := range s.servers {
		if err := srv.Shutdown(ctx); err != nil {
			errs = append(errs, err, srv.Close())
		}
	}
	s.pool.Close()
	return errors.Join(errs...)
}

func (s *Server) close() {
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.pool.Close()
}

// inboxHandler is a placeholder until the inbox arrives.
func inboxHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		httpx.RecordRoute(r)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "open-approval\n")
	})
	return mux
}
