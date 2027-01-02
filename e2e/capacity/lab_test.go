//go:build capacity

package capacity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moby/moby/api/types/container"
	tc "github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/homelab-0/open-approval/internal/api"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	"github.com/homelab-0/open-approval/internal/token"
	"github.com/homelab-0/open-approval/internal/workload"
	sa "github.com/homelab-0/open-approval/sessionauthority"
	"github.com/homelab-0/open-approval/shared"
)

const (
	uri           = "spiffe://example.org/"
	gateID        = uri + "gate"
	serviceID     = uri + "service"
	gateway       = uri + "connector"
	authority     = uri + "authority"
	issuer        = "https://issuer.example.org"
	databaseImage = "docker.io/library/postgres@sha256:cc4e2396139bef278ab10859a6c70354cdf388d845381a01ca0aadce12f104c0"
)

var realClock = clock.Real{}
var logger = slog.New(slog.DiscardHandler)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Each run owns its database server, including the WAL counters. No DSN
// or caller-supplied service endpoints are accepted.
func database(t *testing.T) (*pgxpool.Pool, *pgx.Conn) {
	ctx := t.Context()
	pg, err := postgres.Run(ctx, databaseImage, postgres.WithUsername("postgres"), postgres.WithDatabase("postgres"), postgres.WithPassword(uuid.NewString()),
		tc.WithCmd("postgres", "-c", "fsync=on", "-c", "synchronous_commit=on"),
		tc.WithHostConfigModifier(func(h *container.HostConfig) { h.Memory = 1 << 30; h.NanoCPUs = 2e9 }),
		tc.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(time.Minute)))
	check(t, err)
	t.Cleanup(func() { check(t, tc.TerminateContainer(pg)) })
	dsn, err := pg.ConnectionString(ctx, "sslmode=disable")
	check(t, err)
	owner, err := pgx.Connect(ctx, dsn)
	check(t, err)
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	pass := uuid.NewString()
	_, err = owner.Exec(ctx, "CREATE ROLE worker LOGIN PASSWORD '"+pass+"'")
	check(t, err)
	u, err := url.Parse(dsn)
	check(t, err)
	u.User = url.UserPassword("worker", pass)
	check(t, store.Migrate(ctx, dsn, u.String()))
	cfg, err := pgxpool.ParseConfig(u.String())
	check(t, err)
	cfg.MaxConns = 16
	for k, v := range map[string]string{"api_version": "2", "delegations": "1", "interactive": "1", "shared": "1"} {
		cfg.ConnConfig.RuntimeParams["open_approval."+k] = v
	}
	if !baseline {
		cfg.ConnConfig.RuntimeParams["open_approval.authorization_contract"] = "2"
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	check(t, err)
	t.Cleanup(pool.Close)
	return pool, owner
}

type person struct {
	session sa.Session
	client  *shared.Client
	intent  sa.Intent
}

type lab struct {
	hold                 atomic.Pointer[claimBarrier]
	admitted             sync.Map
	db                   *pgxpool.Pool
	owner                *pgx.Conn
	live                 *policy.Live
	tenant               *policy.Tenant
	svc                  *approval.Service
	provider             journal
	secrets              map[string]string
	endpoints            map[string]string
	dedicated, connector *http.Client
	actors               map[string]*person
	attempts             sync.Map
	admin                []byte
	delay                atomic.Int64
	offline              atomic.Bool
}

func serve(t *testing.T, v workload.Verifier, h http.Handler) string {
	srv := httptest.NewUnstartedServer(h)
	srv.Listener = tls.NewListener(srv.Listener, v.ServerTLS())
	srv.Start()
	t.Cleanup(srv.Close)
	return "https://" + srv.Listener.Addr().String()
}

func clientFor(t *testing.T, v *workload.SPIFFE) *http.Client {
	cfg, err := v.ClientTLS(gateID)
	check(t, err)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 12 * time.Second}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for until := time.Now().Add(10 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (l *lab) lookup(ctx context.Context, session, attempt uuid.UUID) (sa.Status, error) {
	if l.offline.Load() {
		return sa.Status{}, sa.ErrUnavailable
	}
	if d := time.Duration(l.delay.Load()); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return sa.Status{}, ctx.Err()
		}
	}
	for _, a := range l.actors {
		if a.session.ID != session {
			continue
		}
		if attempt == uuid.Nil {
			return sa.Status{Session: a.session}, nil
		}
		if item, ok := l.attempts.Load(attempt); ok {
			return sa.Status{Session: a.session, Attempt: item.(sa.Attempt)}, nil
		}
	}
	return sa.Status{}, shared.ErrRefused
}

func start(t *testing.T, mixed bool) *lab {
	t.Helper()
	ctx := t.Context()
	l := &lab{secrets: map[string]string{}, actors: map[string]*person{}, endpoints: map[string]string{}}
	l.db, l.owner = database(t)
	for _, key := range []string{"gate", "other", "robot", "assistant", "remote", "provider"} {
		l.secrets[key] = uuid.NewString()
	}
	ca := spiffetest.NewCA(t)
	socket := func(id string) string {
		cert := ca.Issue(t, id, time.Now().Add(time.Hour))
		agent := spiffetest.Start(t, cert)
		return agent.Endpoint
	}
	identity := func(id string, peers ...string) *workload.SPIFFE {
		v, err := workload.NewSPIFFE(ctx, workload.Config{Socket: socket(id), ID: id, Peers: peers}, realClock)
		check(t, err)
		t.Cleanup(v.Close)
		waitFor(t, "SPIFFE identity", v.Ready)
		return v
	}
	server, err := sa.New(ctx, socket(authority), authority, serviceID, l.lookup)
	check(t, err)
	t.Cleanup(server.Close)
	waitFor(t, "Session Authority", server.Ready)
	srv := httptest.NewUnstartedServer(server)
	srv.Listener = tls.NewListener(srv.Listener, server.ServerTLS())
	srv.Start()
	t.Cleanup(srv.Close)
	service := identity(serviceID, gateID)
	verifier, err := approval.NewSessionAuthority(service, authority, "https://"+srv.Listener.Addr().String())
	check(t, err)
	t.Cleanup(verifier.Close)
	peers := []string{uri + "desk", uri + "sam", uri + "pat", gateway}
	gateIdentity := identity(gateID, peers...)
	l.dedicated = clientFor(t, identity(uri+"desk", gateID))
	l.connector = clientFor(t, identity(gateway, gateID))
	l.loadPolicy(t, mixed)
	options := approval.Options{Sessions: verifier, MaxPendingPerRuntime: 128, ClaimWindow: 5 * time.Minute}
	public, _ := url.Parse("https://approval.example.org")
	deps := api.Deps{Policies: l.live, Clock: realClock, Pool: l.db, PublicURL: public, Log: logger}
	configure(&options, &deps)
	l.svc = approval.New(l.db, realClock, options)
	deps.Service = l.svc
	apiHandler, err := api.NewHandler(deps)
	check(t, err)
	credAPI := httptest.NewServer(l.observe(apiHandler))
	t.Cleanup(credAPI.Close)
	protectedAPI := serve(t, service, l.observe(api.ProtectedHandler(deps, service, serviceID)))
	l.provider.secret = l.secrets["provider"]
	provider := httptest.NewServer(&l.provider)
	t.Cleanup(provider.Close)
	l.admin = l.login(t, "jo")
	bindings := map[string]any{}
	for _, name := range []string{"desk", "sam", "pat"} {
		b := map[string]any{"spiffe_id": uri + name, "binding_id": name + "-id", "assignment_revision": 1, "route": "crm"}
		if !baseline {
			b["authorization_contract"] = "policy-dispatch-v1"
		}
		if name != "desk" {
			login := l.login(t, name)
			ref := l.delegate(t, name, login)
			grantConsent(t, l, name, login)
			b["delegation_id"], b["gateway_spiffe_id"], b["gateway_route"] = ref, gateway, name
			l.actors[name] = &person{
				session: sa.Session{
					ID: uuid.New(), Issuer: "https://chat.example.org", ClientID: "assistant",
					Subject: name + "-chat", Expires: time.Now().Add(time.Hour),
				},
				intent: sa.Intent{
					Tenant: "example", Integration: "tools", Origin: uri + name, Gate: gateID, Audience: serviceID,
					Binding: name + "-id", Revision: 1, Delegation: ref, Gateway: gateway, GatewayRoute: name,
					Operation: "authorizations",
				},
			}
		}
		bindings[name] = b
	}
	tools := map[string]gate.Tool{}
	routes := map[string]any{}
	for name, level := range levels {
		tools[name] = gate.Tool{Permission: level}
		routes[name] = map[string]string{"permission": level}
	}
	for _, i := range []string{"gate", "other"} {
		if i == "other" && !mixed {
			continue
		}
		runtimes := map[string]gate.Runtime{}
		for _, name := range credentials(i, mixed) {
			runtimes[name] = runtimeConfig(token.SHA256(l.secrets[name]))
		}
		g, err := gate.New(gate.Config{
			Service: gate.Service{URL: credAPI.URL, Token: l.secrets[i]},
			Servers: map[string]gate.Server{"crm": {
				URL: provider.URL + "/credential", Credential: l.provider.secret, Account: "sample", Tools: tools,
			}},
			Runtimes: runtimes,
		}, gate.Options{Clock: realClock})
		check(t, err)
		t.Cleanup(g.Close)
		ep := httptest.NewServer(g)
		t.Cleanup(ep.Close)
		l.endpoints[i] = ep.URL + "/crm/mcp"
	}
	p, err := gate.NewProtected(gateIdentity, protectedAPI, serviceID, gate.ProtectedOptions{})
	check(t, err)
	t.Cleanup(p.Close)
	dir := t.TempDir()
	raw, err := json.Marshal(doc{"bindings": bindings, "servers": doc{"crm": doc{
		"url": provider.URL + "/protected", "account": "sample", "credential_file": "provider", "tools": routes,
	}}})
	check(t, err)
	check(t, os.WriteFile(filepath.Join(dir, "provider"), []byte(l.provider.secret), 0600))
	path := filepath.Join(dir, "routes.yaml")
	check(t, os.WriteFile(path, raw, 0600))
	check(t, p.Activate(path, peers))
	endpoint := serve(t, gateIdentity, p)
	l.endpoints["tools"] = endpoint
	for name, a := range l.actors {
		a.client, err = shared.NewClient(ctx, socket(uri+name), uri+name, gateID, endpoint)
		check(t, err)
		t.Cleanup(a.client.Close)
		waitFor(t, "shared client", a.client.Ready)
	}
	return l
}

func (l *lab) login(t *testing.T, name string) []byte {
	hash := sha256.Sum256([]byte(uuid.NewString()))
	tag, err := l.db.Exec(t.Context(), `INSERT INTO sessions(token_hash,issuer,subject,person_id,created_at,last_seen_at,auth_time,expires_at,role_epoch)
 SELECT $1,$2,$5,person_id,now(),now(),now(),now()+interval '1 hour',$3 FROM people WHERE tenant='example' AND handle=$4`, hash[:], issuer, l.tenant.RoleEpoch, name, name+"-subject")
	check(t, err)
	if tag.RowsAffected() != 1 {
		t.Fatal("test login")
	}
	return hash[:]
}

func (l *lab) delegate(t *testing.T, name string, login []byte) string {
	ctx := t.Context()
	agent := func() policy.Agent {
		list, err := l.tenant.Agents(ctx, l.db, name, "tools", name, realClock)
		check(t, err)
		if len(list) != 1 {
			t.Fatal("missing runtime")
		}
		return list[0]
	}
	change := policy.AssignmentChange{
		SessionHash: l.admin, IdleTimeout: time.Hour, Integration: "tools", RuntimeID: name, Revision: 1,
		Generation: agent().Generation, Operation: "propose", Ceiling: policy.Write, Actions: actions(), Days: 1,
	}
	check(t, l.tenant.ChangeAssignment(ctx, l.db, realClock, "jo", change))
	a := agent()
	check(t, l.tenant.ChangeAssignment(ctx, l.db, realClock, name, policy.AssignmentChange{
		SessionHash: login, IdleTimeout: time.Hour, Integration: "tools", RuntimeID: name, Revision: 1,
		Generation: a.Generation, Operation: "accept", Reference: a.Proposal.ID,
	}))
	return agent().Active.ID.String()
}
