// Package oatest starts the whole open-approval service in-process against a
// fresh Postgres database and a fake Clock, and drives it over HTTP the way
// an Integration or a browser would.
package oatest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/app"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/testsupport/channeltest"
	"github.com/homelab-0/open-approval/internal/testsupport/oidctest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

// PublicURL is the inbox URL every test instance is configured with.
const PublicURL = "https://approvals.example.test"

// Epoch is where every test instance's fake Clock starts.
var Epoch = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)

// Instance is a running service.
type Instance struct {
	t      testing.TB
	Clock  *clock.Fake
	Issuer *oidctest.Issuer
	// Channel is the fake Channel standing in for Discord, or nil.
	Channel     *channeltest.Fake
	APIURL      string
	WorkloadURL string
	InboxURL    string
	MetricsURL  string
	DatabaseURL string
	PolicyDir   string
	logs        *SyncBuffer
	stdout      *SyncBuffer
	env         map[string]string
	stop        func()
}

type settings struct {
	env        map[string]string
	policies   map[string]string
	clock      *clock.Fake
	issuer     *oidctest.Issuer
	issuerOpts []oidctest.Option
	noChannel  bool
}

// Option adjusts how an Instance starts.
type Option func(*settings)

// WithEnv sets one environment variable for the service.
func WithEnv(key, value string) Option {
	return func(s *settings) { s.env[key] = value }
}

// WithPolicyFile adds another Tenant Policy file.
func WithPolicyFile(name, yaml string) Option {
	return func(s *settings) { s.policies[name] = yaml }
}

// WithDatabase uses an existing database, connecting with only the one URL,
// instead of a fresh one with separate owner and service roles.
func WithDatabase(url string) Option {
	return func(s *settings) { s.env["OA_DATABASE_URL"] = url }
}

// WithoutChannel starts the service with no Channel, as a deployment with
// no Discord keys runs.
func WithoutChannel() Option {
	return func(s *settings) { s.noChannel = true }
}

// DiscordID is the Discord account the fake Channel's sign-in proves unless
// told otherwise.
const DiscordID = channeltest.DefaultAccount

// WithIssuer shares the deployment's issuer between replicas.
func WithIssuer(issuer *oidctest.Issuer) Option {
	return func(s *settings) { s.issuer = issuer }
}

// WithIssuerOptions adjusts the test OIDC issuer.
func WithIssuerOptions(opts ...oidctest.Option) Option {
	return func(s *settings) { s.issuerOpts = append(s.issuerOpts, opts...) }
}

// Env returns the environment a test instance runs with, for tests that
// start the service through the CLI instead. Its OIDC issuer dates tokens
// by the real clock.
func Env(t testing.TB, policyYAML string, opts ...Option) map[string]string {
	t.Helper()
	return prepare(t, policyYAML, opts...).env
}

func prepare(t testing.TB, policyYAML string, opts ...Option) *settings {
	t.Helper()
	s := &settings{
		env: map[string]string{
			"OA_PUBLIC_URL":   PublicURL,
			"OA_INBOX_ADDR":   "127.0.0.1:0",
			"OA_API_ADDR":     "127.0.0.1:0",
			"OA_METRICS_ADDR": "127.0.0.1:0",
		},
		policies: map[string]string{},
	}
	if policyYAML != "" {
		s.policies["tenant.yaml"] = policyYAML
	}
	for _, o := range opts {
		o(s)
	}
	if _, ok := s.env["OA_DATABASE_URL"]; !ok {
		s.env["OA_DATABASE_URL"] = pgtest.NewDatabase(t)
		s.env["OA_MIGRATION_DATABASE_URL"] = pgtest.OwnerURL(t, s.env["OA_DATABASE_URL"])
	}
	if _, ok := s.env["OA_POLICY_DIR"]; !ok {
		s.env["OA_POLICY_DIR"] = writePolicies(t, s.policies)
	}
	if s.issuer == nil {
		now := time.Now
		if s.clock != nil {
			now = s.clock.Now
		}
		s.issuer = oidctest.Start(t, now, s.issuerOpts...)
	}
	s.env["OA_OIDC_ISSUER"] = s.issuer.URL
	s.env["OA_OIDC_CLIENT_ID"] = s.issuer.ClientID
	s.env["OA_OIDC_CLIENT_SECRET"] = s.issuer.ClientSecret
	return s
}

func writePolicies(t testing.TB, policies map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range policies {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Start starts the service and stops it when the test ends.
func Start(t testing.TB, policyYAML string, opts ...Option) *Instance {
	t.Helper()
	fake := clock.NewFake(Epoch)
	s := prepare(t, policyYAML, append([]Option{func(s *settings) { s.clock = fake }}, opts...)...)
	var ch *channeltest.Fake
	if !s.noChannel {
		ch = channeltest.Start(t)
	}
	return launch(t, s.env, fake, s.issuer, ch)
}

// Restart stops the instance and starts the service again on the same
// database, OIDC issuer and Clock. A non-empty policyYAML replaces the
// Policy, as an operator editing the file would.
func (i *Instance) Restart(policyYAML string) *Instance {
	i.t.Helper()
	i.stop()
	env := maps.Clone(i.env)
	if policyYAML != "" {
		env["OA_POLICY_DIR"] = writePolicies(i.t, map[string]string{"tenant.yaml": policyYAML})
	}
	return launch(i.t, env, i.Clock, i.Issuer, i.Channel)
}

// Replica starts another replica of the service on the same database, OIDC
// issuer, Clock and Channel, until the test ends.
func (i *Instance) Replica() *Instance {
	i.t.Helper()
	return launch(i.t, maps.Clone(i.env), i.Clock, i.Issuer, i.Channel)
}

// Stop stops the instance, as a replica shut down for an update is.
func (i *Instance) Stop() { i.stop() }

// RestartWithoutChannel restarts the service like Restart, but with no
// Channel, as when an operator removes the Discord keys.
func (i *Instance) RestartWithoutChannel() *Instance {
	i.t.Helper()
	i.stop()
	return launch(i.t, maps.Clone(i.env), i.Clock, i.Issuer, nil)
}

func launch(t testing.TB, env map[string]string, fake *clock.Fake, issuer *oidctest.Issuer, ch *channeltest.Fake) *Instance {
	t.Helper()
	logs, stdout := &SyncBuffer{}, &SyncBuffer{}
	opts := app.Options{
		Getenv: func(k string) string { return env[k] },
		Clock:  fake,
		Logs:   logs,
		Stdout: stdout,
	}
	if ch != nil {
		opts.Channels = []channel.Channel{ch}
	}
	srv, err := app.Start(context.Background(), opts)
	if err != nil {
		t.Fatalf("oatest: start: %v\nlogs:\n%s", err, logs.String())
	}
	stop := sync.OnceFunc(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	t.Cleanup(stop)
	workloadURL := ""
	if addr := srv.WorkloadAddr(); addr != "" {
		workloadURL = "https://" + addr
	}
	return &Instance{
		WorkloadURL: workloadURL,
		t:           t,
		Clock:       fake,
		Issuer:      issuer,
		Channel:     ch,
		APIURL:      "http://" + srv.APIAddr(),
		InboxURL:    "http://" + srv.InboxAddr(),
		MetricsURL:  "http://" + srv.MetricsAddr(),
		DatabaseURL: env["OA_DATABASE_URL"],
		PolicyDir:   env["OA_POLICY_DIR"],
		logs:        logs,
		stdout:      stdout,
		env:         env,
		stop:        stop,
	}
}

// Logs returns everything the service has logged so far.
func (i *Instance) Logs() string { return i.logs.String() }

// Stdout returns everything the service has written to stdout so far.
func (i *Instance) Stdout() string { return i.stdout.String() }

// Hash returns the SHA-256 hex hash of an Integration token, as Policy stores it.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Integration returns a client that authenticates with the given bearer token.
// An empty token sends no Authorization header.
func (i *Instance) Integration(token string) *Client {
	return NewClient(i.t, i.APIURL, token)
}

// NewClient returns a client for the Integration API at base, such as the
// Compose stack's, that authenticates with the bearer token.
func NewClient(t testing.TB, base, token string) *Client {
	return &Client{t: t, base: base, token: token}
}

// Client calls the Integration API.
type Client struct {
	t     testing.TB
	base  string
	token string
}

// Response is a captured HTTP response.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Post sends a JSON body. An empty key sends no Idempotency-Key. A body that
// is a string or []byte is sent verbatim.
func (c *Client) Post(path string, body any, key string) *Response {
	c.t.Helper()
	var raw []byte
	switch b := body.(type) {
	case string:
		raw = []byte(b)
	case []byte:
		raw = b
	default:
		var err error
		if raw, err = json.Marshal(body); err != nil {
			c.t.Fatal(err)
		}
	}
	req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(raw))
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	return c.do(req)
}

// Get sends a GET.
func (c *Client) Get(path string) *Response {
	c.t.Helper()
	req, err := http.NewRequest(http.MethodGet, c.base+path, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	return c.do(req)
}

func (c *Client) do(req *http.Request) *Response {
	c.t.Helper()
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return &Response{Status: res.StatusCode, Header: res.Header, Body: body}
}

// Problem decodes an RFC 9457 problem, failing the test if the response is not one.
func (r *Response) Problem(t testing.TB) gen.Problem {
	t.Helper()
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("want a problem+json response, got %d %q: %s", r.Status, ct, r.Body)
	}
	var p gen.Problem
	if err := json.Unmarshal(r.Body, &p); err != nil {
		t.Fatalf("decode problem: %v: %s", err, r.Body)
	}
	return p
}

// JSON decodes the body into v.
func (r *Response) JSON(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("decode: %v: %s", err, r.Body)
	}
}

// SyncBuffer is a goroutine-safe bytes.Buffer for capturing logs.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// AuditEvents returns every audit event, ordered by Tenant and position in
// its chain, as the JSON objects the trail stores.
func (i *Instance) AuditEvents() []map[string]any {
	i.t.Helper()
	conn := i.connect(i.DatabaseURL)
	defer conn.Close(context.Background()) //nolint:errcheck // a test helper's read-only connection
	rows, err := conn.Query(context.Background(), "SELECT event FROM audit_events ORDER BY tenant, seq")
	if err != nil {
		i.t.Fatal(err)
	}
	events, err := pgx.CollectRows(rows, pgx.RowTo[map[string]any])
	if err != nil {
		i.t.Fatal(err)
	}
	return events
}

// ButtonsLive reports whether presses of the buttons carrying these
// handles reach their request: whether the send that showed them has been
// recorded, which happens just after the Channel accepts it.
func (i *Instance) ButtonsLive(handles ...string) bool {
	i.t.Helper()
	conn := i.connect(i.DatabaseURL)
	defer conn.Close(context.Background()) //nolint:errcheck // a test helper's read-only connection
	var n int
	if err := conn.QueryRow(context.Background(), "SELECT count(*) FROM channel_handles WHERE handle = ANY($1)", handles).Scan(&n); err != nil {
		i.t.Fatal(err)
	}
	return n == len(handles)
}

// ChainLink is one stored audit event with its place in the hash chain.
type ChainLink struct {
	Tenant   string
	Seq      int64
	Event    []byte
	PrevHash []byte
	Hash     []byte
}

// AuditChain returns the stored audit events with their hashes, in chain order.
func (i *Instance) AuditChain() []ChainLink {
	i.t.Helper()
	conn := i.connect(i.DatabaseURL)
	defer conn.Close(context.Background()) //nolint:errcheck // a test helper's read-only connection
	rows, err := conn.Query(context.Background(), "SELECT tenant, seq, event, prev_hash, hash FROM audit_events ORDER BY tenant, seq")
	if err != nil {
		i.t.Fatal(err)
	}
	links, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ChainLink])
	if err != nil {
		i.t.Fatal(err)
	}
	return links
}

// AsDatabaseAdmin runs SQL as the database superuser: someone who can
// bypass the service's privileges, as an attacker with the database would.
func (i *Instance) AsDatabaseAdmin(sql string, args ...any) error {
	i.t.Helper()
	conn := i.connect(pgtest.SuperuserURL(i.t, i.DatabaseURL))
	defer conn.Close(context.Background()) //nolint:errcheck // nothing to do about it in a test
	_, err := conn.Exec(context.Background(), sql, args...)
	return err
}

// AsService runs SQL with the service's own database role.
func (i *Instance) AsService(sql string, args ...any) error {
	i.t.Helper()
	conn := i.connect(i.DatabaseURL)
	defer conn.Close(context.Background()) //nolint:errcheck // nothing to do about it in a test
	_, err := conn.Exec(context.Background(), sql, args...)
	return err
}

// connect opens a connection; the caller closes it.
// The URL is parsed as a pool's, so pool settings such as pool_max_conns,
// which a connection alone rejects, are dropped.
func (i *Instance) connect(url string) *pgx.Conn {
	i.t.Helper()
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		i.t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(context.Background(), cfg.ConnConfig)
	if err != nil {
		i.t.Fatal(err)
	}
	return conn
}
