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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/app"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

// PublicURL is the inbox URL every test instance is configured with.
const PublicURL = "https://approvals.example.test"

// Epoch is where every test instance's fake Clock starts.
var Epoch = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)

// Instance is a running service.
type Instance struct {
	t           testing.TB
	Clock       *clock.Fake
	APIURL      string
	InboxURL    string
	MetricsURL  string
	DatabaseURL string
	PolicyDir   string
	logs        *SyncBuffer
}

type settings struct {
	env      map[string]string
	policies map[string]string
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

// Env returns the environment a test instance runs with, for tests that
// start the service through the CLI instead.
func Env(t testing.TB, policyYAML string, opts ...Option) map[string]string {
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
		dir := t.TempDir()
		for name, content := range s.policies {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s.env["OA_POLICY_DIR"] = dir
	}
	return s.env
}

// Start starts the service and stops it when the test ends.
func Start(t testing.TB, policyYAML string, opts ...Option) *Instance {
	t.Helper()
	env := Env(t, policyYAML, opts...)
	logs := &SyncBuffer{}
	fake := clock.NewFake(Epoch)
	srv, err := app.Start(context.Background(), app.Options{
		Getenv: func(k string) string { return env[k] },
		Clock:  fake,
		Logs:   logs,
	})
	if err != nil {
		t.Fatalf("oatest: start: %v\nlogs:\n%s", err, logs.String())
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return &Instance{
		t:           t,
		Clock:       fake,
		APIURL:      "http://" + srv.APIAddr(),
		InboxURL:    "http://" + srv.InboxAddr(),
		MetricsURL:  "http://" + srv.MetricsAddr(),
		DatabaseURL: env["OA_DATABASE_URL"],
		PolicyDir:   env["OA_POLICY_DIR"],
		logs:        logs,
	}
}

// Logs returns everything the service has logged so far.
func (i *Instance) Logs() string { return i.logs.String() }

// Hash returns the SHA-256 hex hash of an Integration token, as Policy stores it.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Integration returns a client that authenticates with the given bearer token.
// An empty token sends no Authorization header.
func (i *Instance) Integration(token string) *Client {
	return &Client{t: i.t, base: i.APIURL, token: token}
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
	_, err := i.connect(pgtest.SuperuserURL(i.t, i.DatabaseURL)).Exec(context.Background(), sql, args...)
	return err
}

// AsService runs SQL with the service's own database role.
func (i *Instance) AsService(sql string, args ...any) error {
	i.t.Helper()
	_, err := i.connect(i.DatabaseURL).Exec(context.Background(), sql, args...)
	return err
}

// connect opens a connection that closes when the test ends.
func (i *Instance) connect(url string) *pgx.Conn {
	i.t.Helper()
	conn, err := pgx.Connect(context.Background(), url)
	if err != nil {
		i.t.Fatal(err)
	}
	i.t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}
