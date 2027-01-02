package gate_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/logging"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	"github.com/homelab-0/open-approval/internal/workload"
)

// Answer A with loopback and AAAA with no records. Drop one response at the
// selected boundary without changing the machine's resolver or its timeouts.
func lossyDNS(t *testing.T, kind dnsmessage.Type, drop func() bool) gate.ProtectedOptions {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				t.Error("invalid DNS question")
				return
			}
			q := m.Questions[0]
			if q.Type == kind && drop() {
				continue
			}
			m.Header = dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true}
			m.Additionals = nil
			if q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				}}
			}
			reply, err := m.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = conn.WriteToUDP(reply, addr)
		}
	}()
	return gate.ProtectedOptions{DialDNS: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, conn.LocalAddr().String())
	}}
}

func testIdentity(t *testing.T, ca *spiffetest.CA, id string, peers ...string) *workload.SPIFFE {
	t.Helper()
	socket := spiffetest.Start(t, ca.Issue(t, id, time.Now().Add(time.Hour)))
	v, err := workload.NewSPIFFE(t.Context(), workload.Config{Socket: socket.Endpoint, ID: id, Peers: peers}, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	deadline := time.Now().Add(3 * time.Second)
	for !v.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("identity unavailable")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return v
}

func protectedServer(t *testing.T, v workload.Verifier, handler http.Handler) string {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	s.Listener = tls.NewListener(s.Listener, v.ServerTLS())
	s.Start()
	t.Cleanup(s.Close)
	return "https://" + s.Listener.Addr().String()
}

const (
	serviceID = "spiffe://example.org/service"
	gateID    = "spiffe://example.org/gate"
	callerID  = "spiffe://example.org/report"
)

type protectedPeers struct {
	service, gate *workload.SPIFFE
	caller        *http.Client
}

func newProtectedPeers(t *testing.T) protectedPeers {
	t.Helper()
	ca := spiffetest.NewCA(t)
	service := testIdentity(t, ca, serviceID, gateID)
	g := testIdentity(t, ca, gateID, callerID)
	caller := testIdentity(t, ca, callerID, gateID)
	cfg, err := caller.ClientTLS(gateID)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	t.Cleanup(client.CloseIdleConnections)
	return protectedPeers{service, g, client}
}

func TestProtectedDNS(t *testing.T) {
	peers := newProtectedPeers(t)
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		for _, step := range []string{"healthz", "authorizations", "dispatch", "outcomes", "result"} {
			t.Run(kind.String()+"/"+step, func(t *testing.T) {
				t.Parallel()
				peers.checkDNS(t, kind, step, false)
			})
		}
	}
	for _, step := range []string{"healthz", "result"} {
		t.Run("outage/"+step, func(t *testing.T) {
			t.Parallel()
			peers.checkDNS(t, dnsmessage.TypeA, step, true)
		})
	}
}

func (lab protectedPeers) checkDNS(t *testing.T, kind dnsmessage.Type, step string, outage bool) {
	var armed atomic.Bool
	var dropped atomic.Int32
	arm := func(next string) { armed.Store(step == next) }
	opts := lossyDNS(t, kind, func() bool {
		if !armed.Load() || (!outage && dropped.Load() > 0) {
			return false
		}
		dropped.Add(1)
		return true
	})
	var logs bytes.Buffer
	opts.Logger = logging.New(&logs, slog.LevelInfo)
	auth := uuid.New()
	var mu sync.Mutex
	var seen []string
	origin := protectedServer(t, lab.service, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.URL.Path)
		if !r.Close {
			t.Error("service connection was reusable")
		}
		reply := protected.Reply{AuthorizationID: auth}
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusNoContent)
			return
		case "/v2/authorizations":
			due := time.Now().Add(time.Minute)
			reply.OutcomeDueBy = &due
			arm("dispatch")
		case "/v2/outcomes":
			arm("result")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(reply)
	}))
	p, err := gate.NewProtected(lab.gate, strings.Replace(origin, "127.0.0.1", "approval.example.org.", 1), serviceID, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	want := []string{"/v2/authorizations", "/v2/dispatch", "/v2/outcomes", "/v2/result"}
	if step == "healthz" {
		arm(step)
		ready := make(chan bool, 2)
		for range 2 {
			go func() { ready <- p.IdentityReady(t.Context()) }()
		}
		for range 2 {
			if <-ready == outage {
				t.Error("unexpected probe result")
			}
		}
		want = []string{"/healthz", "/healthz"}
		if outage {
			want = nil
		}
	} else {
		reply := lab.invoke(t, p, arm, 1)
		if outage {
			want = want[:3]
			if !strings.Contains(reply, "result_unavailable") || strings.Contains(reply, "private-answer") || strings.Contains(reply, "not_permitted") {
				t.Fatalf("unsafe failure: %s", reply)
			}
		} else if !strings.Contains(reply, "private-answer") {
			t.Fatalf("missing provider reply: %s", reply)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(seen, want) {
		t.Errorf("service requests %v, want %v", seen, want)
	}
	if outage {
		if dropped.Load() < 2 {
			t.Errorf("expected repeated DNS loss, got %d", dropped.Load())
		}
		log := logs.String()
		if !strings.Contains(log, `"reason":"lookup"`) || !strings.Contains(log, `"route":"`+step+`"`) {
			t.Errorf("missing lookup diagnostic: %s", log)
		}
		for _, secret := range []string{"private-", "provider-only", "example.org", auth.String(), "127.0.0.1"} {
			if strings.Contains(log, secret) {
				t.Fatal("sensitive diagnostic")
			}
		}
	} else if dropped.Load() != 1 {
		t.Errorf("lost %d replies, want exactly one", dropped.Load())
	}
}

func (lab protectedPeers) invoke(t *testing.T, p *gate.Protected, arm func(string), wantCalls int32) string {
	t.Helper()
	key := uuid.NewString()
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		arm("outcomes")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":{"content":[{"type":"text","text":"private-answer"}]}}`, key)
	}))
	t.Cleanup(provider.Close)
	dir := t.TempDir()
	config := `bindings:
  report: {spiffe_id: ` + callerID + `, binding_id: reports, assignment_revision: 1, route: crm}
servers:
  crm:
    url: ` + provider.URL + `
    account: sample
    credential_file: provider
    tools:
      update: {permission: write}
`
	path := filepath.Join(dir, "routes.yaml")
	if err := os.WriteFile(filepath.Join(dir, "provider"), []byte("provider-only"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.Activate(path, []string{callerID}); err != nil {
		t.Fatal(err)
	}
	url := protectedServer(t, lab.gate, p) + "/crm/mcp"
	body := fmt.Sprintf(`{"jsonrpc":"2.0","method":"tools/call","id":%q,"params":{"name":"update","arguments":{"code":"private-argument"}}}`, key)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	arm("authorizations")
	res, err := lab.caller.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 200 || calls.Load() != wantCalls {
		t.Fatalf("status %d, reply %s (%v), provider calls %d", res.StatusCode, data, err, calls.Load())
	}
	return string(data)
}

// Once the service has received a POST, losing its reply must never trigger
// a second POST. Only a successful dispatch permits the provider call.
func TestProtectedLostReply(t *testing.T) {
	lab := newProtectedPeers(t)
	for _, tc := range []struct {
		op     string
		calls  int32
		answer string
	}{
		{"dispatch", 0, "not_permitted"},
		{"outcomes", 1, "private-answer"},
		{"result", 1, "result_unavailable"},
	} {
		t.Run(tc.op, func(t *testing.T) {
			var received atomic.Int32
			due := time.Now().Add(time.Minute)
			reply := protected.Reply{AuthorizationID: uuid.New(), OutcomeDueBy: &due}
			origin := protectedServer(t, lab.service, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/"+tc.op {
					received.Add(1)
					panic(http.ErrAbortHandler)
				}
				if r.URL.Path == "/v2/outcomes" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				_ = json.NewEncoder(w).Encode(reply)
			}))
			var logs bytes.Buffer
			p, err := gate.NewProtected(lab.gate, origin, serviceID, gate.ProtectedOptions{Logger: logging.New(&logs, slog.LevelInfo)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			out := lab.invoke(t, p, func(string) {}, tc.calls)
			if received.Load() != 1 || !strings.Contains(out, tc.answer) {
				t.Fatalf("received %d times, reply %s", received.Load(), out)
			}
			if !strings.Contains(logs.String(), `"route":"`+tc.op+`"`) || !strings.Contains(logs.String(), `"reason":"transport"`) {
				t.Fatalf("missing lost reply diagnostic: %s", logs.String())
			}
		})
	}
}

func TestProtectedFinalVerification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		loss   string
		status int
		checks int32
		answer string
	}{
		{"lost before result", "provider", 200, 0, "result_unavailable"},
		{"lost during result", "result", 503, 1, "result_unavailable"},
		{"lost before release", "result", 200, 1, "result_unavailable"},
		{"service unavailable", "", 503, 1, "result_unavailable"},
		{"service refusal", "", 403, 1, "not_permitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := newProtectedPeers(t)
			var checks atomic.Int32
			due := time.Now().Add(time.Minute)
			reply := protected.Reply{AuthorizationID: uuid.New(), OutcomeDueBy: &due}
			origin := protectedServer(t, lab.service, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v2/outcomes":
					w.WriteHeader(http.StatusNoContent)
					return
				case "/v2/result":
					checks.Add(1)
					if tc.loss == "result" {
						lab.gate.Close()
					}
					if tc.status != 200 {
						w.WriteHeader(tc.status)
						return
					}
				}
				_ = json.NewEncoder(w).Encode(reply)
			}))
			p, err := gate.NewProtected(lab.gate, origin, serviceID, gate.ProtectedOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			out := lab.invoke(t, p, func(step string) {
				if step == "outcomes" && tc.loss == "provider" {
					lab.gate.Close()
				}
			}, 1)
			if checks.Load() != tc.checks || !strings.Contains(out, tc.answer) || strings.Contains(out, "private-answer") {
				t.Fatalf("result checks %d, reply %s", checks.Load(), out)
			}
		})
	}
}

func TestProtectedHealthDiagnostics(t *testing.T) {
	ca := spiffetest.NewCA(t)
	service := testIdentity(t, ca, serviceID, gateID)
	origin := protectedServer(t, service, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "private-detail", http.StatusServiceUnavailable)
	}))
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	for _, tc := range []struct {
		reason, url, expected string
		ctx                   context.Context
	}{
		{"connect", "https://127.0.0.1:0", serviceID, t.Context()},
		{"timeout", origin, serviceID, expired},
		{"tls", origin, "spiffe://example.org/untrusted", t.Context()},
		{"status", origin, serviceID, t.Context()},
		{"identity", origin, serviceID, t.Context()},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			g := testIdentity(t, ca, gateID, callerID)
			var logs bytes.Buffer
			p, err := gate.NewProtected(g, tc.url, tc.expected, gate.ProtectedOptions{Logger: logging.New(&logs, slog.LevelInfo)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			if tc.reason == "identity" {
				g.Close()
			}
			if p.IdentityReady(tc.ctx) {
				t.Fatal("failed probe was ready")
			}
			var entry struct {
				Route, Reason string
				Status        int
			}
			if err := json.Unmarshal(logs.Bytes(), &entry); err != nil || entry.Route != "healthz" || entry.Reason != tc.reason || tc.reason == "status" && entry.Status != 503 {
				t.Fatalf("unexpected diagnostic: %s (%v)", logs.String(), err)
			}
			for _, secret := range []string{"127.0.0.1", "example.org", "private-detail"} {
				if strings.Contains(logs.String(), secret) {
					t.Fatal("sensitive diagnostic")
				}
			}
		})
	}
}
