package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	sa "github.com/homelab-0/open-approval/sessionauthority"
	"github.com/homelab-0/open-approval/shared"
)

const connectorID = "spiffe://example.org/ns/tools/sa/connector"
const sharedPath = "/shared/research/mcp"

type sharedLab struct {
	*chatLab
	base              string
	connector, origin *http.Client
	calls             *atomic.Int32
	config            string
}

func newSharedLab(t *testing.T) *sharedLab {
	t.Helper()
	return newSharedLabWithProviderHook(t, nil)
}

func sharedPolicy(doc string) string {
	return strings.Replace(doc, "        interactive:", "        gateway_spiffe_id: "+connectorID+"\n        gateway_route: research\n        interactive:", 1)
}

func newSharedLabWithProviderHook(t *testing.T, onCall func(*chatLab)) *sharedLab {
	t.Helper()
	l := &sharedLab{calls: new(atomic.Int32), chatLab: newChatLab(t, sharedPolicy)}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.calls.Add(1)
		var m struct {
			ID     string
			Params struct {
				Name      string
				Arguments map[string]string
			}
		}
		if json.NewDecoder(r.Body).Decode(&m) != nil || r.Header.Get("Authorization") != "Bearer provider-only" || m.Params.Name != "lookup" || len(m.Params.Arguments) != 1 || m.Params.Arguments["id"] != "42" {
			t.Error("unexpected provider call")
		}
		if onCall != nil {
			onCall(l.chatLab)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":{"content":[{"type":"text","text":"private-answer"}]}}`, m.ID)
	}))
	t.Cleanup(provider.Close)
	dir := t.TempDir()
	l.config = filepath.Join(dir, "routes.yaml")
	cfg := `bindings:
  report:
    spiffe_id: ` + dedicatedIdentity + `
    binding_id: reports
    assignment_revision: 1
    route: crm
    gateway_spiffe_id: ` + connectorID + `
    gateway_route: research
    delegation_id: ` + l.ref + `
servers:
  crm:
    url: ` + provider.URL + `
    account: sample
    credential_file: provider
    tools:
      lookup: {permission: read}
`
	for name, body := range map[string]string{"routes.yaml": cfg, "provider": "provider-only"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return l.replica(t, l.oa.WorkloadURL)
}

func (l *sharedLab) replica(t *testing.T, service string) *sharedLab {
	t.Helper()
	l = &sharedLab{chatLab: l.chatLab, calls: l.calls, config: l.config}
	socket := spiffetest.Start(t, l.ca.Issue(t, gateIdentity, time.Now().Add(time.Hour)))
	env := protectedGateEnv(socket.Endpoint, service)
	env["OA_SPIFFE_PEERS"] = dedicatedIdentity + "," + connectorID
	env["OA_PROTECTED_GATE_CONFIG"] = l.config
	address, _ := startGateCommand(t, env)
	waitFor(t, func() bool { code, _ := get(t, "http://"+address["metrics"]+"/readyz/workload"); return code == 200 })
	l.base = "https://" + address["gate"]
	l.connector = identityClient(t, l.ca, connectorID, gateIdentity)
	l.origin = identityClient(t, l.ca, dedicatedIdentity, gateIdentity)
	return l
}
func exchange(ctx context.Context, c *http.Client, endpoint, body string) (int, string) {
	r, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(body))
	if err != nil {
		return 0, ""
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := c.Do(r)
	if err != nil {
		return 0, ""
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return 0, ""
	}
	return res.StatusCode, string(raw)
}
func (l *sharedLab) challenge(t *testing.T, args string) string {
	t.Helper()
	status, body := exchange(t.Context(), l.connector, l.base+sharedPath, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lookup","arguments":`+args+`}}`)
	var m struct {
		Result struct{ Content []struct{ Text string } }
	}
	if status != 200 || json.Unmarshal([]byte(body), &m) != nil || len(m.Result.Content) != 1 || uuid.Validate(m.Result.Content[0].Text) != nil || strings.Contains(body, "requests/") || strings.Contains(body, "private-answer") {
		t.Fatal("expected only an opaque challenge", status)
	}
	return m.Result.Content[0].Text
}
func TestSharedChallengeHasNoAuthority(t *testing.T) {
	l := newSharedLab(t)
	call := `{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"lookup","arguments":{"id":"42"}}}`
	for _, c := range []*http.Client{l.origin, l.connector} {
		for _, path := range []string{sharedPath, "/crm/mcp", "/shared/wrong/mcp"} {
			status, _ := exchange(t.Context(), c, l.base+path, call)
			if status != 403 {
				t.Fatal("accepted a missing reference, wrong peer or wrong route", status)
			}
		}
	}
	args := `{"id":"42","oa_ref":"` + uuid.NewString() + `"}`
	valid := strings.Replace(call, `{"id":"42"}`, args, 1)
	if status, _ := exchange(t.Context(), l.origin, l.base+sharedPath, valid); status != 403 {
		t.Fatal("a registered Runtime cannot act as the gateway", status)
	}
	first := l.challenge(t, args)
	if first == l.challenge(t, args) {
		t.Fatal("challenge reused")
	}
	protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(l.login(t, "chat-alice"), "direct"), 403)
	if len(eventsOfType(l.oa.AuditEvents(), "approval_request.created")) != 0 || l.calls.Load() != 0 {
		t.Fatal("work without confirmation")
	}
}

func (l *sharedLab) runtime(t *testing.T) *shared.Client {
	t.Helper()
	socket := spiffetest.Start(t, l.ca.Issue(t, dedicatedIdentity, time.Now().Add(time.Hour)))
	c, err := shared.NewClient(t.Context(), socket.Endpoint, dedicatedIdentity, gateIdentity, l.base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	waitFor(t, c.Ready)
	return c
}
func (l *sharedLab) prepare(t *testing.T, session sa.Session, key uuid.UUID) *shared.Pending {
	t.Helper()
	i := sa.Intent{Tenant: "lab", Integration: "tools", Gate: gateIdentity, Audience: serviceIdentity, Origin: dedicatedIdentity, Binding: "reports", Revision: 1, Delegation: l.ref, Operation: "authorizations", Key: key.String(), Gateway: connectorID, GatewayRoute: "research", Invocation: sa.Invocation{Runtime: "report", Connection: "crm", Account: "sample", Action: "crm.lookup", Permission: "read"}, EffectivePermission: "read"}
	p, err := shared.Prepare(session, i, json.RawMessage(`{"id":"42"}`))
	if err != nil {
		t.Fatal(err)
	}
	a := p.Attempt()
	l.mu.Lock()
	l.attempts[a.ID] = a
	l.mu.Unlock()
	return p
}

func TestSharedConcurrentConfirmation(t *testing.T) {
	l := newSharedLab(t)
	c := l.runtime(t)
	s := l.login(t, "chat-alice")
	ask := l.prepare(t, s, uuid.New())
	nonce := l.challenge(t, string(ask.Arguments()))
	body, err := ask.Confirm(t.Context(), c, nonce)
	id := regexp.MustCompile(`/requests/([0-9a-f-]+)`).FindSubmatch(body)
	if err != nil || len(id) != 2 || l.calls.Load() != 0 {
		t.Fatal("missing review", err)
	}
	l.oa.CheckReviews(oatest.ReviewCounts{Requests: 1})
	l.approve(t, string(id[1]))
	l.oa.CheckReviews(oatest.ReviewCounts{Requests: 1, Decisions: 1, Grants: 1})
	key := uuid.New()
	p := l.prepare(t, s, key)
	ch := l.challenge(t, string(p.Arguments()))
	if l.calls.Load() != 0 {
		t.Fatal("provider called before the approved Attempt was confirmed")
	}
	var winners atomic.Int32
	t.Run("race", func(t *testing.T) {
		for range 5 {
			t.Run("confirm", func(t *testing.T) {
				t.Parallel()
				raw, err := p.Confirm(t.Context(), c, ch)
				if err == nil && strings.Contains(string(raw), "private-answer") {
					winners.Add(1)
				} else if len(raw) > 0 {
					t.Error("unexpected disclosure")
				}
			})
		}
	})
	if winners.Load() != 1 || l.calls.Load() != 1 || len(eventsOfType(l.oa.AuditEvents(), "grant.consumed")) != 1 {
		t.Fatal("expected one winner", winners.Load(), l.calls.Load())
	}
	replay := l.prepare(t, s, key)
	raw, _ := replay.Confirm(t.Context(), c, l.challenge(t, string(replay.Arguments())))
	if strings.Contains(string(raw), "private-answer") || l.calls.Load() != 1 {
		t.Fatal("duplicate delivery")
	}
	l.oa.CheckReviews(oatest.ReviewCounts{Requests: 1, Decisions: 1, Grants: 1, Consumed: 1, Authorizations: 1})
}

func TestSharedSubstitution(t *testing.T) {
	l := newSharedLab(t)
	c := l.runtime(t)
	s1, s2, bob := l.login(t, "chat-alice"), l.login(t, "chat-alice"), l.login(t, "chat-bob")
	attempt := func(s sa.Session) *shared.Pending { return l.prepare(t, s, uuid.New()) }
	submit := func(p *shared.Pending) string { return l.challenge(t, string(p.Arguments())) }
	refuse := func(p *shared.Pending, ch string) {
		t.Helper()
		raw, err := p.Confirm(t.Context(), c, ch)
		if err == nil && !strings.Contains(string(raw), "not_permitted") || strings.Contains(string(raw), "private-answer") || strings.Contains(string(raw), "requests/") {
			t.Fatal("wrong delivery")
		}
	}
	invalid := func() {
		a, b := attempt(s1), attempt(s2)
		ca, cb := submit(a), submit(b)
		refuse(a, cb)
		refuse(b, ca)
		refuse(a, ca)
		refuse(a, l.challenge(t, strings.Replace(string(a.Arguments()), `"id":"42"`, `"id":"43"`, 1)))
		wrong := attempt(bob)
		refuse(wrong, submit(wrong))
		// A signed-in Alice session cannot claim another session's Attempt,
		// even with a valid Runtime certificate and the forwarded reference.
		key := uuid.New()
		p := l.prepare(t, s1, key)
		var args map[string]string
		if err := json.Unmarshal(p.Arguments(), &args); err != nil {
			t.Fatal(err)
		}
		msg := map[string]any{"reference": args["oa_ref"], "attempt_id": p.Attempt().ID, "key": key, "session_id": s2.ID, "challenge": submit(p)}
		// Known canonical report/CRM lookup for the synthetic input above.
		msg["digest"] = "84ea060f7f84eaad2cf5139ed2f91d886c3244749652db234b2fae125431fdc4"
		raw, _ := json.Marshal(msg)
		if status, _ := exchange(t.Context(), l.connector, l.base+"/v1/confirm", string(raw)); status != 403 {
			t.Fatal("the gateway cannot confirm", status)
		}
		status, body := exchange(t.Context(), l.origin, l.base+"/v1/confirm", string(raw))
		if status == 0 || status != 403 && !strings.Contains(body, "not_permitted") || strings.Contains(body, "requests/") {
			t.Fatal("accepted cross-session evidence", status)
		}
		if l.calls.Load() != 0 || len(eventsOfType(l.oa.AuditEvents(), "grant.consumed")) != 0 {
			t.Fatal("mismatch consumed authority")
		}
	}
	invalid()
	if len(eventsOfType(l.oa.AuditEvents(), "approval_request.created")) != 0 {
		t.Fatal("unauthorized admission")
	}
	a := attempt(s1)
	msg, _ := a.Confirm(t.Context(), c, submit(a))
	id := regexp.MustCompile(`/requests/([0-9a-f-]+)`).FindSubmatch(msg)
	if len(id) != 2 {
		t.Fatal("missing valid request")
	}
	l.approve(t, string(id[1]))
	invalid()
	if len(eventsOfType(l.oa.AuditEvents(), "approval_request.created")) != 1 {
		t.Fatal("mismatch opened work")
	}
	spend := attempt(s1)
	body, err := spend.Confirm(t.Context(), c, submit(spend))
	if err != nil || !strings.Contains(string(body), "private-answer") || l.calls.Load() != 1 {
		t.Fatal("lost the original Grant")
	}
}

func TestSharedCannotFallBack(t *testing.T) {
	l := newSharedLab(t)
	if probe(t, l.oa, "/readyz/workload") != 200 {
		t.Fatal("service did not recognize active shared registration")
	}
	old := revision(strings.Replace(interactivePolicy(l.oa.Issuer.URL), "assignment_revision: 1", "assignment_revision: 2", 1), 2)
	if code, _, message := run(t, upgradeEnv(t, l.oa, oatest.WithPolicyFile("tenant.yaml", old)), "serve"); code == 0 || !strings.Contains(message, "downgrade") {
		t.Fatal("a shared registration cannot silently lose its gateway requirement")
	}
}

func TestSharedConnectorBoundary(t *testing.T) {
	l := newSharedLab(t)
	socket := spiffetest.Start(t, l.ca.Issue(t, connectorID, time.Now().Add(time.Hour)))
	proxy, err := shared.NewForwarder(t.Context(), socket.Endpoint, connectorID, gateIdentity, l.base, map[string]string{"research": oatest.Hash("connector-route")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	waitFor(t, proxy.Ready)
	for _, tc := range []struct {
		host, path, key string
		want            int
	}{
		{"192.0.2.7:9999", sharedPath, "connector-route", 403},
		{"192.0.2.8:9999", sharedPath, "connector-route", 200},
		{"127.0.0.1:9999", "/v1/confirm", "connector-route", 403},
		{"127.0.0.1:9999", sharedPath, "another", 403},
		{"127.0.0.1:9999", sharedPath, "connector-route", 200},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`))
		r.RemoteAddr = tc.host
		if strings.HasPrefix(tc.host, "192.") {
			local := &net.TCPAddr{IP: net.ParseIP("192.0.2.8"), Port: 8090}
			r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, local))
		}
		r.Header.Set("Authorization", "Bearer "+tc.key)
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		if w.Code != tc.want || tc.want == 200 && !strings.Contains(w.Body.String(), `"required":["oa_ref"]`) {
			t.Fatal("unexpected discovery status", w.Code)
		}
	}
}

func TestSharedIncompleteConfirmationIsNotARefusal(t *testing.T) {
	l := newSharedLab(t)
	c := l.runtime(t)
	p := l.prepare(t, l.login(t, "chat-alice"), uuid.New())
	nonce := l.challenge(t, string(p.Arguments()))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if reply, err := p.Confirm(ctx, c, nonce); !errors.Is(err, shared.ErrUnavailable) || len(reply) != 0 {
		t.Fatal("an incomplete exchange cannot establish refusal", err)
	}
	if reply, err := p.Confirm(t.Context(), c, uuid.NewString()); !errors.Is(err, shared.ErrRefused) || len(reply) != 0 {
		t.Fatal("expected explicit refusal for unknown challenge", err)
	}
}
