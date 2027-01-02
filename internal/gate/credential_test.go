package gate_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/api"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
	"github.com/homelab-0/open-approval/internal/token"
)

const credentialPolicy = `tenant: example
runtime_revision: 1
people:
  sam: {subject: sam-subject}
admins: [sam]
integrations:
  gate:
    token_sha256: [%q]
runtimes:
  gate:
    helper:
      type: automation
      credential_ids: [%q]
    legacy:
      type: automation
      credential_ids: [%q]
rules:
  - id: lookup
    match: {integration: gate, runtime: helper, connection: crm, action: [crm.lookup, crm.hinted], permission: read}
    approval: none
  - id: edit
    match: {integration: gate, runtime: helper, connection: crm, action: crm.edit, permission: write}
    approval: none
  - id: review
    match: {integration: gate, runtime: helper, connection: crm}
    approval: review_unlisted
    requirements: [[sam]]
  - match: {runtime: legacy}
    requirements: [[sam]]
`

type credentialLab struct {
	db      *pgxpool.Pool
	owner   *pgx.Conn
	service *approval.Service
	tenant  *policy.Tenant
	handler http.Handler
	clock   *clock.Fake
}

func credentialID(raw string) string { return token.CredentialID(token.SHA256(raw)) }

func newCredentialLab(t *testing.T) *credentialLab {
	t.Helper()
	return credentialLabWithPolicy(t, credentialPolicy)
}

func credentialLabWithPolicy(t *testing.T, template string) *credentialLab {
	t.Helper()
	ctx := t.Context()
	dsn := pgtest.NewDatabase(t)
	pool := pgtest.ContractPool(t, dsn)
	owner, err := pgx.Connect(ctx, pgtest.OwnerURL(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close(t.Context()) })
	if _, err = owner.Exec(ctx, "INSERT INTO authorization_minimum DEFAULT VALUES"); err != nil {
		t.Fatal(err)
	}
	now := clock.NewFake(time.Now().UTC().Truncate(time.Second))
	doc := fmt.Sprintf(template, token.SHA256(gateToken), credentialID(aliceToken), credentialID(bobToken))
	live, err := policy.NewOperationLive(ctx, []byte(doc), policy.LiveOptions{DeploymentIssuer: "https://issuer.example.org", Clock: now, Pool: pool, SessionIdle: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, "INSERT INTO runtime_controls(integration,runtime_id) VALUES ('gate','helper')"); err != nil {
		t.Fatal(err)
	}
	tenant, _ := live.Current().Tenant("example")
	svc := approval.New(pool, now, approval.Options{MaxPendingPerRuntime: 8})
	public, _ := url.Parse("https://approval.example.org")
	h, err := api.NewHandler(api.Deps{Policies: live, Service: svc, Pool: pool, Clock: now, Log: slog.New(slog.DiscardHandler), PublicURL: public, CredentialOperations: true})
	if err != nil {
		t.Fatal(err)
	}
	return &credentialLab{db: pool, owner: owner, service: svc, tenant: tenant, handler: h, clock: now}
}

func postCredential(t *testing.T, h http.Handler, path, bearer, key string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+bearer)
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestCredentialAttempt(t *testing.T) {
	l := newCredentialLab(t)
	id := uuid.NewString()
	body := map[string]any{"key": id, "capability": "policy-dispatch-v1", "runtime_id": "helper", "credential_id": credentialID(aliceToken)}
	start := func(bearer string, want int) {
		t.Helper()
		r := postCredential(t, l.handler, "/credential/v2/attempts", bearer, "", body)
		if r.Code != want {
			t.Fatalf("attempt %d, want %d: %s", r.Code, want, r.Body)
		}
		if want == 200 {
			var reply struct {
				Key, Capability string
				Generation      int64
			}
			if err := json.NewDecoder(r.Body).Decode(&reply); err != nil || reply.Generation != 1 || reply.Key != id || reply.Capability != "policy-dispatch-v1" {
				t.Fatal(reply, err)
			}
		}
	}
	start(gateToken, 200)
	start("other", 401)
	delete(body, "capability")
	start(gateToken, 422)
	body["capability"] = "legacy"
	start(gateToken, 422)
	body["capability"] = "policy-dispatch-v1"
	body["credential_id"] = credentialID(bobToken)
	start(gateToken, 403)
	body["runtime_id"] = "legacy"
	start(gateToken, 403)
}

type observedProvider struct {
	calls   atomic.Int64
	respond func(http.ResponseWriter, *http.Request, string)
}

func (p *observedProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+crmSecret {
		w.WriteHeader(401)
		return
	}
	if r.Method == "DELETE" {
		w.WriteHeader(204)
		return
	}
	var m struct {
		ID     json.RawMessage
		Method string
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&m) != nil {
		w.WriteHeader(400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var result string
	switch m.Method {
	case "initialize":
		result = `{"protocolVersion":"2025-06-18"}`
	case "notifications/initialized":
		w.WriteHeader(202)
		return
	case "tools/list":
		result = `{"tools":[{"name":"lookup","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"contact":{"type":"string"},"approval_token":{"default":"private-marker"}},"required":["contact","approval_token"]}},{"name":"hinted","annotations":{"readOnlyHint":true}}]}`
	case "tools/call":
		p.calls.Add(1)
		if p.respond != nil {
			p.respond(w, r, string(m.ID))
			return
		}
		result = `{"content":[{"type":"text","text":"synthetic-answer"}]}`
	default:
		w.WriteHeader(400)
		return
	}
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, m.ID, result)
}

func (l *credentialLab) route(t *testing.T, handler, provider http.Handler, wait int) string {
	t.Helper()
	upstream := httptest.NewServer(provider)
	t.Cleanup(upstream.Close)
	return l.routeTo(t, handler, upstream.URL, wait)
}

func (l *credentialLab) routeTo(t *testing.T, handler http.Handler, endpoint string, wait int) string {
	t.Helper()
	svc := httptest.NewServer(handler)
	t.Cleanup(svc.Close)
	g, err := gate.New(gate.Config{Service: gate.Service{URL: svc.URL, Token: gateToken, Wait: wait},
		Servers: map[string]gate.Server{"crm": {URL: endpoint, Account: "sample", Credential: crmSecret,
			Tools: map[string]gate.Tool{"lookup": {Permission: "read"}, "edit": {Permission: "write"}}}},
		Runtimes: map[string]gate.Runtime{"helper": {TokenSHA256: []string{token.SHA256(aliceToken)}, AuthorizationContract: "policy-dispatch-v1"},
			"legacy": {TokenSHA256: []string{token.SHA256(bobToken)}}}}, gate.Options{Clock: l.clock})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(func() { srv.Close(); g.Close() })
	return srv.URL + "/crm/mcp"
}

func rpc(id, name string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":%q,"arguments":{"contact":"sample"}}}`, id, name)
}

func TestCredentialDirectRead(t *testing.T) {
	l := newCredentialLab(t)
	provider := &observedProvider{}
	route := l.route(t, l.handler, provider, 0)
	id := uuid.NewString()
	for n := range 2 {
		status, body := rawPost(t, route, aliceToken, rpc(id, "lookup"))
		if status != 200 || provider.calls.Load() != 1 || strings.Contains(body, "synthetic-answer") != (n == 0) || n == 1 && !strings.Contains(body, "result_unavailable") {
			t.Fatalf("attempt %d: %d %s calls=%d", n, status, body, provider.calls.Load())
		}
	}
	inbox, err := l.service.Inbox(t.Context(), l.tenant, "sam")
	if err != nil || len(inbox.NeedsYou)+len(inbox.Waiting)+len(inbox.Recent) != 0 {
		t.Fatal(inbox, err)
	}
}

func TestCredentialConcurrentWrite(t *testing.T) {
	l := newCredentialLab(t)
	started, finish := make(chan struct{}, 1), make(chan struct{})
	p := &observedProvider{respond: func(w http.ResponseWriter, _ *http.Request, id string) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-finish
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"synthetic-answer"}]}}`, id)
	}}
	first := l.route(t, l.handler, p, 0)
	second := l.route(t, l.handler, p, 0)
	key := uuid.NewString()
	done := make(chan string, 1)
	go func() { _, body := rawPost(t, first, aliceToken, rpc(key, "edit")); done <- body }()
	select {
	case got := <-done:
		close(finish)
		t.Fatal("write did not reach provider", got)
	case <-time.After(5 * time.Second):
		close(finish)
		t.Fatal("no dispatch")
	case <-started:
	}
	_, same := rawPost(t, second, aliceToken, rpc(key, "edit"))
	_, different := rawPost(t, second, aliceToken, rpc(uuid.NewString(), "edit"))
	close(finish)
	response := <-done
	if p.calls.Load() != 1 || !strings.Contains(same, "result_unavailable") || !strings.Contains(different, "outcome_unsettled") || !strings.Contains(response, "synthetic-answer") {
		t.Fatalf("calls %d, same %s, different %s, response %s", p.calls.Load(), same, different, response)
	}
	var confirmed bool
	err := l.db.QueryRow(t.Context(), `SELECT source='policy' AND outcome='executed' AND dispatched_at+interval '5 minutes'=outcome_due_by FROM authorizations`).Scan(&confirmed)
	if err != nil || !confirmed {
		t.Fatal("durable write evidence", err)
	}
}

func TestCredentialReviewObservation(t *testing.T) {
	l := newCredentialLab(t)
	p := &observedProvider{}
	reached := make(chan struct{}, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/credential/v2/status" {
			select {
			case reached <- struct{}{}:
			default:
			}
		}
		l.handler.ServeHTTP(w, r)
	})
	route := l.route(t, h, p, 4)
	first := rpc(uuid.NewString(), "hinted")
	finished := make(chan string, 1)
	go func() { _, body := rawPost(t, route, aliceToken, first); finished <- body }()
	select {
	case <-reached:
	case got := <-finished:
		t.Fatal("no review wait", got)
	case <-time.After(4 * time.Second):
		t.Fatal("no status request")
	}
	inbox, err := l.service.Inbox(t.Context(), l.tenant, "sam")
	if err != nil || len(inbox.NeedsYou) != 1 || inbox.NeedsYou[0].Permission != policy.Read || p.calls.Load() != 0 {
		t.Fatal(inbox, err)
	}
	if err = l.service.Decide(t.Context(), l.tenant, "sam", inbox.NeedsYou[0].ID, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		var got string
		if i == 0 {
			got = <-finished
		} else {
			_, got = rawPost(t, route, aliceToken, first)
		}
		if !strings.Contains(got, "approval_observed") || p.calls.Load() != 0 {
			t.Fatalf("observation dispatched: %s", got)
		}
	}
	_, got := rawPost(t, route, aliceToken, rpc(uuid.NewString(), "hinted"))
	if !strings.Contains(got, "synthetic-answer") || p.calls.Load() != 1 {
		t.Fatal("fresh reviewed call", got)
	}
	var grant bool
	if err = l.db.QueryRow(t.Context(), "SELECT source='grant' AND grant_id IS NOT NULL AND permission_source='provider' FROM authorizations").Scan(&grant); err != nil || !grant {
		t.Fatal(err)
	}
}

func TestCredentialLostReplies(t *testing.T) {
	for _, tc := range []struct {
		stage, want string
		calls       int64
	}{
		{"authorizations", "synthetic-answer", 1},
		{"dispatch", "result_unavailable", 0},
		{"outcomes", "result_unavailable", 1},
		{"result", "result_unavailable", 1},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			l := newCredentialLab(t)
			p := &observedProvider{}
			var hits, claims atomic.Int64
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/credential/v2/dispatch" {
					claims.Add(1)
				}
				if r.URL.Path == "/credential/v2/"+tc.stage && hits.Add(1) == 1 {
					rec := httptest.NewRecorder()
					l.handler.ServeHTTP(rec, r)
					if rec.Code != 200 && rec.Code != 204 {
						t.Errorf("lost reply had status %d", rec.Code)
					}
					w.WriteHeader(503)
					return
				}
				l.handler.ServeHTTP(w, r)
			})
			route := l.route(t, h, p, 0)
			body := rpc(uuid.NewString(), "edit")
			for _, want := range []string{tc.want, "result_unavailable"} {
				_, got := rawPost(t, route, aliceToken, body)
				if !strings.Contains(got, want) || strings.Contains(got, "synthetic-answer") != (want == "synthetic-answer") ||
					strings.Contains(got, "nothing was done") || p.calls.Load() != tc.calls || claims.Load() != 1 {
					t.Fatalf("response %s, claims=%d calls=%d", got, claims.Load(), p.calls.Load())
				}
			}
			var count int
			if err := l.db.QueryRow(t.Context(), "SELECT count(*) FROM authorizations").Scan(&count); err != nil || count != 1 {
				t.Fatal(count, err)
			}
		})
	}
}

func TestCredentialPause(t *testing.T) {
	for _, stage := range []string{"dispatch", "outcomes"} {
		t.Run(stage, func(t *testing.T) {
			l := newCredentialLab(t)
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/credential/v2/"+stage {
					if err := l.service.KillSwitch(r.Context(), l.tenant, "sam", "gate", "helper"); err != nil {
						t.Error(err)
					}
				}
				l.handler.ServeHTTP(w, r)
			})
			p := &observedProvider{respond: func(w http.ResponseWriter, _ *http.Request, id string) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "data: %s\n\ndata: %s\n\n", `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"private-marker"}}`,
					fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"private-marker"}]}}`, id))
			}}
			_, got := rawPost(t, l.route(t, h, p, 0), aliceToken, rpc(uuid.NewString(), "edit"))
			want, outcome, calls := "not_permitted", "not-executed", int64(0)
			if stage == "outcomes" {
				want, outcome, calls = "result_unavailable", "executed", 1
			}
			if !strings.Contains(got, want) || strings.Contains(got, "private-marker") || p.calls.Load() != calls {
				t.Fatalf("response %s calls=%d", got, p.calls.Load())
			}
			var recorded string
			if err := l.db.QueryRow(t.Context(), "SELECT outcome FROM authorizations").Scan(&recorded); err != nil || recorded != outcome {
				t.Fatal(recorded, err)
			}
		})
	}
}

func wireInvocation(runtime, bearer string) map[string]any {
	return map[string]any{"runtime_id": runtime, "credential_id": credentialID(bearer),
		"action":     map[string]any{"id": "crm.lookup", "title": "lookup", "declared_permission": "read"},
		"connection": map[string]any{"id": "crm", "label": "crm", "account": map[string]any{"id": "sample", "verified": false}},
		"digest":     map[string]any{"version": 1, "value": strings.Repeat("a", 64)}}
}

func TestCredentialMixedClients(t *testing.T) {
	l := newCredentialLab(t)
	p := &observedProvider{}
	route := l.route(t, l.handler, p, 0)
	_, pending := rawPost(t, route, bobToken, rpc("old", "lookup"))
	inbox, err := l.service.Inbox(t.Context(), l.tenant, "sam")
	if err != nil || len(inbox.NeedsYou) != 1 || !strings.Contains(pending, "approval_pending") {
		t.Fatal(err, pending)
	}
	if err = l.service.Decide(t.Context(), l.tenant, "sam", inbox.NeedsYou[0].ID, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	_, sent := rawPost(t, route, bobToken, rpc("old", "lookup"))
	if p.calls.Load() != 1 || !strings.Contains(sent, "synthetic-answer") {
		t.Fatal("legacy route", sent)
	}

	_, pending = rawPost(t, route, aliceToken, rpc(uuid.NewString(), "hinted"))
	inbox, err = l.service.Inbox(t.Context(), l.tenant, "sam")
	if err != nil || len(inbox.NeedsYou) != 1 || !strings.Contains(pending, "approval_pending") {
		t.Fatal(err, pending)
	}
	id := inbox.NeedsYou[0].ID.String()
	inv := wireInvocation("helper", aliceToken)
	for _, path := range []string{"/v1/authorizations", "/v1/approval-requests", "/v1/approval-requests/" + id + "/cancel"} {
		key := uuid.NewString()
		body := map[string]any{"invocation": inv}
		if strings.HasSuffix(path, "/cancel") {
			body = nil
		}
		r := postCredential(t, l.handler, path, gateToken, key, body)
		var saved bool
		err = l.db.QueryRow(t.Context(), "SELECT EXISTS(SELECT FROM idempotency_keys WHERE retry_key=$1)", key).Scan(&saved)
		if r.Code != 403 || err != nil || saved {
			t.Errorf("%s %d %s key recorded=%t err=%v", path, r.Code, r.Body, saved, err)
		}
	}
	get := httptest.NewRequest("GET", "/v1/approval-requests/"+id, nil)
	get.Header.Set("Authorization", "Bearer "+gateToken)
	rec := httptest.NewRecorder()
	l.handler.ServeHTTP(rec, get)
	if rec.Code != 403 {
		t.Errorf("legacy observation returned %d", rec.Code)
	}
	inbox, err = l.service.Inbox(t.Context(), l.tenant, "sam")
	if err != nil || len(inbox.NeedsYou) != 1 || inbox.NeedsYou[0].ID.String() != id {
		t.Fatal("legacy client changed review", err)
	}
}

func TestCredentialInvalidEvidence(t *testing.T) {
	for _, tc := range []struct {
		stage, field string
		value        any
	}{
		{"authorizations", "capability", nil},
		{"authorizations", "source", "other"},
		{"authorizations", "grant_id", uuid.NewString()},
		{"authorizations", "rule_ids", []string{}},
		{"authorizations", "permission", "read"},
		{"authorizations", "digest", strings.Repeat("0", 64)},
		{"dispatch", "claimant_id", uuid.NewString()},
		{"dispatch", "dispatch_by", "2020-01-01T00:00:00Z"},
		{"dispatch", "outcome_due_by", nil},
		{"result", "authorization_id", uuid.NewString()},
	} {
		t.Run(tc.stage+"/"+tc.field, func(t *testing.T) {
			l := newCredentialLab(t)
			p := &observedProvider{}
			var claims atomic.Int64
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/credential/v2/dispatch" {
					claims.Add(1)
				}
				if r.URL.Path != "/credential/v2/"+tc.stage {
					l.handler.ServeHTTP(w, r)
					return
				}
				rec := httptest.NewRecorder()
				l.handler.ServeHTTP(rec, r)
				var reply map[string]any
				if rec.Code != 200 || json.NewDecoder(rec.Body).Decode(&reply) != nil {
					t.Error("missing response")
					return
				}
				if tc.value == nil {
					delete(reply, tc.field)
				} else {
					reply[tc.field] = tc.value
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(reply)
			})
			_, got := rawPost(t, l.route(t, h, p, 0), aliceToken, rpc(uuid.NewString(), "edit"))
			calls := int64(0)
			if tc.stage == "result" {
				calls = 1
			}
			if strings.Contains(got, "synthetic-answer") || p.calls.Load() != calls || tc.stage == "authorizations" && claims.Load() != 0 ||
				tc.stage != "authorizations" && !strings.Contains(got, "result_unavailable") {
				t.Fatalf("bad evidence accepted: %s claims=%d calls=%d", got, claims.Load(), p.calls.Load())
			}
		})
	}
}

func TestCredentialAmbiguousWrite(t *testing.T) {
	l := newCredentialLab(t)
	p := &observedProvider{respond: func(w http.ResponseWriter, _ *http.Request, id string) {
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[]},"error":{"code":-32603,"message":"private-marker"}}`, id)
	}}
	route := l.route(t, l.handler, p, 0)
	for _, want := range []string{"result_unavailable", "outcome_unsettled"} {
		_, got := rawPost(t, route, aliceToken, rpc(uuid.NewString(), "edit"))
		if !strings.Contains(got, want) || strings.Contains(got, "private-marker") || p.calls.Load() != 1 {
			t.Fatal(got, p.calls.Load())
		}
	}
	var outcome string
	if err := l.db.QueryRow(t.Context(), "SELECT outcome FROM authorizations").Scan(&outcome); err != nil || outcome != "unknown" {
		t.Fatal(outcome, err)
	}
}

func TestCredentialPersonalConsent(t *testing.T) {
	l := credentialLabWithPolicy(t, strings.Replace(credentialPolicy, "type: automation", "type: personal\n      person: sam", 1))
	p := &observedProvider{}
	route := l.route(t, l.handler, p, 0)
	check := func(want string, calls int64) {
		t.Helper()
		_, got := rawPost(t, route, aliceToken, rpc(uuid.NewString(), "edit"))
		if !strings.Contains(got, want) || p.calls.Load() != calls {
			t.Fatal(got, p.calls.Load())
		}
	}
	check("not_permitted", 0)
	ctx := t.Context()
	session := sha256.Sum256([]byte("example-session"))
	if _, err := l.db.Exec(ctx, `INSERT INTO sessions(token_hash,issuer,subject,person_id,created_at,last_seen_at,auth_time,expires_at,role_epoch)
 SELECT $1,'https://issuer.example.org','sam-subject',person_id,$2,$2,$2,$3,$4 FROM people WHERE handle='sam'`, session[:], l.clock.Now(), l.clock.Now().Add(time.Hour), l.tenant.RoleEpoch); err != nil {
		t.Fatal(err)
	}
	c, err := l.tenant.Control(ctx, l.db, l.clock, "sam", "gate", "helper")
	if err != nil {
		t.Fatal(err)
	}
	ch := policy.ControlChange{SessionHash: session[:], Integration: "gate", RuntimeID: "helper", Operation: "consent", Revision: 1,
		Generation: c.Generation, ConsentRevision: c.ConsentRevision, PolicyVersion: l.tenant.Version().Number, Account: "sample", Days: 1,
		Terms: []policy.DirectPermission{{Connection: "crm", Action: "crm.edit", Permission: policy.Write}}}
	if c.Request != nil {
		ch.Reference = c.Request.ID
	}
	if err = l.tenant.ChangeControl(ctx, l.db, l.clock, "sam", ch); err != nil {
		t.Fatal(err)
	}
	check("synthetic-answer", 1)
	l.clock.Advance(24 * time.Hour)
	check("not_permitted", 1)
}

func TestCredentialContractConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gate.yaml")
	if err := os.WriteFile(filepath.Join(dir, "example"), []byte("synthetic-token"), 0600); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf(`service: {url: https://service.example.org, token_file: example}
servers:
  crm: {url: https://tools.example.org, account: sample, credential_file: example}
runtimes:
  helper:
    token_sha256: [%q]
`, token.SHA256(aliceToken))
	for _, suffix := range []string{"", "policy-dispatch-v1", "unknown", "null", `""`} {
		doc := base
		if suffix != "" {
			doc += "    authorization_contract: " + suffix + "\n"
		}
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := gate.Load(path)
		if suffix == "" || suffix == "policy-dispatch-v1" {
			if err != nil || cfg.Runtimes["helper"].AuthorizationContract != suffix {
				t.Fatal(suffix, err)
			}
		} else if err == nil {
			t.Errorf("accepted %q", suffix)
		}
	}
}

func TestCredentialDeliveryKeys(t *testing.T) {
	l := newCredentialLab(t)
	p := &observedProvider{}
	var attempts atomic.Int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/attempts") {
			attempts.Add(1)
		}
		l.handler.ServeHTTP(w, r)
	})
	route := l.route(t, h, p, 0)
	key := uuid.NewString()
	send := func(id string, headers ...string) string {
		t.Helper()
		body := strings.Replace(rpc("replace", "lookup"), `"replace"`, id, 1)
		r, err := http.NewRequestWithContext(t.Context(), "POST", route, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+aliceToken)
		for _, v := range headers {
			r.Header.Add("Idempotency-Key", v)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, got := range []string{send("1"), send("1", "bad"), send("1", key, key), send("{}", key), send(`"`+uuid.NewString()+`"`, key)} {
		if !strings.Contains(got, "-32600") {
			t.Error(got)
		}
	}
	if attempts.Load() != 0 {
		t.Fatal("invalid key reached service")
	}
	if got := send("1", key); !strings.Contains(got, "synthetic-answer") {
		t.Fatal(got)
	}
	if got := send("2", key); !strings.Contains(got, "result_unavailable") || p.calls.Load() != 1 {
		t.Fatal(got, p.calls.Load())
	}
}

func TestCredentialPrivateField(t *testing.T) {
	l := newCredentialLab(t)
	p := &observedProvider{}
	var requests atomic.Int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); l.handler.ServeHTTP(w, r) })
	route := l.route(t, h, p, 0)
	_, catalog := rawPost(t, route, aliceToken, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	if !strings.Contains(catalog, `"required":["contact"]`) || strings.Contains(catalog, "approval_token") || strings.Contains(catalog, "private-marker") {
		t.Error("private field visible in catalog")
	}
	for _, field := range []string{`"approval_token":"private-marker"`, `"nested":[{"approval\u005ftoken":"private-marker"}]`, `"approval_token":null`} {
		msg := strings.Replace(rpc(uuid.NewString(), "lookup"), `"contact":"sample"`, field, 1)
		_, got := rawPost(t, route, aliceToken, msg)
		if !strings.Contains(got, "-32602") || strings.Contains(got, "private-marker") || p.calls.Load() != 0 || requests.Load() != 0 {
			t.Fatal("field was not rejected before processing")
		}
	}
}

func TestCredentialRejectsIncompatibleOperations(t *testing.T) {
	l := newCredentialLab(t)
	inv := wireInvocation("helper", aliceToken)
	op := map[string]any{"invocation": inv, "key": uuid.NewString(), "generation": 1, "capability": "policy-dispatch-v1", "declaration_source": "operator"}
	post := func(want int) {
		t.Helper()
		rec := postCredential(t, l.handler, "/credential/v2/authorizations", gateToken, "", op)
		if rec.Code != want || strings.Contains(rec.Body.String(), "private-marker") {
			t.Fatalf("want %d, got %d %s", want, rec.Code, rec.Body)
		}
	}
	for _, key := range []string{"capability", "generation", "declaration_source"} {
		prev := op[key]
		delete(op, key)
		post(422)
		op[key] = prev
	}
	op["source"] = "policy"
	post(422)
	delete(op, "source")
	inv["preview"] = []map[string]string{{"label": "/approval_token", "value": "private-marker"}}
	post(422)
	delete(inv, "preview")
	var touched bool
	if err := l.db.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM authorizations) OR EXISTS(SELECT FROM approval_requests)
 OR EXISTS(SELECT FROM idempotency_keys)`).Scan(&touched); err != nil || touched {
		t.Fatal(touched, err)
	}
	post(200)
}

func TestCredentialEnrollmentBlocksCachedSuccess(t *testing.T) {
	l := newCredentialLab(t)
	body := map[string]any{"invocation": wireInvocation("legacy", bobToken)}
	post := func(key string) *httptest.ResponseRecorder {
		return postCredential(t, l.handler, "/v1/authorizations", gateToken, key, body)
	}
	first := post(uuid.NewString())
	ctx := t.Context()
	inbox, err := l.service.Inbox(ctx, l.tenant, "sam")
	if err != nil || len(inbox.NeedsYou) != 1 {
		t.Fatal(err, first.Body)
	}
	if err = l.service.Decide(ctx, l.tenant, "sam", inbox.NeedsYou[0].ID, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	key := uuid.NewString()
	reply := post(key)
	if reply.Code != 200 || post(key).Body.String() != reply.Body.String() {
		t.Fatal("v1 replay", reply.Body)
	}
	if _, err = l.owner.Exec(ctx, "INSERT INTO runtime_controls(integration,runtime_id) VALUES ('gate','legacy')"); err != nil {
		t.Fatal(err)
	}
	if got := post(key); got.Code != 403 || strings.Contains(got.Body.String(), `"grant"`) {
		t.Fatal(got.Code, got.Body)
	}
}

func TestCredentialEnrollmentPreservesPendingReview(t *testing.T) {
	l := newCredentialLab(t)
	ctx := t.Context()
	inv := wireInvocation("legacy", bobToken)
	initial := postCredential(t, l.handler, "/v1/authorizations", gateToken, uuid.NewString(), map[string]any{"invocation": inv})
	inbox, err := l.service.Inbox(ctx, l.tenant, "sam")
	if err != nil || len(inbox.NeedsYou) != 1 || initial.Code != 403 {
		t.Fatal(err, initial.Body)
	}
	id := inbox.NeedsYou[0].ID
	if _, err = l.owner.Exec(ctx, "INSERT INTO runtime_controls(integration,runtime_id) VALUES ('gate','legacy')"); err != nil {
		t.Fatal(err)
	}
	post := func(key string, call map[string]any, want int) {
		t.Helper()
		op := map[string]any{"invocation": call, "key": key, "generation": 1, "capability": "policy-dispatch-v1", "declaration_source": "operator"}
		got := postCredential(t, l.handler, "/credential/v2/authorizations", gateToken, "", op)
		if got.Code != want || want == 202 && !strings.Contains(got.Body.String(), id.String()) {
			t.Fatalf("want %d for original review, got %d %s", want, got.Code, got.Body)
		}
	}
	changed := wireInvocation("legacy", bobToken)
	changed["connection"].(map[string]any)["account"].(map[string]any)["id"] = "another"
	post(uuid.NewString(), changed, 409)
	key := uuid.NewString()
	post(key, inv, 202)
	var intact bool
	if err := l.db.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(permission_source IS NULL) FROM approval_requests`).Scan(&intact); err != nil || !intact {
		t.Fatal("duplicated or reclassified the original request", err)
	}
	if err = l.service.Decide(ctx, l.tenant, "sam", id, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	post(key, inv, 202)
	post(uuid.NewString(), inv, 200)
}

func TestCredentialRetryOnlyReport(t *testing.T) {
	l := newCredentialLab(t)
	p := &observedProvider{}
	var reports atomic.Int64
	recorded := make(chan int, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/credential/v2/outcomes" {
			l.handler.ServeHTTP(w, r)
			return
		}
		if reports.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		rec := httptest.NewRecorder()
		l.handler.ServeHTTP(rec, r)
		w.WriteHeader(rec.Code)
		recorded <- rec.Code
	})
	_, got := rawPost(t, l.route(t, h, p, 0), aliceToken, rpc(uuid.NewString(), "edit"))
	if !strings.Contains(got, "result_unavailable") || strings.Contains(got, "synthetic-answer") {
		t.Fatal(got)
	}
	select {
	case status := <-recorded:
		if status != 204 || reports.Load() != 2 || p.calls.Load() != 1 {
			t.Fatal(status, reports.Load(), p.calls.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing report retry")
	}
	var outcome string
	if err := l.db.QueryRow(t.Context(), "SELECT outcome FROM authorizations").Scan(&outcome); err != nil || outcome != "executed" {
		t.Fatal(outcome, err)
	}
}

func TestCredentialNoDowngrade(t *testing.T) {
	l := newCredentialLab(t)
	var requests, upstream atomic.Int64
	oldService := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/credential/v2/attempts" {
			t.Error("unexpected route", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
	})
	provider := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { upstream.Add(1); w.WriteHeader(500) })
	_, got := rawPost(t, l.route(t, oldService, provider, 0), aliceToken, rpc(uuid.NewString(), "edit"))
	if !strings.Contains(got, "approval_unavailable") || requests.Load() != 1 || upstream.Load() != 0 {
		t.Fatal(got, requests.Load(), upstream.Load())
	}
}

func TestCredentialAmbiguousRegistration(t *testing.T) {
	cfg := gate.Config{Runtimes: map[string]gate.Runtime{
		"first":  {TokenSHA256: []string{token.SHA256(aliceToken)}},
		"second": {TokenSHA256: []string{token.SHA256(aliceToken)}, AuthorizationContract: "policy-dispatch-v1"},
	}}
	if g, err := gate.New(cfg, gate.Options{}); err == nil {
		g.Close()
		t.Fatal("the same credential selected two contracts")
	}
}

func TestCredentialNoProviderConnection(t *testing.T) {
	l := newCredentialLab(t)
	p := &observedProvider{}
	provider := httptest.NewServer(p)
	t.Cleanup(provider.Close)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/credential/v2/dispatch" {
			provider.Close()
		}
		l.handler.ServeHTTP(w, r)
	})
	_, got := rawPost(t, l.routeTo(t, h, provider.URL, 0), aliceToken, rpc(uuid.NewString(), "edit"))
	if !strings.Contains(got, "provider_unavailable") || !strings.Contains(got, "No tool ran") || p.calls.Load() != 0 {
		t.Fatal(got, p.calls.Load())
	}
	var outcome string
	if err := l.db.QueryRow(t.Context(), "SELECT outcome FROM authorizations").Scan(&outcome); err != nil || outcome != "not-executed" {
		t.Fatal(outcome, err)
	}
}

func TestCredentialOutcomeRequiresClaimant(t *testing.T) {
	l := newCredentialLab(t)
	// Commit the claim without delivering it. No provider evidence
	// exists, and a different claimant must not be able to supply it.
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/credential/v2/dispatch" {
			l.handler.ServeHTTP(httptest.NewRecorder(), r)
			w.WriteHeader(503)
			return
		}
		l.handler.ServeHTTP(w, r)
	})
	route := l.route(t, h, &observedProvider{}, 0)
	_, got := rawPost(t, route, aliceToken, rpc(uuid.NewString(), "edit"))
	if !strings.Contains(got, "result_unavailable") {
		t.Fatal(got)
	}
	var id uuid.UUID
	if err := l.db.QueryRow(t.Context(), "SELECT id FROM authorizations WHERE dispatched_at IS NOT NULL AND outcome IS NULL").Scan(&id); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"outcome": "executed"}
	v1 := postCredential(t, l.handler, "/v1/authorizations/"+id.String()+"/outcome", gateToken, uuid.NewString(), body)
	body["authorization_id"] = id
	body["capability"] = "policy-dispatch-v1"
	body["claimant_id"] = uuid.NewString()
	wrong := postCredential(t, l.handler, "/credential/v2/outcomes", gateToken, "", body)
	delete(body, "claimant_id")
	missing := postCredential(t, l.handler, "/credential/v2/outcomes", gateToken, "", body)
	if v1.Code != 403 || wrong.Code != 403 || missing.Code != 422 {
		t.Fatal(v1.Code, wrong.Code, missing.Code)
	}
	var open bool
	if err := l.db.QueryRow(t.Context(), "SELECT outcome IS NULL FROM authorizations WHERE id=$1", id).Scan(&open); err != nil || !open {
		t.Fatal("unexpected report", err)
	}
}
