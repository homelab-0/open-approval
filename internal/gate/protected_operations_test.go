package gate_test

import (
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
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
	"github.com/homelab-0/open-approval/internal/workload"
)

const enrolledPolicy = `tenant: example
runtime_revision: 1
people:
  jo: {subject: jo-subject}
  sam: {subject: sam-subject}
  pat: {subject: pat-subject}
admins: [jo]
integrations:
  tools:
    gate_spiffe_id: spiffe://example.org/gate
runtimes:
  tools:
    report:
      type: automation
      workload:
        spiffe_id: spiffe://example.org/report
        binding_id: reports
        assignment_revision: 1
        route: crm
        account: sample
        actions: [crm.lookup, crm.edit, crm.review]
        ceiling: write
rules:
  - id: search
    match: {integration: tools, runtime: report, connection: crm, action: crm.lookup, permission: read}
    approval: none
  - id: edit
    match: {integration: tools, runtime: report, connection: crm, action: crm.edit, permission: write}
    approval: none
  - id: fallback
    match: {integration: tools, runtime: report, connection: crm}
    approval: review_unlisted
    requirements: [[jo]]
`

const dedicatedBinding = `  report:
    spiffe_id: spiffe://example.org/report
    binding_id: reports
    assignment_revision: 1
    authorization_contract: policy-dispatch-v1
    route: crm
`

type protectedLab struct {
	integration       *policy.Integration
	owner             *pgx.Conn
	db                *pgxpool.Pool
	tenant            *policy.Tenant
	svc               *approval.Service
	handler           http.Handler
	provider          *observedProvider
	serviceID, gateID *workload.SPIFFE
}

func operationStack(t *testing.T, doc string, service, gateIdentity *workload.SPIFFE, sessions *approval.SessionAuthority, runtimes ...string) *protectedLab {
	t.Helper()
	ctx := t.Context()
	dsn := pgtest.NewDatabase(t)
	pool := pgtest.ContractPool(t, dsn)
	owner, err := pgx.Connect(ctx, pgtest.OwnerURL(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close(ctx) })
	if _, err = owner.Exec(ctx, "INSERT INTO authorization_minimum DEFAULT VALUES"); err != nil {
		t.Fatal(err)
	}
	now := clock.Real{}
	live, err := policy.NewOperationLive(ctx, []byte(doc), policy.LiveOptions{DeploymentIssuer: "https://issuer.example.org", Clock: now, Pool: pool, SessionIdle: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range runtimes {
		if _, err = owner.Exec(ctx, "INSERT INTO runtime_controls(integration,runtime_id) VALUES ('tools',$1)", id); err != nil {
			t.Fatal(err)
		}
	}
	tenant, _ := live.Current().Tenant("example")
	svc := approval.New(pool, now, approval.Options{MaxPendingPerRuntime: 8, Sessions: sessions, ProtectedOperations: true})
	public, _ := url.Parse("https://approval.example.org")
	deps := api.Deps{Service: svc, Policies: live, Clock: now, Pool: pool, PublicURL: public, Log: slog.New(slog.DiscardHandler)}
	h := api.ProtectedHandler(deps, service, serviceID)
	i, _ := live.Current().IntegrationByGate(gateID)
	return &protectedLab{integration: i, owner: owner, db: pool, tenant: tenant, svc: svc, handler: h, provider: &observedProvider{}, serviceID: service, gateID: gateIdentity}
}

func (l *protectedLab) start(t *testing.T, h http.Handler, bindings string, peers ...string) (*gate.Protected, string) {
	t.Helper()
	service := protectedServer(t, l.serviceID, h)
	p, err := gate.NewProtected(l.gateID, service, serviceID, gate.ProtectedOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(raw), "oa_ref") || strings.Contains(string(raw), "claimant_id") ||
			strings.Contains(string(raw), "approval_token") || r.Header.Get("Mcp-Session-Id") != "" {
			t.Error("unexpected provider metadata")
			w.WriteHeader(400)
			return
		}
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		l.provider.ServeHTTP(w, r)
	}))
	t.Cleanup(provider.Close)
	dir := t.TempDir()
	cfg := fmt.Sprintf(`bindings:
%sservers:
  crm:
    url: %s
    account: sample
    credential_file: provider
    tools:
      lookup: {permission: read}
      edit: {permission: write}
      review: {permission: write}
`, bindings, provider.URL)
	for name, data := range map[string]string{"routes.yaml": cfg, "provider": crmSecret} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = p.Activate(filepath.Join(dir, "routes.yaml"), peers); err != nil {
		t.Fatal(err)
	}
	return p, protectedServer(t, l.gateID, p)
}

func protectedPost(t *testing.T, client *http.Client, endpoint, body string) (int, string) {
	t.Helper()
	res, err := client.Post(endpoint, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(raw)
}

func TestEnrolledDedicated(t *testing.T) {
	peers := newProtectedPeers(t)
	l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil, "report")
	p, endpoint := l.start(t, l.handler, dedicatedBinding, callerID)
	if !p.Ready(t.Context()) {
		t.Fatal("enrolled route not ready")
	}
	_, replica := l.start(t, l.handler, dedicatedBinding, callerID)
	for n, name := range []string{"lookup", "edit"} {
		body := rpc(uuid.NewString(), name)
		for _, tc := range []struct{ address, want string }{{endpoint, "synthetic-answer"}, {replica, "result_unavailable"}} {
			code, got := protectedPost(t, peers.caller, tc.address+"/crm/mcp", body)
			if code != 200 || !strings.Contains(got, tc.want) || l.provider.calls.Load() != int64(n+1) {
				t.Fatalf("%s: %d %s, calls=%d", name, code, got, l.provider.calls.Load())
			}
		}
	}
	inbox, err := l.svc.Inbox(t.Context(), l.tenant, "jo")
	if err != nil || len(inbox.NeedsYou)+len(inbox.Waiting)+len(inbox.Recent) != 0 {
		t.Fatal(inbox, err)
	}
	var count int
	err = l.db.QueryRow(t.Context(), `SELECT count(*) FROM authorizations WHERE source='policy' AND grant_id IS NULL
        AND dispatched_at IS NOT NULL AND gate_id=$1 AND cardinality(policy_rule_ids)=1 AND
        (permission='read' OR outcome='executed' AND outcome_due_by=dispatched_at+interval '5 minutes')`, gateID).Scan(&count)
	if err != nil || count != 2 {
		t.Fatal("durable workload evidence", count, err)
	}
}

func TestEnrolledReview(t *testing.T) {
	peers := newProtectedPeers(t)
	l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil, "report")
	_, endpoint := l.start(t, l.handler, dedicatedBinding, callerID)
	check := func(key, want string, calls int64) {
		t.Helper()
		code, body := protectedPost(t, peers.caller, endpoint+"/crm/mcp", rpc(key, "review"))
		if code != 200 || !strings.Contains(body, want) || l.provider.calls.Load() != calls {
			t.Fatal(code, body, l.provider.calls.Load())
		}
	}
	id := uuid.NewString()
	check(id, "approval_pending", 0)
	inbox, err := l.svc.Inbox(t.Context(), l.tenant, "jo")
	if err != nil || len(inbox.NeedsYou) != 1 {
		t.Fatal(inbox, err)
	}
	if err = l.svc.Decide(t.Context(), l.tenant, "jo", inbox.NeedsYou[0].ID, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	check(id, "approval_observed", 0)
	key := uuid.NewString()
	check(key, "synthetic-answer", 1)
	check(key, "result_unavailable", 1)
	var grant bool
	if err = l.db.QueryRow(t.Context(), `SELECT source='grant' AND grant_id IS NOT NULL AND outcome='executed' FROM authorizations`).Scan(&grant); err != nil || !grant {
		t.Fatal(grant, err)
	}
}

func TestEnrolledReplies(t *testing.T) {
	peers := newProtectedPeers(t)
	for _, tc := range []struct {
		stage, first, retry string
		calls               int64
	}{
		{"authorizations", "approval_unavailable", "synthetic-answer", 0},
		{"dispatch", "result_unavailable", "result_unavailable", 0},
		{"outcomes", "result_unavailable", "result_unavailable", 1},
		{"result", "result_unavailable", "result_unavailable", 1},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil, "report")
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v2/"+tc.stage {
					l.handler.ServeHTTP(w, r)
					return
				}
				rec := httptest.NewRecorder()
				l.handler.ServeHTTP(rec, r)
				if rec.Code != 200 && rec.Code != 204 {
					t.Error("expected committed stage", rec.Code)
				}
				w.WriteHeader(503)
			})
			_, endpoint := l.start(t, h, dedicatedBinding, callerID)
			_, replica := l.start(t, l.handler, dedicatedBinding, callerID)
			body := rpc(uuid.NewString(), "edit")
			_, got := protectedPost(t, peers.caller, endpoint+"/crm/mcp", body)
			if !strings.Contains(got, tc.first) || strings.Contains(got, "synthetic-answer") || l.provider.calls.Load() != tc.calls {
				t.Fatal(got, l.provider.calls.Load())
			}
			_, got = protectedPost(t, peers.caller, replica+"/crm/mcp", body)
			calls := tc.calls
			if tc.retry == "synthetic-answer" {
				calls++
			}
			if !strings.Contains(got, tc.retry) || l.provider.calls.Load() != calls {
				t.Fatal(got, l.provider.calls.Load())
			}
			var n int
			if err := l.db.QueryRow(t.Context(), "SELECT count(*) FROM authorizations").Scan(&n); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		})
	}
}

func TestEnrolledCutover(t *testing.T) {
	peers := newProtectedPeers(t)
	l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil)
	old := strings.Replace(dedicatedBinding, "    authorization_contract: policy-dispatch-v1\n", "", 1)
	_, legacy := l.start(t, l.handler, old, callerID)
	next, enrolled := l.start(t, l.handler, dedicatedBinding, callerID)
	if next.Ready(t.Context()) {
		t.Fatal("ready before enrollment")
	}
	key := uuid.NewString()
	_, pending := protectedPost(t, peers.caller, legacy+"/crm/mcp", rpc(key, "review"))
	if !strings.Contains(pending, "approval_pending") {
		t.Fatal(pending)
	}
	if _, err := l.owner.Exec(t.Context(), "INSERT INTO runtime_controls(integration,runtime_id) VALUES ('tools','report')"); err != nil {
		t.Fatal(err)
	}
	if !next.Ready(t.Context()) {
		t.Fatal("not ready after enrollment")
	}
	for _, endpoint := range []string{legacy, enrolled} {
		_, got := protectedPost(t, peers.caller, endpoint+"/crm/mcp", rpc(key, "lookup"))
		if !strings.Contains(got, "not_permitted") || l.provider.calls.Load() != 0 {
			t.Fatalf("old operation reused: %s", got)
		}
	}
	_, got := protectedPost(t, peers.caller, legacy+"/crm/mcp", rpc(uuid.NewString(), "review"))
	if !strings.Contains(got, "not_permitted") {
		t.Fatal("old client accepted", got)
	}
	var count int
	if err := l.db.QueryRow(t.Context(), `SELECT count(*) FROM protected_attempts`).Scan(&count); err != nil || count != 1 {
		t.Fatal("attempts", count, err)
	}
}

func TestEnrolledInput(t *testing.T) {
	peers := newProtectedPeers(t)
	l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil, "report")
	_, endpoint := l.start(t, l.handler, dedicatedBinding, callerID)
	msg := strings.Replace(rpc(uuid.NewString(), "lookup"), `"contact":"sample"`, `"nested":{"approval\u005ftoken":"private-marker"}`, 1)
	_, got := protectedPost(t, peers.caller, endpoint+"/crm/mcp", msg)
	if strings.Contains(got, "private-marker") || !strings.Contains(got, "error") || l.provider.calls.Load() != 0 {
		t.Fatal(got)
	}
	var count int
	if err := l.db.QueryRow(t.Context(), "SELECT count(*) FROM protected_attempts").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
}

func TestEnrolledTransientFailure(t *testing.T) {
	peers := newProtectedPeers(t)
	for _, stage := range []string{"attempts", "outcomes"} {
		t.Run(stage, func(t *testing.T) {
			l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil, "report")
			var seen atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/"+stage && seen.Add(1) == 1 {
					w.WriteHeader(503)
					return
				}
				l.handler.ServeHTTP(w, r)
			})
			_, endpoint := l.start(t, h, dedicatedBinding, callerID)
			_, got := protectedPost(t, peers.caller, endpoint+"/crm/mcp", rpc(uuid.NewString(), "edit"))
			if stage == "attempts" {
				if !strings.Contains(got, "approval_unavailable") || l.provider.calls.Load() != 0 {
					t.Fatal(got)
				}
				return
			}
			if !strings.Contains(got, "result_unavailable") || strings.Contains(got, "synthetic-answer") || l.provider.calls.Load() != 1 || seen.Load() != 2 {
				t.Fatal(got, l.provider.calls.Load(), seen.Load())
			}
			var recorded bool
			if err := l.db.QueryRow(t.Context(), "SELECT outcome='executed' FROM authorizations").Scan(&recorded); err != nil || !recorded {
				t.Fatal(recorded, err)
			}
		})
	}
}

func TestEnrolledServiceReady(t *testing.T) {
	peers := newProtectedPeers(t)
	l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil, "report")
	ctx := t.Context()
	if !l.svc.WorkloadReady(ctx, l.integration, nil) {
		t.Fatal("no service endpoint for an entirely enrolled deployment")
	}
	legacy := approval.New(l.db, clock.Real{}, approval.Options{})
	if legacy.WorkloadReady(ctx, l.integration, nil) {
		t.Fatal("legacy-only service advertised enrolled work")
	}
	if err := l.svc.KillSwitch(ctx, l.tenant, "jo", "tools", "report"); err != nil {
		t.Fatal(err)
	}
	if l.svc.WorkloadReady(ctx, l.integration, nil) {
		t.Fatal("only Runtime is paused")
	}
}

func TestEnrolledProtocol(t *testing.T) {
	peers := newProtectedPeers(t)
	l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil, "report")
	cfg, err := peers.gate.ClientTLS(serviceID)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	server := protectedServer(t, l.serviceID, l.handler)
	post := func(op string, msg any, want int) map[string]any {
		t.Helper()
		b, err := json.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		code, raw := protectedPost(t, client, server+"/v2/"+op, string(b))
		if code != want {
			t.Fatalf("%s got %d %s, want %d", op, code, raw, want)
		}
		var out map[string]any
		if code == 200 || code == 202 {
			if err := json.Unmarshal([]byte(raw), &out); err != nil || out["capability"] != "policy-dispatch-v1" {
				t.Fatal(err, out)
			}
		}
		return out
	}
	inv := protected.Invocation{Runtime: "report", Connection: "crm", Account: "sample", Action: "crm.review", Permission: "write", Digest: strings.Repeat("e", 64)}
	now := time.Now().UTC()
	evidence := protected.Evidence{Origin: callerID, Route: "crm", Binding: "reports", Revision: 1, Audience: serviceID, Attempt: uuid.New(),
		Verified: now, Expires: now.Add(25 * time.Second), Digest: protected.Hash(inv)}
	key := uuid.NewString()
	body := map[string]any{"key": key, "invocation": inv, "evidence": evidence, "generation": 1}
	post("authorizations", body, 403)
	body["capability"] = "review-only"
	post("authorizations", body, 403)
	body["capability"] = "policy-dispatch-v1"
	body["source"] = "policy"
	post("authorizations", body, 403)
	delete(body, "source")
	body["generation"] = 2
	post("authorizations", body, 403)
	body["generation"] = 1
	var touched bool
	err = l.db.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM protected_attempts) OR EXISTS(SELECT FROM approval_requests)
 OR EXISTS(SELECT FROM authorizations) OR EXISTS(SELECT FROM review_operations)`).Scan(&touched)
	if err != nil || touched {
		t.Fatal("incompatible call changed state", err)
	}
	review := post("authorizations", body, 202)
	if review["state"] != "pending" || review["key"] != key || review["authorization_id"] != nil {
		t.Fatal(review)
	}
	evidence.Attempt = uuid.New()
	body["evidence"] = evidence
	body["request_id"] = review["request_id"]
	status := post("status", body, 200)
	if status["state"] != "pending" || status["request_id"] != review["request_id"] || status["authorization_id"] != nil {
		t.Fatal(status)
	}
	request, err := uuid.Parse(review["request_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if err = l.svc.Decide(t.Context(), l.tenant, "jo", request, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	evidence.Attempt = uuid.New()
	body["evidence"] = evidence
	status = post("status", body, 200)
	if status["state"] != "approved" || status["authorization_id"] != nil {
		t.Fatal(status)
	}
	delete(body, "request_id")
	body["key"] = uuid.NewString()
	evidence.Attempt = uuid.New()
	body["evidence"] = evidence
	auth := post("authorizations", body, 200)
	if auth["source"] != "grant" || auth["grant_id"] == nil || auth["rule_ids"] != nil || auth["outcome_due_by"] != nil {
		t.Fatal(auth)
	}
	body["authorization_id"] = auth["authorization_id"]
	evidence.Attempt = uuid.New()
	body["evidence"] = evidence
	post("dispatch", body, 403)
	claimant := uuid.NewString()
	body["claimant_id"] = claimant
	claim := post("dispatch", body, 200)
	if claim["outcome_due_by"] == nil || claim["claimant_id"] != claimant {
		t.Fatal(claim)
	}
	post("dispatch", body, 409)
	report := map[string]any{"authorization_id": auth["authorization_id"], "outcome": "executed"}
	post("outcomes", report, 403)
	report["capability"] = "policy-dispatch-v1"
	report["claimant_id"] = uuid.NewString()
	post("outcomes", report, 403)
	report["claimant_id"] = claimant
	post("outcomes", report, 204)
	post("outcomes", report, 204)
	evidence.Attempt = uuid.New()
	body["evidence"] = evidence
	body["claimant_id"] = uuid.NewString()
	post("result", body, 409)
	body["claimant_id"] = claimant
	post("result", body, 200)
}

func TestEnrolledStandingDelegation(t *testing.T) {
	peers := newProtectedPeers(t)
	personal := func(s string) string {
		s = strings.ReplaceAll(s, "report", "sam")
		s = strings.ReplaceAll(s, "spiffe://example.org/sam", callerID)
		return strings.Replace(s, "type: automation", "type: personal\n      person: sam", 1)
	}
	l := operationStack(t, personal(enrolledPolicy), peers.service, peers.gate, nil, "sam")
	admin, owner := l.login(t, "jo"), l.login(t, "sam")
	delegation := l.delegate(t, "sam", admin, owner)
	binding := personal(dedicatedBinding) + "    delegation_id: " + delegation + "\n"
	_, endpoint := l.start(t, l.handler, binding, callerID)
	check := func(name, want string, calls int64) {
		t.Helper()
		_, got := protectedPost(t, peers.caller, endpoint+"/crm/mcp", rpc(uuid.NewString(), name))
		if !strings.Contains(got, want) || l.provider.calls.Load() != calls {
			t.Fatal(name, got, l.provider.calls.Load())
		}
	}
	check("edit", "not_permitted", 0)
	l.consent(t, "sam", owner)
	check("lookup", "not_permitted", 0)
	check("edit", "synthetic-answer", 1)
	ctx := t.Context()
	view, err := l.tenant.Control(ctx, l.db, clock.Real{}, "sam", "tools", "sam")
	if err != nil || len(view.Direct) != 1 {
		t.Fatal(err)
	}
	err = l.tenant.ChangeControl(ctx, l.db, clock.Real{}, "sam", policy.ControlChange{SessionHash: owner, Operation: "withdraw", Integration: "tools",
		RuntimeID: "sam", Revision: 1, Generation: view.Generation, ConsentRevision: view.ConsentRevision, Reference: view.Direct[0].ID, PolicyVersion: l.tenant.Version().Number})
	if err != nil {
		t.Fatal(err)
	}
	check("edit", "not_permitted", 1)
	var ok bool
	if err = l.db.QueryRow(ctx, `SELECT delegation_id::text=$1 AND direct_consent_id IS NOT NULL AND originating_session IS NULL
         AND outcome='executed' FROM authorizations`, delegation).Scan(&ok); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

func TestEnrolledConcurrentWrite(t *testing.T) {
	peers := newProtectedPeers(t)
	l := operationStack(t, enrolledPolicy, peers.service, peers.gate, nil, "report")
	active := make(chan struct{}, 1)
	release := make(chan struct{})
	l.provider.respond = func(w http.ResponseWriter, r *http.Request, id string) {
		select {
		case active <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"synthetic-answer"}]}}`, id)
	}
	_, first := l.start(t, l.handler, dedicatedBinding, callerID)
	_, second := l.start(t, l.handler, dedicatedBinding, callerID)
	done := make(chan string, 1)
	key := uuid.NewString()
	go func() {
		res, err := peers.caller.Post(first+"/crm/mcp", "application/json", strings.NewReader(rpc(key, "edit")))
		if err != nil {
			done <- err.Error()
			return
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		done <- string(data)
	}()
	var same, different string
	func() {
		defer close(release)
		select {
		case got := <-done:
			t.Fatal("write did not reach provider", got)
		case <-time.After(5 * time.Second):
			t.Fatal("no provider dispatch")
		case <-active:
		}
		_, same = protectedPost(t, peers.caller, second+"/crm/mcp", rpc(key, "edit"))
		_, different = protectedPost(t, peers.caller, second+"/crm/mcp", rpc(uuid.NewString(), "edit"))
	}()
	if got := <-done; !strings.Contains(got, "synthetic-answer") || !strings.Contains(same, "result_unavailable") ||
		!strings.Contains(different, "outcome_unsettled") || l.provider.calls.Load() != 1 {
		t.Fatal(got, same, different, l.provider.calls.Load())
	}
}
