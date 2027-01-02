package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/app"

	"github.com/jackc/pgx/v5"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
)

const protectedPolicy = `
tenant: lab
people:
  sam: {subject: sam-subject}
  alice: {subject: alice-subject}
admins: [sam]
integrations:
  tools:
    gate_spiffe_id: ` + gateIdentity + `
runtime_revision: 1
runtimes:
  tools:
    report:
      type: automation
      workload:
        spiffe_id: ` + dedicatedIdentity + `
        binding_id: reports
        assignment_revision: 1
        route: crm
        account: sample
        actions: [crm.lookup, crm.update]
        ceiling: write
rules:
  - match: {action: "crm.*"}
    requirements: [[sam]]
`

func protectedLab(t *testing.T, document string) (*oatest.Instance, *http.Client) {
	t.Helper()
	ca := spiffetest.NewCA(t)
	socket := spiffetest.Start(t, ca.Issue(t, serviceIdentity, time.Now().Add(time.Hour)))
	oa := oatest.Start(t, document, oatest.WithEnv("OA_WORKLOAD_ADDR", "127.0.0.1:0"), oatest.WithEnv("SPIFFE_ENDPOINT_SOCKET", socket.Endpoint), oatest.WithEnv("OA_SPIFFE_ID", serviceIdentity), oatest.WithEnv("OA_SPIFFE_PEERS", gateIdentity))
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	return oa, identityClient(t, ca, gateIdentity, serviceIdentity)
}

func evidence(key string) map[string]any {
	now := time.Now().UTC()
	digest := oatest.Hash("lookup")
	inv := protected.Invocation{Runtime: "report", Connection: "crm", Account: "sample", Action: "crm.lookup", Permission: "read", Digest: digest}
	return map[string]any{
		"key":        key,
		"invocation": map[string]any{"runtime_id": "report", "connection": "crm", "account": "sample", "action": "crm.lookup", "permission": "read", "digest": digest},
		"evidence":   map[string]any{"attempt_id": uuid.NewString(), "origin": dedicatedIdentity, "binding_id": "reports", "assignment_revision": 1, "route": "crm", "audience": serviceIdentity, "verified_at": now, "expires_at": now.Add(time.Minute), "digest": protected.Hash(inv)},
	}
}

func protectedPost(t *testing.T, c *http.Client, oa *oatest.Instance, path string, in any, want int) map[string]any {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), "POST", oa.WorkloadURL+"/v2/"+path, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != want {
		t.Fatalf("%s got %d want %d: %s %v", path, res.StatusCode, want, body, err)
	}
	if want >= 400 && (strings.Contains(string(body), "request_id") || strings.Contains(string(body), "authorization_id") || strings.Contains(string(body), "/requests/")) {
		t.Fatalf("disclosure: %s", body)
	}
	var out map[string]any
	if want < 400 && len(body) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestProtectedAutomationAdmission(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	bad := evidence("spoof")
	bad["evidence"].(map[string]any)["origin"] = gateIdentity
	protectedPost(t, c, oa, "approval-requests", bad, 403)
	out := protectedPost(t, c, oa, "approval-requests", evidence("ask"), 200)
	id := uuid.MustParse(out["request_id"].(string))
	if out["state"] != "pending" {
		t.Fatal(out)
	}
	if page := decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: id}, "approve"); page.Text("state") != "Approved" {
		t.Fatal(page.Text("state"))
	}
}

func TestProtectedObservationCannotSpendOrCrossBindings(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	peer := oa.Replica()
	waitFor(t, func() bool { return probe(t, peer, "/readyz/identity") == 200 })
	open := protectedPost(t, c, oa, "approval-requests", evidence("create"), 200)
	id := open["request_id"].(string)
	lookup := evidence("watch")
	lookup["request_id"] = id
	protectedPost(t, c, peer, "status", lookup, 200)
	for _, path := range []string{"status", "cancel"} {
		wrong := evidence("bad-" + path)
		wrong["request_id"] = id
		wrong["evidence"].(map[string]any)["assignment_revision"] = 2
		protectedPost(t, c, oa, path, wrong, 403)
	}
	short := evidence("short")
	short["request_id"] = id
	short["wait_seconds"] = 1
	short["evidence"].(map[string]any)["expires_at"] = time.Now().Add(120 * time.Millisecond)
	protectedPost(t, c, peer, "status", short, 403)
	decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(id)}, "approve")
	got := protectedPost(t, c, peer, "status", lookup, 200)
	if got["state"] != "approved" || got["authorization_id"] != nil {
		t.Fatal(got)
	}
	for _, event := range oa.AuditEvents() {
		if event["type"] == "grant.consumed" {
			t.Fatal("observation consumed grant")
		}
	}
}

func TestProtectedCancellationRequiresExactInvocation(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	id := protectedPost(t, c, oa, "approval-requests", evidence("create"), 200)["request_id"]
	cancel := evidence("cancel")
	cancel["request_id"] = id
	cancel["invocation"].(map[string]any)["digest"] = oatest.Hash("other")
	protectedPost(t, c, oa, "cancel", cancel, 403)
	for range 2 {
		cancel = evidence("cancel")
		cancel["request_id"] = id
		if out := protectedPost(t, c, oa, "cancel", cancel, 200); out["state"] != "cancelled" {
			t.Fatal(out)
		}
	}
}

func TestProtectedReplicasRecoverOnceAndOwnOneDispatch(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	peer := oa.Replica()
	waitFor(t, func() bool { return probe(t, peer, "/readyz/identity") == 200 })
	opened := protectedPost(t, c, oa, "authorizations", evidence("first"), 200)
	id := uuid.MustParse(opened["request_id"].(string))
	decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: id}, "approve")
	// Repeating the original operation can only observe the request.
	again := protectedPost(t, c, peer, "authorizations", evidence("first"), 200)
	if again["state"] != "approved" || again["authorization_id"] != nil {
		t.Fatal(again)
	}
	wrong := evidence("spend")
	wrong["evidence"].(map[string]any)["binding_id"] = "other"
	protectedPost(t, c, peer, "authorizations", wrong, 403)
	type response struct {
		status int
		auth   string
	}
	race := func(op string, auth string) []response {
		t.Helper()
		results := make(chan response, 6)
		for n := range 6 {
			body := evidence("spend")
			if auth != "" {
				body["authorization_id"] = auth
			}
			target := []*oatest.Instance{oa, peer}[n%2]
			b, _ := json.Marshal(body)
			go func() {
				req, _ := http.NewRequestWithContext(t.Context(), "POST", target.WorkloadURL+"/v2/"+op, bytes.NewReader(b))
				req.Header.Set("Content-Type", "application/json")
				res, err := c.Do(req)
				if err != nil {
					results <- response{}
					return
				}
				defer res.Body.Close()
				var out protected.Reply
				_ = json.NewDecoder(res.Body).Decode(&out)
				results <- response{res.StatusCode, out.AuthorizationID.String()}
			}()
		}
		replies := make([]response, 6)
		for n := range replies {
			replies[n] = <-results
		}
		return replies
	}
	replies := race("authorizations", "")
	auth := replies[0].auth
	for _, res := range replies {
		if res.status != 200 || res.auth != auth || auth == uuid.Nil.String() {
			t.Fatal(replies)
		}
	}
	conflict := evidence("spend")
	protectedPost(t, c, oa, "approval-requests", conflict, 409)
	owners := 0
	for _, res := range race("dispatch", auth) {
		switch res.status {
		case 200:
			owners++
		case 409:
		default:
			t.Fatal(res)
		}
	}
	if owners != 1 {
		t.Fatalf("got %d owners", owners)
	}
	check := evidence("spend")
	check["authorization_id"] = auth
	protectedPost(t, c, peer, "result", check, 200)
	protectedPost(t, c, oa, "dispatch", check, 409)
	counts := map[string]int{}
	for _, event := range oa.AuditEvents() {
		counts[event["type"].(string)]++
	}
	if counts["grant.consumed"] != 1 || counts["authorization.allowed"] != 1 || counts["approval_request.created"] != 1 {
		t.Fatal(counts)
	}
}

func TestProtectedCutoverFencesV1AndObsoleteDatabaseClients(t *testing.T) {
	old := strings.Replace(protectedPolicy, "gate_spiffe_id: "+gateIdentity, "token_sha256: ["+oatest.Hash(gatewayToken)+"]", 1)
	before, _, _ := strings.Cut(old, "      workload:")
	old = before + "      credential_ids: [" + oatest.Hash("report") + "]\nrules:\n  - match: {action: \"fakecrm.*\"}\n    requirements: [[sam]]\n"
	oa, c := protectedLab(t, old)
	stale := oa.Replica()
	gw := stale.Integration(gatewayToken)
	saved := pendingRef(t, authorize(gw, "report", "old", "saved"))
	oa = oa.Restart(revision(protectedPolicy, 2))
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	id := protectedPost(t, c, oa, "approval-requests", evidence("new"), 200)["request_id"].(string)
	path := "/v1/approval-requests/" + id
	for _, res := range []*oatest.Response{gw.Get(path), cancelAsIntegration(gw, id, "cancel"), authorize(gw, "report", "old", "saved")} {
		if res.Status < 400 || strings.Contains(string(res.Body), id) || strings.Contains(string(res.Body), saved.Id.String()) {
			t.Fatalf("stale v1 returned %d %s", res.Status, res.Body)
		}
	}
	// A service-role connection from before this binary cannot read protected
	// requests, recover cached v1 replies, or rewrite the registration.
	conn, err := pgx.Connect(t.Context(), oa.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context()) //nolint:errcheck
	for _, stmt := range []string{"SELECT id FROM approval_requests WHERE integration='tools'", "SELECT retry_key FROM idempotency_keys WHERE integration='tools'", "UPDATE runtime_sets SET revision=3 WHERE tenant='lab' RETURNING tenant"} {
		if err := conn.QueryRow(t.Context(), stmt).Scan(new(string)); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("obsolete connection permitted: %s (%v)", stmt, err)
		}
	}
	if code, _, msg := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", revision(old, 3))), "serve"); code == 0 || !strings.Contains(msg, "downgrade") {
		t.Fatal("higher-revision downgrade", msg)
	}
}

func TestProtectedRetiredRuntimeStillSettlesOnlyOriginalWrite(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	write := func(k string) map[string]any {
		b := evidence(k)
		inv := protected.Invocation{Runtime: "report", Connection: "crm", Account: "sample", Action: "crm.update", Permission: "write", Digest: oatest.Hash("update")}
		b["invocation"] = inv
		b["evidence"].(map[string]any)["digest"] = protected.Hash(inv)
		return b
	}
	initial := protectedPost(t, c, oa, "authorizations", write("ask"), 200)
	decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(initial["request_id"].(string))}, "approve")
	auth := protectedPost(t, c, oa, "authorizations", write("execute"), 200)
	if auth["outcome_due_by"] == nil {
		t.Fatal(auth)
	}
	dispatch := write("execute")
	dispatch["authorization_id"] = auth["authorization_id"]
	protectedPost(t, c, oa, "dispatch", dispatch, 200)
	oa.Clock.Advance(time.Hour)
	protectedPost(t, c, oa, "authorizations", write("uncertain"), 403)
	without, _, _ := strings.Cut(protectedPolicy, "integrations:")
	oa = oa.Restart(without + "runtime_revision: 2\n")
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	protectedPost(t, c, oa, "authorizations", write("execute"), 503)
	protectedPost(t, c, oa, "outcomes", map[string]any{"authorization_id": uuid.NewString(), "outcome": "executed"}, 403)
	report := map[string]any{"authorization_id": auth["authorization_id"], "outcome": "executed"}
	protectedPost(t, c, oa, "outcomes", report, 204)
	protectedPost(t, c, oa, "outcomes", report, 204)
	report["outcome"] = "not-executed"
	protectedPost(t, c, oa, "outcomes", report, 409)
	if n := len(eventsOfType(oa.AuditEvents(), "outcome.settled")); n != 1 {
		t.Fatalf("settled %d times", n)
	}
}

func TestProtectedReassignmentAndEmergencyDisable(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	stale := oa.Replica()
	waitFor(t, func() bool { return probe(t, stale, "/readyz/identity") == 200 })
	ask := protectedPost(t, c, oa, "authorizations", evidence("ask"), 200)
	decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(ask["request_id"].(string))}, "approve")
	auth := protectedPost(t, c, oa, "authorizations", evidence("use"), 200)
	dispatch := evidence("use")
	dispatch["authorization_id"] = auth["authorization_id"]
	protectedPost(t, c, oa, "approval-requests", evidence("pending"), 200)
	env := upgradeEnv(t, oa)
	if code, _, stderr := run(t, env, "runtime", "disable", "lab", "tools", "report"); code != 0 {
		t.Fatal(stderr)
	}
	protectedPost(t, c, stale, "dispatch", dispatch, 403)
	protectedPost(t, c, stale, "authorizations", evidence("use"), 403)
	if code, _, stderr := run(t, env, "runtime", "resume", "lab", "tools", "report", "1"); code != 0 {
		t.Fatal(stderr)
	}
	protectedPost(t, c, stale, "authorizations", evidence("use"), 403)
	if len(eventsOfType(oa.AuditEvents(), "approval_request.cancelled")) != 1 {
		t.Fatal("pending access survived")
	}
	oa = oa.Restart(revision(strings.ReplaceAll(protectedPolicy, "assignment_revision: 1", "assignment_revision: 2"), 2))
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	protectedPost(t, c, stale, "approval-requests", evidence("stale"), 403)
	protectedPost(t, c, oa, "authorizations", evidence("stale"), 403)
	fresh := evidence("changed")
	fresh["evidence"].(map[string]any)["assignment_revision"] = 2
	if reply := protectedPost(t, c, oa, "authorizations", fresh, 200); reply["state"] != "pending" {
		t.Fatal(reply)
	}
}

func TestProtectedGateExecutesOneApprovedCallAcrossReplicas(t *testing.T) {
	ca := spiffetest.NewCA(t)
	until := time.Now().Add(time.Hour)
	serviceSocket := spiffetest.Start(t, ca.Issue(t, serviceIdentity, until))
	gateSocket := spiffetest.Start(t, ca.Issue(t, gateIdentity, until))
	exerciseProtectedGates(t, serviceSocket.Endpoint, gateSocket.Endpoint, func() *http.Client {
		// The retry after approval uses a newly issued certificate for the same origin.
		return identityClient(t, ca, dedicatedIdentity, gateIdentity)
	})
}

func exerciseProtectedGates(t *testing.T, serviceSocket, gateSocket string, newClient func() *http.Client) {
	t.Helper()
	for _, mode := range []string{"automation", "standing"} {
		t.Run(mode, func(t *testing.T) { exerciseGateMode(t, serviceSocket, gateSocket, newClient, mode) })
	}
}

func exerciseGateMode(t *testing.T, serviceSocket, gateSocket string, newClient func() *http.Client, mode string) {
	t.Helper()
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var rpc struct {
			ID     string
			Method string
			Params struct {
				Name      string
				Arguments map[string]string
			}
		}
		if r.Header.Get("Authorization") != "Bearer provider-only" || json.NewDecoder(r.Body).Decode(&rpc) != nil || rpc.Method != "tools/call" || rpc.Params.Name != "lookup" || rpc.Params.Arguments["code"] != "abc" || r.Header.Get("Mcp-Session-Id") != "" {
			t.Error("unexpected upstream call")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":{"content":[{"type":"text","text":"verified-value"}]}}`, rpc.ID)
	}))
	defer provider.Close()
	document := protectedPolicy
	if mode == "standing" {
		document = personalPolicy()
	}
	oa := oatest.Start(t, document, oatest.WithEnv("OA_WORKLOAD_ADDR", "127.0.0.1:0"), oatest.WithEnv("SPIFFE_ENDPOINT_SOCKET", serviceSocket), oatest.WithEnv("OA_SPIFFE_ID", serviceIdentity), oatest.WithEnv("OA_SPIFFE_PEERS", gateIdentity))
	env := protectedGateEnv(gateSocket, oa.WorkloadURL)
	dir := t.TempDir()
	env["OA_PROTECTED_GATE_CONFIG"] = filepath.Join(dir, "routes.yaml")
	if err := os.WriteFile(filepath.Join(dir, "provider"), []byte("provider-only"), 0600); err != nil {
		t.Fatal(err)
	}
	config := `bindings:
  report:
    spiffe_id: ` + dedicatedIdentity + `
    binding_id: reports
    assignment_revision: 1
    route: crm
servers:
  crm:
    url: ` + provider.URL + `
    account: sample
    credential_file: provider
    tools:
      lookup: {permission: read}
`
	if mode == "standing" {
		ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
		config = strings.Replace(config, "    route: crm", "    delegation_id: "+ref+"\n    route: crm", 1)
	}
	if err := os.WriteFile(env["OA_PROTECTED_GATE_CONFIG"], []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	first, _ := startGateCommand(t, env)
	second, _ := startGateCommand(t, env)
	client := newClient()
	waitFor(t, func() bool { status, _ := get(t, "http://"+first["metrics"]+"/readyz/identity"); return status == 200 })
	if status, _ := get(t, "http://"+first["metrics"]+"/readyz/workload"); status != 200 || probe(t, oa, "/readyz/workload") != 200 {
		t.Fatalf("protected operations not ready: %d", status)
	}
	call := func(addr, key, code string) (int, string) {
		t.Helper()
		body := fmt.Sprintf(`{"jsonrpc":"2.0","method":"tools/call","id":%q,"params":{"name":"lookup","arguments":{"code":%q}}}`, key, code)
		req, err := http.NewRequestWithContext(t.Context(), "POST", "https://"+addr+"/crm/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(raw)
	}
	key := uuid.NewString()
	status, body := call(first["gate"], key, "abc")
	if status != 200 || !strings.Contains(body, "approval_pending") || calls.Load() != 0 {
		t.Fatalf("%d %s", status, body)
	}
	id := regexp.MustCompile(`/requests/([0-9a-f-]+)`).FindStringSubmatch(body)
	if len(id) != 2 {
		t.Fatal("missing request", body)
	}
	oa.CheckReviews(oatest.ReviewCounts{Requests: 1})
	decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(id[1])}, "approve")
	client = newClient()
	if _, body = call(second["gate"], key, "abc"); strings.Contains(body, "verified-value") || calls.Load() != 0 {
		t.Fatal("pending retry dispatched")
	}
	oa.CheckReviews(oatest.ReviewCounts{Requests: 1, Decisions: 1, Grants: 1})
	key = uuid.NewString()
	if status, body = call(second["gate"], key, "abc"); status != 200 || !strings.Contains(body, "verified-value") || calls.Load() != 1 {
		t.Fatalf("dispatch %d %s calls %d", status, body, calls.Load())
	}
	for _, code := range []string{"abc", "other"} {
		if _, body = call(first["gate"], key, code); strings.Contains(body, "verified-value") || strings.Contains(body, "/requests/") || calls.Load() != 1 {
			t.Fatal("replayed provider operation or disclosure", body)
		}
	}
	if mode == "standing" {
		agentForm(t, agents(t, oa, "alice"), "revoke-tools-report").Submit()
		if status, _ := get(t, "http://"+second["metrics"]+"/readyz/workload"); status != 503 {
			t.Fatal("Gate remained ready after withdrawal")
		}
		if _, body = call(first["gate"], uuid.NewString(), "abc"); strings.Contains(body, "/requests/") || calls.Load() != 1 {
			t.Fatal("revoked workload admitted")
		}
	}
	oa.CheckReviews(oatest.ReviewCounts{Requests: 1, Decisions: 1, Grants: 1, Consumed: 1, Authorizations: 1})
}

func TestProtectedEvidenceAndPolicyMustAgreeBeforeAdmission(t *testing.T) {
	doc := strings.Replace(protectedPolicy, "rules:", "floors: {crm.update: destructive}\nrules:", 1)
	oa, c := protectedLab(t, doc)
	for _, test := range []struct {
		field string
		value any
	}{
		{"origin", gateIdentity}, {"binding_id", "other"}, {"route", "other"}, {"audience", gateIdentity},
		{"assignment_revision", 0}, {"attempt_id", uuid.Nil}, {"verified_at", time.Now().Add(time.Hour)},
		{"expires_at", time.Now().Add(-time.Minute)}, {"expires_at", time.Now().Add(6 * time.Minute)},
		{"digest", oatest.Hash("different")}, {"session", "self-asserted"}, {"delegation", "unverified"},
		{"gateway", gateIdentity}, {"represented_user", "alice"}, {"credential_id", "unused"},
	} {
		body := evidence("untrusted")
		body["evidence"].(map[string]any)[test.field] = test.value
		protectedPost(t, c, oa, "authorizations", body, 403)
	}
	for field, value := range map[string]string{
		"runtime_id": "other", "resource": "private", "connection": "other", "account": "changed",
		"action": "crm.update", "permission": "destructive",
	} {
		body := evidence("over-scope")
		inv := body["invocation"].(map[string]any)
		inv[field] = value
		raw, _ := json.Marshal(inv)
		var actual protected.Invocation
		if err := json.Unmarshal(raw, &actual); err != nil {
			t.Fatal(err)
		}
		body["evidence"].(map[string]any)["digest"] = protected.Hash(actual)
		if field == "connection" {
			body["evidence"].(map[string]any)["route"] = value
		}
		protectedPost(t, c, oa, "authorizations", body, 403)
	}
	if len(eventsOfType(oa.AuditEvents(), "approval_request.created")) != 0 {
		t.Fatal("opened unauthorized work")
	}
	body := evidence("legitimate")
	protectedPost(t, c, oa, "authorizations", body, 200)
	body["key"] = "substitution"
	protectedPost(t, c, oa, "authorizations", body, 409)
	// A new personal assignment needs real consent. An assertion of consent
	// or the old workload alone is insufficient.
	personal := strings.ReplaceAll(doc, "type: automation", "type: personal\n      person: alice")
	personal = revision(strings.NewReplacer("assignment_revision: 1", "assignment_revision: 2", dedicatedIdentity, dedicatedIdentity+"-other", "binding_id: reports", "binding_id: other").Replace(personal), 2)
	oa = oa.Restart(personal)
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	body = evidence("personal")
	body["evidence"].(map[string]any)["origin"] = dedicatedIdentity + "-other"
	body["evidence"].(map[string]any)["binding_id"] = "other"
	body["evidence"].(map[string]any)["assignment_revision"] = 2
	protectedPost(t, c, oa, "authorizations", body, 403)
	if probe(t, oa, "/readyz/workload") != 503 || len(eventsOfType(oa.AuditEvents(), "approval_request.created")) != 1 || len(eventsOfType(oa.AuditEvents(), "approval_request.cancelled")) != 1 {
		t.Fatal("personal route accepted or stale assignment survived")
	}
}

func TestProtectedKillSwitchBetweenSpendAndDispatch(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	ask := protectedPost(t, c, oa, "authorizations", evidence("ask"), 200)
	decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(ask["request_id"].(string))}, "approve")
	auth := protectedPost(t, c, oa, "authorizations", evidence("use"), 200)
	b := oa.Browser(t)
	b.SignIn("sam-subject")
	if page := b.PostForm("/runtimes/tools/report/kill-switch", nil, oatest.PublicURL); page.Status != http.StatusOK {
		t.Fatal(page.Status)
	}
	dispatch := evidence("use")
	dispatch["authorization_id"] = auth["authorization_id"]
	protectedPost(t, c, oa, "dispatch", dispatch, 403)
}

func TestProtectedActivationNeedsServiceRoleAndDistinctGate(t *testing.T) {
	oa := oatest.Start(t, neighbours)
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", protectedPolicy))
	env["OA_DATABASE_URL"] = env["OA_MIGRATION_DATABASE_URL"]
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var logs bytes.Buffer
	if code := app.Run(ctx, []string{"serve"}, func(k string) string { return env[k] }, strings.NewReader(""), io.Discard, &logs); code == 0 || !strings.Contains(logs.String(), "row security") {
		t.Fatalf("expected service role refusal: %d %s", code, logs.String())
	}
	for _, bad := range []string{
		strings.Replace(protectedPolicy, "gate_spiffe_id:", "token_sha256: ["+oatest.Hash("token")+"]\n    gate_spiffe_id:", 1),
		strings.Replace(protectedPolicy, "gate_spiffe_id:", "gate_spiffe_id: "+gateIdentity+"\n  duplicate:\n    gate_spiffe_id:", 1),
		strings.Replace(protectedPolicy, "workload:", "credential_ids: ["+oatest.Hash("token")+"]\n      workload:", 1),
		strings.Replace(protectedPolicy, dedicatedIdentity, gateIdentity, 1),
	} {
		if code, _, _ := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", bad)), "serve"); code == 0 {
			t.Fatal("accepted ambiguous binding")
		}
	}
}

func TestProtectedResultRefusesAfterWithdrawal(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	ask := protectedPost(t, c, oa, "authorizations", evidence("ask"), 200)
	decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(ask["request_id"].(string))}, "approve")
	auth := protectedPost(t, c, oa, "authorizations", evidence("use"), 200)
	dispatch := evidence("use")
	dispatch["authorization_id"] = auth["authorization_id"]
	protectedPost(t, c, oa, "dispatch", dispatch, 200)
	limited := revision(strings.Replace(protectedPolicy, "rules:", "floors: {crm.lookup: destructive}\nrules:", 1), 2)
	stale := oa.Replica()
	waitFor(t, func() bool { return probe(t, stale, "/readyz/identity") == 200 })
	oa = oa.Restart(limited)
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	for _, instance := range []*oatest.Instance{oa, stale} {
		result := evidence("use")
		result["authorization_id"] = auth["authorization_id"]
		protectedPost(t, c, instance, "result", result, 403)
		protectedPost(t, c, instance, "authorizations", evidence("use"), 403)
		check := evidence("review")
		check["request_id"] = ask["request_id"]
		protectedPost(t, c, instance, "status", check, 403)
	}
}
