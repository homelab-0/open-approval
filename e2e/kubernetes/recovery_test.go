//go:build dedicated

package acceptance

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func recovery(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "python3", append([]string{"recovery.py"}, args...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	check(t, err)
	return strings.TrimSpace(string(out))
}

type credentialProbe struct {
	addr, token string
}

func (p credentialProbe) send(t *testing.T, path, key, body string) (int, string) {
	t.Helper()
	method := "POST"
	if key == "" && body == "" {
		method = "GET"
	}
	req, err := http.NewRequestWithContext(t.Context(), method, "http://"+p.addr+path, strings.NewReader(body))
	check(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+p.token)
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := client.Do(req)
	check(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	check(t, err)
	if resp.Request.URL.String() != req.URL.String() {
		t.Fatal("unexpected redirect")
	}
	return resp.StatusCode, string(b)
}

func (p credentialProbe) read(t *testing.T) string {
	t.Helper()
	return p.deliver(t, "")
}

func (p credentialProbe) deliver(t *testing.T, key string) string {
	t.Helper()
	status, body := p.send(t, "/fakecrm/mcp", key, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"contacts.read","arguments":{"id":"42"}}}`)
	if status != 200 {
		t.Fatalf("credential Gate status %d", status)
	}
	return body
}

const authorizeV1 = "/v1/authorizations"

func oldBody(token string) string {
	credential := sha256.Sum256([]byte(fmt.Sprintf("open-approval/gate-credential/v1:%x", sha256.Sum256([]byte(token)))))
	return fmt.Sprintf(`{"invocation":{"runtime_id":"alice-personal","credential_id":"%x","connection":{"id":"fakecrm","label":"fakecrm","account":{"id":"synthetic","verified":false}},"action":{"id":"fakecrm.contacts.read","title":"Lookup","declared_permission":"read"},"digest":{"version":1,"value":"%x"}}}`, credential, sha256.Sum256([]byte("prior")))
}

func TestRecovery(t *testing.T) {
	recovery(t, "install")
	var keys map[string]string
	check(t, json.Unmarshal(file(t, "keys"), &keys))
	setupBrowser(t)
	sam := login(t, inbox, "sam")
	old := credentialProbe{forward(t, "pod/previous-service", "8081"), keys["integration"]}
	gate := credentialProbe{forward(t, "pod/previous-gate", "8090"), keys["legacy"]}
	body := oldBody(keys["legacy"])
	counts := observe(t)
	if counts != (effects{}) {
		t.Fatal("expected unused rehearsal")
	}
	var report strings.Builder
	step := func(name string, want effects) {
		t.Helper()
		counts = counts.expect(t, "recovery-"+name, want)
		fmt.Fprintf(&report, "%s requests=%d consumed=%d protected_calls=%d\n", name, want.requests, want.consumed, want.calls)
	}
	// Use the installed Gate, one Runtime credential and one independent
	// provider throughout the release history, including the public baseline.
	compatibility := func(stage string, before int) {
		t.Helper()
		compat := credentialProbe{forward(t, "deployment/oa-approval-gate", "8090"), keys["compat"]}
		compat.compatible(t, sam, before)
		step(stage+"-compatibility", effects{requests: 1, consumed: 1})
	}
	compatibility("baseline", 0)

	status, b := old.send(t, authorizeV1, "old-pending", body)
	path := requestPath.FindString(b)
	if status != 403 || path == "" || !strings.Contains(b, "approval_pending") {
		t.Fatalf("missing baseline v1 request, status %d", status)
	}
	sam.decide(path, "approve", 200)
	status, cached := old.send(t, authorizeV1, "old-execution", body)
	var auth struct{ ID uuid.UUID }
	if status != 200 || json.Unmarshal([]byte(cached), &auth) != nil || auth.ID == uuid.Nil {
		t.Fatalf("expected baseline v1 Authorization, got %d", status)
	}
	if code, again := old.send(t, authorizeV1, "old-execution", body); code != 200 || again != cached {
		t.Fatal("missing cached success before upgrade")
	}
	step("baseline-cache", effects{requests: 1, consumed: 1})

	legacy := pending(t, gate.read(t))
	sam.decide(legacy, "approve", 200)
	grant(t, sam, legacy, "active")
	step("legacy-grant", effects{requests: 1})

	for i, stage := range []string{"credential", "identity", "activate"} {
		recovery(t, stage)
		transport.inbox = forward(t, "deployment/oa-approval", "8080")
		sam = login(t, inbox, "sam")
		if stage != "credential" {
			waitHealthy(t)
			readiness(t, forward(t, "deployment/oa-approval-protected-gate", "9090"), 503)
			if probe(t, "research", "transport", uuid.NewString()) != "disabled" {
				t.Fatal("operations available without a routes Secret")
			}
		}
		if stage != "activate" {
			grant(t, sam, legacy, "active")
			if code, again := old.send(t, authorizeV1, "old-execution", body); code != 200 || again != cached {
				t.Fatalf("credential access changed before activation at %s", stage)
			}
		}
		if stage == "identity" {
			step("v1-restart-before-policy", effects{})
		} else if stage == "activate" {
			step("v1-restart-denied-after-policy", effects{})
		}
		compatibility(stage, i+1)
	}
	grant(t, sam, legacy, "revoked")
	current := credentialProbe{forward(t, "deployment/oa-approval", "8081"), keys["integration"]}
	old.fenced(t, true, body, path, auth.ID)
	current.fenced(t, false, body, path, auth.ID)
	gate.closed(t)
	step("mixed-versions", effects{})
	alice := login(t, inbox, "alice")
	ip := pair(t, sam, alice, "both")
	cluster(t, "running")
	waitHealthy(t)
	readiness(t, forward(t, "deployment/oa-approval-protected-gate", "9090"), 200)
	compatibility("operations", 4)
	read := probe(t, "research", "call", uuid.NewString())
	if !requestPath.MatchString(read) {
		t.Fatal("legacy Grant authorized protected work")
	}
	verifyAssignment(t, identity(t, sam, read, "alice-personal", "alice"), "agents/sa/research", "Standing")
	old.fenced(t, true, body, read, auth.ID)
	current.fenced(t, false, body, read, auth.ID)
	sam.decide(read, "approve", 200)
	grant(t, sam, read, "active")
	step("protected-review", effects{requests: 1})

	// The existing protected Gate must refuse even a live Grant while
	// the service is unavailable. Bypass readiness only to observe refusal.
	cluster(t, "down")
	key := uuid.NewString()
	if probe(t, "research", "outage", key, ip) != "unavailable" {
		t.Fatal("outage did not fail closed")
	}
	step("service-offline", effects{})
	cluster(t, "up")
	transport.inbox = forward(t, "deployment/oa-approval", "8080")
	waitHealthy(t)
	grant(t, sam, read, "active")
	write := probe(t, "research", "write", uuid.NewString())
	if !requestPath.MatchString(write) || write == read {
		t.Fatal("missing separate write review")
	}
	sam.decide(write, "approve", 200)
	step("write-review", effects{requests: 1})
	delivery := uuid.NewString()
	if probe(t, "research", "write", delivery) != "unknown" {
		t.Fatal("expected lost provider acknowledgement")
	}
	writes(t, "42")
	step("uncertain-write", effects{consumed: 1, calls: 1})
	if probe(t, "research", "write", delivery) != "refused" {
		t.Fatal("replayed an uncertain write")
	}
	if probe(t, "research", "write", uuid.NewString()) != "refused" {
		t.Fatal("new key let an identical unsettled write through")
	}
	unknown := regexp.MustCompile(`id="settle-([0-9a-f-]{36})"`).FindStringSubmatch(sam.request(inbox+write, nil, 200))
	if len(unknown) != 2 {
		t.Fatal("missing unknown Outcome")
	}
	step("write-replay", effects{})

	assignment(t, alice, "narrow", url.Values{"action": {"fakecrm.contacts.read"}, "ceiling": {"read"}})
	if probe(t, "research", "narrowed", uuid.NewString(), ip) != "refused" {
		t.Fatal("write survived narrowing")
	}
	grant(t, sam, read, "active")
	step("narrow", effects{})
	if probe(t, "research", "call", key, ip) != "executed" {
		t.Fatal("unaffected read did not recover")
	}
	grant(t, sam, read, "consumed")
	cluster(t, "read-audit", read)
	step("recover-read", effects{consumed: 1, calls: 1})
	if probe(t, "research", "call", key, ip) != "refused" {
		t.Fatal("duplicate delivery")
	}
	step("duplicate", effects{})

	withdrawn := probe(t, "research", "call", uuid.NewString(), ip)
	if !requestPath.MatchString(withdrawn) || withdrawn == read {
		t.Fatal("expected new read review")
	}
	sam.decide(withdrawn, "approve", 200)
	grant(t, sam, withdrawn, "active")
	step("before-revocation", effects{requests: 1})
	assignment(t, alice, "revoke", url.Values{})
	grant(t, sam, withdrawn, "revoked")
	if probe(t, "research", "call", uuid.NewString(), ip) != "refused" {
		t.Fatal("revoked consent usable")
	}
	step("revoked", effects{})

	recovery(t, "rollback")
	old.fenced(t, true, body, withdrawn, auth.ID)
	step("rollback", effects{})
	recovery(t, "operations")
	ip = recovery(t, "recovered")
	waitHealthy(t, ip)
	transport.inbox = forward(t, "deployment/oa-approval", "8080")
	grant(t, sam, legacy, "revoked")
	grant(t, sam, withdrawn, "revoked")
	old.fenced(t, true, body, withdrawn, auth.ID)
	current.addr = forward(t, "deployment/oa-approval", "8081")
	current.fenced(t, false, body, withdrawn, auth.ID)
	gate.closed(t)
	if probe(t, "research", "call", uuid.NewString(), ip) != "refused" {
		t.Fatal("rollback resurrected consent")
	}
	step("roll-forward", effects{})

	writes(t, "42")
	form := "settle-" + unknown[1]
	if !strings.Contains(sam.request(inbox+write, nil, 200), form) {
		t.Fatal("withdrawal hid settlement")
	}
	sam.request(inbox+"/outcomes/"+unknown[1]+"/settle", url.Values{"outcome": {"executed"}}, 200)
	if strings.Contains(sam.request(inbox+write, nil, 200), form) {
		t.Fatal("still unsettled")
	}
	recovery(t, "settlement", unknown[1])
	step("settled", effects{})

	compatibility("recovered", 5)
	pair(t, sam, alice, "read")
	waitHealthy(t)
	fresh := probe(t, "research", "call", uuid.NewString())
	if !requestPath.MatchString(fresh) || fresh == withdrawn || fresh == read {
		t.Fatal("expected fresh review")
	}
	sam.decide(fresh, "approve", 200)
	step("fresh-review", effects{requests: 1})
	if probe(t, "research", "call", uuid.NewString()) != "executed" {
		t.Fatal("new approval unusable")
	}
	grant(t, sam, fresh, "consumed")
	cluster(t, "read-audit", fresh)
	writes(t, "42")
	step("fresh-execution", effects{consumed: 1, calls: 1})
	if counts != (effects{requests: 12, consumed: 10, calls: 3}) || recovery(t, "catalog") != "6" {
		t.Fatal("inconsistent totals across rollback")
	}
	fmt.Fprintln(&report, "PASS recovery baseline=0.2.0 minimum_api=2 trust=workload")
	check(t, os.WriteFile(filepath.Join(os.Getenv("WORK"), "recovery-passed"), []byte(report.String()), 0600))
}

func (p credentialProbe) fenced(t *testing.T, previous bool, body, path string, auth uuid.UUID) {
	t.Helper()
	status := "/v1/approval-requests/" + strings.TrimPrefix(path, "/requests/")
	for _, tc := range []struct{ path, key, body string }{
		{authorizeV1, "old-execution", body},
		{authorizeV1, "old-pending", body},
		{authorizeV1, uuid.NewString(), body},
		{"/v1/approval-requests", uuid.NewString(), body},
		{status, "", ""},
		{status + "/cancel", uuid.NewString(), ""},
	} {
		code, reply := p.send(t, tc.path, tc.key, tc.body)
		var problem struct{ Code string }
		// The v1-only binary cannot see a protected row or insert a
		// credential retry key. The new service rejects the token itself.
		want, reason := 401, "unauthorized"
		if previous {
			want, reason = 503, "unavailable"
			if tc.key == "" {
				want, reason = 404, "not_found"
			}
		}
		if json.Unmarshal([]byte(reply), &problem) != nil || code != want || problem.Code != reason {
			t.Fatalf("unexpected v1 response %d, expected %d %s", code, want, reason)
		}
		if strings.Contains(reply, auth.String()) || requestPath.MatchString(reply) ||
			strings.Contains(reply, strings.TrimPrefix(path, "/requests/")) || strings.Contains(reply, `"approval_request"`) {
			t.Fatal("a fenced v1 operation disclosed a record")
		}
	}
}

func (p credentialProbe) closed(t *testing.T) {
	t.Helper()
	body := p.read(t)
	if (!strings.Contains(body, "approval_unavailable") && !strings.Contains(body, "not_permitted")) || requestPath.MatchString(body) || strings.Contains(body, "synthetic-contact") {
		t.Fatal("old Gate did not refuse the migrated route")
	}
}

func (p credentialProbe) compatible(t *testing.T, sam browser, before int) {
	t.Helper()
	if recovery(t, "catalog") != strconv.Itoa(before) {
		t.Fatal("unexpected earlier compatibility call")
	}
	path := pending(t, p.read(t))
	// The previous release predates the credential label.
	if before > 0 && !strings.Contains(sam.request(inbox+path, nil, 200), "Credential only") {
		t.Fatal("missing compatibility label")
	}
	sam.decide(path, "approve", 200)
	if !strings.Contains(p.read(t), "synthetic-catalog-contact-42") || recovery(t, "catalog") != strconv.Itoa(before+1) {
		t.Fatal("compatibility access failed")
	}
	grant(t, sam, path, "consumed")
}

func pair(t *testing.T, sam, alice browser, scope string) string {
	t.Helper()
	return recovery(t, "routes", delegate(t, sam, alice, scope), scope)
}

func delegate(t *testing.T, sam, alice browser, scope string) string {
	t.Helper()
	form := url.Values{"action": {"fakecrm.contacts.read"}, "ceiling": {"read"}, "days": {"30"}}
	if scope == "both" {
		form.Add("action", "fakecrm.contacts.update")
		form.Set("ceiling", "write")
	}
	proposal := assignment(t, sam, "propose", form)
	ref := regexp.MustCompile(`id="reference-tools-alice-personal">([a-f0-9-]{36})<`).FindStringSubmatch(proposal)
	if len(ref) != 2 {
		t.Fatal("missing proposal")
	}
	active := assignment(t, alice, "accept", url.Values{})
	if !strings.Contains(active, `id="active-tools-alice-personal">`+ref[1]+"<") {
		t.Fatal("missing fresh consent")
	}
	return ref[1]
}
