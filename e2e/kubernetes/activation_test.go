//go:build dedicated

package acceptance

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func activation(t *testing.T, args ...string) string {
	t.Helper()
	t.Log("activation", args[0])
	cmd := exec.CommandContext(t.Context(), "python3", append([]string{"activation.py"}, args...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	check(t, err)
	return strings.TrimSpace(string(out))
}

func TestActivation(t *testing.T) {
	activation(t, "install")
	var keys map[string]string
	check(t, json.Unmarshal(file(t, "keys"), &keys))
	setupBrowser(t)
	sam, alice := login(t, inbox, "sam"), login(t, inbox, "alice")
	ref := delegate(t, sam, alice, "both")
	activation(t, "routes", ref)
	counts := observe(t)
	if counts != (effects{}) {
		t.Fatal("expected unused cluster")
	}
	step := func(name string, want effects) {
		t.Helper()
		counts = counts.expect(t, "activation-"+name, want)
	}
	api := func(target string) credentialProbe {
		return credentialProbe{forward(t, target, "8081"), keys["compat-api"]}
	}
	current := func() credentialProbe { return api("deployment/oa-approval") }
	compat := func() credentialProbe {
		return credentialProbe{forward(t, "deployment/oa-approval-gate", "8090"), keys["compat"]}
	}
	reconnect := func() {
		t.Helper()
		transport.inbox = forward(t, "deployment/oa-approval", "8080")
		waitHealthy(t)
	}
	call := func(mode string) string { return probe(t, "research", mode, uuid.NewString()) }
	reconnect()
	old := api("pod/old-service")
	oldGate := credentialProbe{forward(t, "pod/old-gate", "8090"), keys["compat"]}
	body := strings.Replace(oldBody(keys["compat"]), "alice-personal", "public", 1)
	status, resp := old.send(t, authorizeV1, "old-pending", body)
	path := requestPath.FindString(resp)
	if status != 403 || path == "" {
		t.Fatalf("missing v1 request: %d", status)
	}
	sam.decide(path, "approve", 200)
	status, cached := old.send(t, authorizeV1, "old-execution", body)
	var auth struct{ ID uuid.UUID }
	if status != 200 || json.Unmarshal([]byte(cached), &auth) != nil || auth.ID == uuid.Nil {
		t.Fatalf("missing cached authorization: %d", status)
	}
	step("cache", effects{requests: 1, decisions: 1, issued: 1, consumed: 1, grant: 1})
	write := call("write")
	if !requestPath.MatchString(write) {
		t.Fatal("missing write review")
	}
	sam.decide(write, "approve", 200)
	delivery := uuid.NewString()
	if probe(t, "research", "write", delivery) != "unknown" {
		t.Fatal("expected ambiguous write")
	}
	writes(t, "42")
	step("uncertain-write", effects{requests: 1, decisions: 1, issued: 1, consumed: 1, grant: 1, calls: 1})
	waiting := pending(t, compat().read(t))
	key := uuid.NewString()
	read := probe(t, "research", "call", key)
	if !requestPath.MatchString(read) {
		t.Fatal("missing protected review")
	}
	sam.decide(read, "approve", 200)
	grant(t, sam, read, "active")
	activation(t, "backup")
	step("backup", effects{requests: 2, decisions: 1, issued: 1})

	reviewed := func(name string) {
		t.Helper()
		reconnect()
		grant(t, sam, read, "active")
		if pending(t, compat().read(t)) != waiting || pending(t, oldGate.read(t)) != waiting {
			t.Fatal("credential request changed")
		}
		for _, p := range []credentialProbe{old, current()} {
			if code, again := p.send(t, authorizeV1, "old-execution", body); code != 200 || again != cached {
				t.Fatalf("lost cached reply: %d", code)
			}
		}
		if probe(t, "research", "write", delivery) != "refused" || probe(t, "research", "call", key) != "observed" {
			t.Fatal("stale delivery changed")
		}
		step(name, effects{})
	}
	reviewed("baseline")
	activation(t, "prepare")
	reviewed("prepare")
	activation(t, "rollback", "before")
	reviewed("rollback-before")
	sam.decide(waiting, "approve", 200)
	if !strings.Contains(compat().read(t), "synthetic-catalog-contact-42") || call("call") != "executed" {
		t.Fatal("reviewed calls failed on rollback")
	}
	step("rollback-calls", effects{credential: 1, decisions: 1, issued: 1, consumed: 2, grant: 2, calls: 2})
	activation(t, "return")
	reconnect()
	// Carry a pending review from each old contract through enrollment
	// and the incompatible rollback. Neither call has reached a provider.
	legacyCredential := pending(t, compat().read(t))
	legacyWorkload := call("call")
	if !requestPath.MatchString(legacyWorkload) || legacyWorkload == read || legacyCredential == waiting {
		t.Fatal("missing pending reviews before enrollment")
	}
	step("pending", effects{requests: 2})
	oldIP := activation(t, "activate", legacyCredential, legacyWorkload)
	denied := func() {
		t.Helper()
		candidate := current()
		for _, k := range []string{"old-execution", "old-pending", uuid.NewString()} {
			if code, b := old.send(t, authorizeV1, k, body); code != 503 || strings.Contains(b, auth.ID.String()) || requestPath.MatchString(b) {
				t.Fatalf("old service admitted v1: %d", code)
			}
			if code, b := candidate.send(t, authorizeV1, k, body); code != 403 || strings.Contains(b, auth.ID.String()) || requestPath.MatchString(b) {
				t.Fatalf("enrolled service admitted v1: %d", code)
			}
		}
		oldGate.closed(t)
		if probe(t, "research", "call", uuid.NewString(), oldIP) != "refused" {
			t.Fatal("old protected Gate not refused")
		}
	}
	denied()
	step("minimum", effects{})
	for _, phase := range []string{"after", "removed"} {
		ip := activation(t, "rollback", phase)
		// Workload readiness depends on the service which must not start.
		// Address the released Gate directly to observe its actual refusal.
		readiness(t, forward(t, "deployment/oa-approval-protected-gate", "9090"), 503)
		compat().closed(t)
		if probe(t, "research", "outage", uuid.NewString(), ip) != "unavailable" {
			t.Fatal("released Gate served during rollback")
		}
		step("rollback-"+phase, effects{})
		if phase == "after" {
			activation(t, "forward")
			reconnect()
			denied()
			if probe(t, "research", "call", key) != "refused" || probe(t, "research", "write", delivery) != "refused" {
				t.Fatal("earlier operation key crossed the contract change")
			}
			review := compat().deliver(t, uuid.NewString())
			if !strings.Contains(review, "approval_pending") || requestPath.FindString(review) != legacyCredential || call("call") != legacyWorkload {
				t.Fatal("enrollment lost or replaced a pending review")
			}
			step("forward", effects{})
			sam.decide(legacyCredential, "approve", 200)
			sam.decide(legacyWorkload, "approve", 200)
			if !strings.Contains(compat().deliver(t, uuid.NewString()), "synthetic-catalog-contact-42") || call("call") != "executed" {
				t.Fatal("fresh deliveries failed after review")
			}
			step("approved", effects{credential: 1, decisions: 2, issued: 2, consumed: 2, grant: 2, claims: 2, calls: 2})
			activation(t, "direct")
			reconnect()
			cluster(t, "running")
			denied()
			if call("call") != "refused" {
				t.Fatal("standing review delegation supplied direct consent")
			}
			step("no-consent", effects{})
			alice = login(t, inbox, "alice")
			control(t, alice, "direct-consent", "consent", url.Values{"term": {"read/fakecrm.contacts.read/fakecrm", "write/fakecrm.contacts.update/fakecrm"}, "days": {"1"}})
			if !strings.Contains(compat().read(t), "stable UUID") {
				t.Fatal("missing delivery key accepted")
			}
			credentialKey := uuid.NewString()
			if !strings.Contains(compat().deliver(t, credentialKey), "synthetic-catalog-contact-42") ||
				!strings.Contains(compat().deliver(t, credentialKey), "result_unavailable") {
				t.Fatal("direct credential read")
			}
			step("credential", effects{credential: 1, policy: 1, claims: 1, calls: 1})
			if call("call") != "executed" || call("narrowed") != "written" {
				t.Fatal("direct protected operations")
			}
			writes(t, "42 43")
			step("personal", effects{policy: 2, claims: 2, calls: 2, writes: 1})
			control(t, alice, "pause", "pause", url.Values{})
			if probe(t, "research", "call", uuid.NewString(), activation(t, "ip")) != "refused" {
				t.Fatal("pause failed")
			}
			step("paused", effects{})
			control(t, sam, "resume", "resume", url.Values{})
			waitHealthy(t)
			if call("call") != "executed" {
				t.Fatal("resume failed")
			}
			step("resumed", effects{policy: 1, claims: 1, calls: 1})
			control(t, alice, "withdraw-direct", "withdraw", url.Values{})
			if call("narrowed") != "refused" || call("call") != "executed" {
				t.Fatal("withdrawal did not isolate write")
			}
			activation(t, "evidence")
			step("withdrawn", effects{policy: 1, claims: 1, calls: 1})
			activation(t, "remove")
			reconnect()
			denied()
			step("removed", effects{})
		}
	}
	activation(t, "recover")
	reconnect()
	denied()
	review := compat().deliver(t, uuid.NewString())
	pendingPath := requestPath.FindString(review)
	if pendingPath == "" || !strings.Contains(review, "approval_pending") || pendingPath == waiting || pendingPath == legacyCredential {
		t.Fatal("missing fresh credential review after recovery")
	}
	sam.decide(pendingPath, "approve", 200)
	if !strings.Contains(compat().deliver(t, uuid.NewString()), "synthetic-catalog-contact-42") {
		t.Fatal("credential recovery failed")
	}
	fresh := call("call")
	if !requestPath.MatchString(fresh) || fresh == read || fresh == legacyWorkload {
		t.Fatal("missing fresh review after recovery")
	}
	sam.decide(fresh, "approve", 200)
	if call("call") != "executed" || call("write") != "unsettled" {
		t.Fatal("recovery lost reviewed access or replayed write")
	}
	writes(t, "42 43")
	activation(t, "verify")
	step("recovered", effects{credential: 1, requests: 2, decisions: 2, issued: 2, consumed: 2, grant: 2, claims: 2, calls: 2})
}

func control(t *testing.T, b browser, name, op string, form url.Values) {
	t.Helper()
	const path = "/agents/tools/alice-personal"
	page := b.request(inbox+path, nil, 200)
	if op == "withdraw" {
		re := regexp.MustCompile(`(?s)<code>fakecrm</code> · synthetic · <code>fakecrm\.contacts\.update</code>.*?<form id="withdraw-direct-tools-alice-personal-([0-9]+)"`)
		index := re.FindStringSubmatch(page)
		if len(index) != 2 {
			t.Fatal("missing write consent")
		}
		name = "withdraw-direct-tools-alice-personal-" + index[1]
	} else {
		name += "-tools-alice-personal"
	}
	fields := regexp.MustCompile(`(?s)<form id="` + name + `".*?</form>`).FindString(page)
	if fields == "" || !strings.Contains(fields, path+"/controls/"+op) {
		t.Fatalf("missing %s form", name)
	}
	for _, m := range regexp.MustCompile(`type="hidden" name="([a-z_]+)" value="([^"]+)"`).FindAllStringSubmatch(fields, -1) {
		form.Set(m[1], m[2])
	}
	b.request(inbox+path+"/controls/"+op, form, 200)
}
