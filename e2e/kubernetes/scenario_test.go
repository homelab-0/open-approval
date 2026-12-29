package acceptance

import (
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const aliceSub = "CiQwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDESBWxvY2Fs"
const bobSub = "CiQwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDISBWxvY2Fs"

func TestDeployment(t *testing.T) {
	keys, base := setup(t)
	cluster(t, "running")
	routes := map[string]map[string]route{aliceSub: {}, bobSub: {}}
	transport.chat = backend(t, keys["chat"], routes)
	alice, bob, unmapped := login(t, chat, "alice"), login(t, chat, "bob"), login(t, chat, "sam")
	a, b, sam := login(t, inbox, "alice"), login(t, inbox, "bob"), login(t, inbox, "sam")
	t.Log("Dex authenticated independent backend and inbox sessions")
	const gate = "oa-approval-gate"
	provision := func(id string) route { return register(t, base, keys["admin"], id, keys[id], gate) }
	personal, coding, other, job := provision("alice-personal"), provision("alice-coding"), provision("bob-personal"), provision("maintenance")
	routes[aliceSub]["personal"] = personal
	routes[aliceSub]["coding"] = coding
	routes[bobSub]["personal"] = other

	initial := observe(t)
	unmapped.call("maintenance", "job", 403)
	unmapped.call("personal", "a", 403)
	alice.call("bob-personal", "a", 403)
	alice.request(chat+"/call", url.Values{"assistant": {"personal"}, "contact": {"a"}, "connection": {other.Connection}}, 403)
	wrong := personal
	wrong.Connection = other.Connection
	res, err := wrong.call(t.Context(), "a")
	check(t, err)
	res.Body.Close()
	if res.StatusCode != 403 || requestPath.MatchString(sam.request(inbox+"/", nil, 200)) {
		t.Fatal("connection isolation failed")
	}
	t.Log("unmapped login, scheduler fallback and cross-connection selection refused")

	initial.expect(t, "v1-connection-isolation", effects{})
	read := registerTool(t, base, keys["admin"], "alice-read", keys["alice-personal"], gate, "contacts.read")
	routes[aliceSub]["read"] = read
	wrongRead := read
	wrongRead.Connection = other.Connection
	routes[bobSub]["read"] = wrongRead
	checkCredentialRead(t, alice, bob, sam)

	// Positive control for the observer. With Alice's entire valid route,
	// v1 admits Bob's read as Alice. A protected route must refuse it.
	routes[bobSub]["read"] = read
	before := observe(t)
	misattributed := pending(t, bob.call("read", "43", 500))
	expectMismatch(t, sam, misattributed, "bob-personal", "bob", "alice-personal", "alice")
	counts := before.expect(t, "v1-read-misrouting-control", effects{requests: 1})
	step := func(name string, want effects) {
		t.Helper()
		counts = counts.expect(t, "v1-"+name, want)
	}
	delete(routes[bobSub], "read")
	delete(routes[aliceSub], "read")

	pa := pending(t, alice.call("personal", "shared", 500))
	pb := pending(t, bob.call("personal", "shared", 500))
	if pa == pb {
		t.Fatal("requests merged")
	}
	page := identity(t, sam, pa, "alice-personal", "alice")
	if !strings.Contains(page, "Credential only") || strings.Contains(page, `id="workload-id"`) || strings.Contains(page, `id="revoke-consent"`) {
		t.Fatal("incorrect identity evidence for a credential request")
	}
	identity(t, sam, pb, "bob-personal", "bob")
	for _, pair := range []struct {
		user         browser
		own, foreign string
	}{{a, pa, pb}, {b, pb, pa}} {
		body := pair.user.request(inbox+"/", nil, 200)
		if !strings.Contains(body, pair.own) || strings.Contains(body, pair.foreign) {
			t.Fatal("inbox isolation")
		}
		pair.user.request(inbox+pair.foreign, nil, 404)
		pair.user.decide(pair.own, "approve", 403)
	}
	step("inbox-isolation", effects{requests: 2})
	cluster(t, "down")
	cluster(t, "up")
	transport.inbox = forward(t, "deployment/oa-approval", "8080")
	identity(t, sam, pa, "alice-personal", "alice")
	sam.decide(pa, "approve", 200)
	// kube-proxy may still be converging after restart. Only retry an explicit
	// pre-dispatch outage on Bob's still-pending request.
	reply := bob.call("personal", "shared", 500)
	for i := 0; i < 3 && strings.Contains(reply, "approval service is unavailable"); i++ {
		time.Sleep(time.Second)
		reply = bob.call("personal", "shared", 500)
	}
	if pending(t, reply) != pb {
		t.Fatal("Bob request changed")
	}
	pc := pending(t, alice.call("coding", "shared", 500))
	identity(t, sam, pc, "alice-coding", "alice")
	sam.decide(pb, "deny", 200)
	refused(t, bob.call("personal", "shared", 500), "reviewer denied")
	writes(t, "")
	alice.call("personal", "shared", 200)
	cluster(t, "audit", pa, "alice-personal|alice|sam")
	writes(t, "shared")
	pending(t, alice.call("personal", "shared", 500))
	t.Log("pending requests survived restart, only Sam decided, exactly one personal mutation")

	step("personal-restart", effects{requests: 2, consumed: 1, calls: 1})
	res, err = job.call(t.Context(), "scheduled")
	check(t, err)
	raw, err := io.ReadAll(res.Body)
	res.Body.Close()
	check(t, err)
	pj := pending(t, string(raw))
	identity(t, sam, pj, "maintenance", "No one")
	a.request(inbox+pj, nil, 404)
	b.request(inbox+pj, nil, 404)
	sam.decide(pj, "approve", 200)
	res, err = job.call(t.Context(), "scheduled")
	check(t, err)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal("maintenance failed")
	}
	writes(t, "shared scheduled")
	cluster(t, "audit", pj, "maintenance||sam")
	t.Log("maintenance has no Represented User and required Sam")
	step("maintenance", effects{requests: 1, consumed: 1, calls: 1})
	// Exercise wrong mappings through the same session endpoint, with the
	// oracle held fixed. The Gate only sees a perfectly valid credential.
	routes[bobSub]["personal"] = personal
	sharedA := pending(t, alice.call("personal", "duplicate", 500))
	sharedB := pending(t, bob.call("personal", "duplicate", 500))
	if sharedA != sharedB {
		t.Fatal("shared-token control did not exercise the same requester")
	}
	expectMismatch(t, sam, sharedB, "bob-personal", "bob", "alice-personal", "alice")
	routes[bobSub]["personal"] = other
	routes[aliceSub]["personal"], routes[bobSub]["personal"] = other, personal
	swapped := pending(t, alice.call("personal", "swapped", 500))
	expectMismatch(t, sam, swapped, "alice-personal", "alice", "bob-personal", "bob")
	routes[aliceSub]["personal"], routes[bobSub]["personal"] = personal, other
	writes(t, "shared scheduled")
	t.Log("independent inbox checks detected both shared and swapped credentials")

	step("swapped-credentials", effects{requests: 2})
	disabled := pending(t, bob.call("personal", "disable", 500))
	sam.decide(disabled, "approve", 200)
	grant(t, sam, disabled, "active")
	cluster(t, "apply", "2")
	cluster(t, "rollback", "1")
	refused(t, bob.call("personal", "disable", 500), "not allowed")
	grant(t, sam, disabled, "revoked")
	cluster(t, "apply", "3")
	pending(t, bob.call("personal", "disable", 500))

	reassigned := pending(t, alice.call("coding", "reassign", 500))
	sam.decide(reassigned, "approve", 200)
	grant(t, sam, reassigned, "active")
	cluster(t, "apply", "4")
	cluster(t, "rollback", "3")
	refused(t, alice.call("coding", "reassign", 500), "not allowed")
	grant(t, sam, reassigned, "revoked")
	delete(routes[aliceSub], "coding")
	writes(t, "shared scheduled")
	t.Log("disablement, re-enable and reassignment preserved revocation across rollback")

	step("revocation-rollback", effects{requests: 3})
	cluster(t, "apply", "5")
	cluster(t, "rotate")
	routes[bobSub]["coding"] = provision("reassigned")
	fresh := pending(t, bob.call("coding", "reassign", 500))
	identity(t, sam, fresh, "alice-coding", "bob")
	stale := register(t, base, keys["admin"], "stale", keys["alice-personal"], "stale")
	routes[aliceSub]["personal"] = stale
	pending(t, alice.call("personal", "overlap", 500))
	current := provision("new")
	cluster(t, "apply", "6")
	routes[aliceSub]["personal"] = current
	rotated := pending(t, alice.call("personal", "rotate", 500))
	identity(t, sam, rotated, "alice-personal", "alice")
	sam.decide(rotated, "approve", 200)
	routes[aliceSub]["personal"] = stale
	refused(t, alice.call("personal", "rotate", 500), "not allowed")
	cluster(t, "rollback", "5")
	refused(t, alice.call("personal", "rotate", 500), "not allowed")
	step("rotation-rollback", effects{requests: 3})
	grant(t, sam, rotated, "active")
	writes(t, "shared scheduled")
	routes[aliceSub]["personal"] = current
	alice.call("personal", "rotate", 200)
	cluster(t, "audit", rotated, "alice-personal|alice|sam")
	writes(t, "shared scheduled rotate")
	t.Log("a stale Gate could not spend a fresh Grant before or after rollback")

	step("rotation-execution", effects{consumed: 1, calls: 1})
	outage := pending(t, alice.call("personal", "outage", 500))
	sam.decide(outage, "approve", 200)
	grant(t, sam, outage, "active")
	cluster(t, "down")
	step("outage-grant", effects{requests: 1})
	refused(t, alice.call("personal", "outage", 500), "approval service is unavailable")
	writes(t, "shared scheduled rotate")
	step("outage", effects{})
	t.Log("service outage with a live Grant failed closed")
	check(t, os.WriteFile(filepath.Join(os.Getenv("WORK"), "passed"), []byte("passed"), 0600))
}

func grant(t *testing.T, sam browser, path, state string) {
	t.Helper()
	if !strings.Contains(sam.request(inbox+path, nil, 200), `id="grant">Grant `+state) {
		t.Fatalf("expected %s Grant", state)
	}
}
func expectMismatch(t *testing.T, sam browser, path, wantID, wantPerson, actualID, actualPerson string) {
	t.Helper()
	page := sam.request(inbox+path, nil, 200)
	if matches(page, wantID, wantPerson) || !matches(page, actualID, actualPerson) {
		t.Fatal("mapping check missed a routing error")
	}
}

func matches(page, requester, person string) bool {
	return strings.Contains(page, `id="runtime">`+requester+"<") && strings.Contains(page, `id="represented-user">`+person+"<")
}
func identity(t *testing.T, sam browser, path, requester, person string) string {
	t.Helper()
	page := sam.request(inbox+path, nil, 200)
	if !matches(page, requester, person) || !strings.Contains(page, `id="decision"`) {
		t.Fatalf("unexpected identity or Reviewer for %s", requester)
	}
	return page
}

func verifyAssignment(t *testing.T, page, origin, mode string) {
	t.Helper()
	for _, part := range []string{
		`id="workload-id">spiffe://example.org/ns/` + origin + "<",
		`id="gate-id">spiffe://example.org/ns/approvals/sa/oa-approval-protected-gate<`,
		mode + " Delegation", "revision 1", `id="delegation-id"`, `id="revoke-consent"`,
		`id="action">fakecrm.contacts.read<`, `id="account">synthetic<`, "Configured label · unverified",
	} {
		if !strings.Contains(page, part) {
			t.Fatalf("missing protected request evidence for %s", part)
		}
	}
}
func writes(t *testing.T, want string) {
	t.Helper()
	actual := strings.Join(strings.Fields(cluster(t, "writes")), " ")
	if actual != want {
		t.Fatal("unexpected provider mutations")
	}
}
func refused(t *testing.T, body, phrase string) {
	t.Helper()
	if !strings.Contains(body, phrase) {
		t.Fatalf("expected refusal containing %q", phrase)
	}
}
