//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

// Acceptance: a Grant expires. Bob's rule lets reusable Grants last 5s.
func TestAcceptance_AShortLeaseRunsOutAndTheNextCallAsksAgain(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	printed := asksForApproval(t, "bob-assistant", "contacts.list")
	decide(t, "bob", printed, "approve", map[string]string{"shape": "lease", "lifetime-lease": "5s"})
	approved := time.Now()

	if printed, res := agent(t, "bob-assistant", "contacts.list"); res.IsError {
		t.Fatalf("the lease didn't cover a read:\n%s", printed)
	}

	time.Sleep(time.Until(approved.Add(6 * time.Second)))
	asksForApproval(t, "bob-assistant", "contacts.list")
}

// Acceptance: a person revokes a reusable Grant from the inbox, and it stops
// at the next call.
func TestAcceptance_ARevokedLeaseStopsAndTheNextCallAsksAgain(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	printed := asksForApproval(t, "alice-assistant", "contacts.list")
	decide(t, "alice", printed, "approve", map[string]string{"shape": "lease"})
	if printed, res := agent(t, "alice-assistant", "contacts.list"); res.IsError {
		t.Fatalf("the lease didn't cover a read:\n%s", printed)
	}

	grants := signIn(t, "alice").Get(inboxURL + "/grants")
	revokes := grants.All(func(n *html.Node) bool { return n.Data == "form" && strings.HasPrefix(id(n), "revoke-") })
	if len(revokes) != 1 {
		t.Fatalf("Alice may revoke %d Grants, want the one lease:\n%s", len(revokes), grants.Body)
	}
	if done := grants.Form(id(revokes[0])).Submit(); done.Status != http.StatusOK {
		t.Fatalf("revoking: %d\n%s", done.Status, done.Body)
	}

	asksForApproval(t, "alice-assistant", "contacts.list")
}

// Acceptance: a Grant doesn't survive a Scope change. Raising contacts.list's
// floor to write puts a read lease below what the call now needs.
func TestAcceptance_APolicyEditRaisingTheFloorStopsALease(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	printed := asksForApproval(t, "alice-assistant", "contacts.list")
	decide(t, "alice", printed, "approve", map[string]string{"shape": "lease", "ceiling": "read"})
	if printed, res := agent(t, "alice-assistant", "contacts.list"); res.IsError {
		t.Fatalf("the lease didn't cover a read:\n%s", printed)
	}

	const policyFile = "policy/household.yaml"
	original := readState(t, policyFile)
	raised := strings.Replace(original, "floors:\n", "floors:\n  fakecrm.contacts.list: write\n", 1)
	if raised == original {
		t.Fatalf("the Policy has no floors to raise:\n%s", original)
	}
	writeState(t, policyFile, raised)
	t.Cleanup(func() {
		writeState(t, policyFile, original)
		waitForPolicy(t, func(p string) bool { return !strings.Contains(p, "fakecrm.contacts.list") })
	})
	waitForPolicy(t, func(p string) bool { return strings.Contains(p, "fakecrm.contacts.list") })

	asksForApproval(t, "alice-assistant", "contacts.list")
}

// waitForPolicy waits until the Policy in force, as Sam the admin sees it in
// the inbox, passes the check.
func waitForPolicy(t *testing.T, check func(document string) bool) {
	t.Helper()
	sam := signIn(t, "sam")
	deadline := time.Now().Add(30 * time.Second)
	for {
		page := sam.Get(inboxURL + "/policy")
		if page.Status == http.StatusOK && check(page.Text("document")) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the Policy in force never changed (%d):\n%s", page.Status, page.Text("document"))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// id is an element's id attribute.
func id(n *html.Node) string {
	for _, a := range n.Attr {
		if a.Key == "id" {
			return a.Val
		}
	}
	return ""
}
