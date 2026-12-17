//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

// Acceptance: a Grant expires. Bob's rule lets reusable Grants last 5s.
func TestAcceptance_AShortLeaseRunsOutAndTheNextCallAsksAgain(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	request := asksForApproval(t, "bob-assistant", "contacts.list")
	decide(t, "bob", request, "approve", map[string]string{"shape": "lease", "lifetime-lease": "5s"})
	approved := time.Now()

	goesThrough(t, "bob-assistant", "contacts.list")

	time.Sleep(time.Until(approved.Add(6 * time.Second)))
	asksForApproval(t, "bob-assistant", "contacts.list")
}

// Acceptance: a person revokes a reusable Grant from the inbox, and it stops
// at the next call.
func TestAcceptance_ARevokedLeaseStopsAndTheNextCallAsksAgain(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	request := asksForApproval(t, "alice-assistant", "contacts.list")
	decide(t, "alice", request, "approve", map[string]string{"shape": "lease"})
	goesThrough(t, "alice-assistant", "contacts.list")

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
	request := asksForApproval(t, "alice-assistant", "contacts.list")
	decide(t, "alice", request, "approve", map[string]string{"shape": "lease", "ceiling": "read"})
	goesThrough(t, "alice-assistant", "contacts.list")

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

	stale := asksForApproval(t, "alice-assistant", "contacts.list")
	// The request offers only write ceilings, and lowering the floor leaves it
	// pending, so a later run would find it instead of opening its own.
	t.Cleanup(func() { cancel(t, stale) })
}

// cancel has Sam the admin cancel a pending request.
func cancel(t *testing.T, request string) {
	t.Helper()
	page := signIn(t, "sam").Get(request)
	form := page.Form("cancel")
	if form == nil {
		t.Fatalf("no cancel form for sam on %s (%d):\n%s", page.URL, page.Status, page.Body)
	}
	if done := form.Submit(); done.Status != http.StatusOK {
		t.Fatalf("cancelling: %d\n%s", done.Status, done.Body)
	}
}

// waitForPolicy waits until the Policy in force, as Sam the admin sees it in
// the inbox, passes the check.
func waitForPolicy(t *testing.T, check func(document string) bool) {
	t.Helper()
	sam := signIn(t, "sam")
	if err := until(30*time.Second, func() error {
		if page := sam.Get(inboxURL + "/policy"); page.Status != http.StatusOK || !check(page.Text("document")) {
			return fmt.Errorf("the Policy in force never changed (%d):\n%s", page.Status, page.Text("document"))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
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
