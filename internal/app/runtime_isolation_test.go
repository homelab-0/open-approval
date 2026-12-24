package app_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// All four Runtimes ask for the same write. Sam is the only Reviewer.
// This starts at the Integration API, after the backend selects a Runtime.
func TestAcceptance_IndependentReviewKeepsGrantsSeparateAcrossRuntimes(t *testing.T) {
	oa := oatest.Start(t, fmt.Sprintf(`
tenant: household
people:
  alice: {subject: alice-subject}
  bob: {subject: bob-subject}
  sam: {subject: sam-subject}
integrations:
  gateway:
    token_sha256: [%q]
runtime_revision: 1
runtimes:
  gateway:
    alice-personal: {person: alice, type: personal, credential_ids: [%q]}
    alice-coding: {person: alice, type: personal, credential_ids: [%q]}
    bob-personal: {person: bob, type: personal, credential_ids: [%q]}
    maintenance: {type: automation, credential_ids: [%q]}
rules:
  - match: {action: fakecrm.contacts.update}
    requirements:
      - [sam]
`, oatest.Hash(gatewayToken), oatest.Hash("alice-personal"), oatest.Hash("alice-coding"), oatest.Hash("bob-personal"), oatest.Hash("maintenance")))
	gw := oa.Integration(gatewayToken)
	const input = "same-write"
	a := pendingRef(t, authorize(gw, "alice-personal", input, "ask-alice"))
	b := pendingRef(t, authorize(gw, "bob-personal", input, "ask-bob"))
	if a.Id == b.Id {
		t.Fatal("Alice and Bob shared an Approval Request")
	}

	checkInbox := func(subject string, own, other *gen.ApprovalRequestRef) *oatest.Browser {
		t.Helper()
		browser := oa.Browser(t)
		inbox := browser.SignIn(subject)
		if rows := inbox.RowIDs("waiting"); !slices.Equal(rows, []string{rowID(own)}) || len(inbox.RowIDs("needs")) != 0 {
			t.Fatalf("%s: waiting = %v, needs = %v", subject, rows, inbox.RowIDs("needs"))
		}
		if page := browser.Get(requestPath(other)); page.Status != http.StatusNotFound {
			t.Fatalf("%s got %d for the other person's request", subject, page.Status)
		}
		form := url.Values{"verdict": {"approve"}, "shape": {"exact"}}
		if page := browser.PostForm(requestPath(own)+"/decision", form, oatest.PublicURL); page.Status != http.StatusForbidden || !page.Has("not-eligible") {
			t.Fatalf("%s self-approval returned %d instead of an eligibility refusal", subject, page.Status)
		}
		return browser
	}
	alice := checkInbox("alice-subject", a, b)
	bob := checkInbox("bob-subject", b, a)

	// Try the other Runtimes while Alice's one-time Grant is still unspent.
	decide(t, oa, "sam-subject", a, "approve")
	if retry := pendingRef(t, authorize(gw, "bob-personal", input, "retry-bob")); retry.Id != b.Id {
		t.Fatal("Bob's retry lost his pending request")
	}
	coding := pendingRef(t, authorize(gw, "alice-coding", input, "ask-coding"))
	job := pendingRef(t, authorize(gw, "maintenance", input, "ask-job"))
	needs := oa.Browser(t).SignIn("sam-subject").RowIDs("needs")
	want := []string{rowID(b), rowID(coding), rowID(job)}
	slices.Sort(needs)
	slices.Sort(want)
	if !slices.Equal(needs, want) {
		t.Fatalf("Sam's requests = %v, want %v", needs, want)
	}
	for _, browser := range []*oatest.Browser{alice, bob} {
		if page := browser.Get(requestPath(job)); page.Status != http.StatusNotFound {
			t.Fatalf("personal inbox could open the maintenance request: %d", page.Status)
		}
	}
	decide(t, oa, "sam-subject", b, "deny")
	refusedWith(t, authorize(gw, "bob-personal", input, "denied"), "approval_denied")
	allowed(t, authorize(gw, "alice-personal", input, "use-once"))
	refusedWith(t, authorize(gw, "alice-personal", input, "used"), "approval_pending")
	decide(t, oa, "sam-subject", job, "approve")
	allowed(t, authorize(gw, "maintenance", input, "run-job"))
	assertPending(t, gw, coding)
}
