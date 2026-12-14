package app_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// eitherAliceOrSam lets Sam review Alice's Runtime as well as Alice.
var eitherAliceOrSam = replaceRules(`  - match: {runtime: alice-assistant}
    requirements:
      - [represented_user, sam]
  - match: {runtime: bob-assistant}
    requirements:
      - [represented_user]
`)

// grantOf is the Grant an approved request issued.
func grantOf(t *testing.T, gw *oatest.Client, ref *gen.ApprovalRequestRef) string {
	t.Helper()
	s := status(t, gw, ref)
	if s.Grant == nil {
		t.Fatalf("the request issued no Grant: %+v", s)
	}
	return s.Grant.Id.String()
}

// reusableGrant has subject approve "this action, repeatedly" for the
// Runtime's Invocation with the seed, and returns the Grant's id.
func reusableGrant(t *testing.T, oa *oatest.Instance, gw *oatest.Client, runtime, subject, seed string) string {
	t.Helper()
	ref := pendingRef(t, authorize(gw, runtime, seed, "ask-"+seed))
	decideAs(t, oa, subject, ref, "approve", map[string]string{"shape": "named-reusable"})
	return grantOf(t, gw, ref)
}

// grantsPage signs subject in and opens the Grants page.
func grantsPage(t *testing.T, oa *oatest.Instance, subject string) *oatest.Page {
	t.Helper()
	b := oa.Browser(t)
	b.SignIn(subject)
	return b.Get("/grants")
}

func TestGrantsPage_ListsTheGrantsEachPersonMayRevoke(t *testing.T) {
	oa := oatest.Start(t, eitherAliceOrSam)
	gw := oa.Integration(gatewayToken)
	alices := reusableGrant(t, oa, gw, "alice-assistant", "alice-subject", "a")
	bobs := reusableGrant(t, oa, gw, "bob-assistant", "bob-subject", "b")

	for _, tc := range []struct {
		subject       string
		grants, kills []string
	}{
		// Alice is an admin: every Grant, and every Runtime's kill switch.
		{"alice-subject", []string{alices, bobs}, []string{"alice-assistant", "bob-assistant"}},
		// Bob, as Represented User, his own.
		{"bob-subject", []string{bobs}, []string{"bob-assistant"}},
		// Sam may review Alice's Runtime, so may revoke its Grant, but it
		// isn't his to cut off.
		{"sam-subject", []string{alices}, nil},
	} {
		page := grantsPage(t, oa, tc.subject)
		for _, id := range []string{alices, bobs} {
			if want := slices.Contains(tc.grants, id); page.Has("revoke-"+id) != want {
				t.Errorf("%s: Revoke for Grant %s shown %v, want %v", tc.subject, id, !want, want)
			}
		}
		for _, rt := range []string{"alice-assistant", "bob-assistant"} {
			if want := slices.Contains(tc.kills, rt); page.Has("kill-gateway-"+rt) != want {
				t.Errorf("%s: Revoke all for %s shown %v, want %v", tc.subject, rt, !want, want)
			}
		}
	}
	row := grantsPage(t, oa, "bob-subject").Text("grant-" + bobs)
	for _, want := range []string{"fakecrm.contacts.update", "This action, repeatedly", "write", "in 1 hour"} {
		if !strings.Contains(row, want) {
			t.Errorf("Grant row %q lacks %q", row, want)
		}
	}
}

func TestGrantsPage_SaysWhenThereIsNothingToRevoke(t *testing.T) {
	oa := oatest.Start(t, household)
	if page := grantsPage(t, oa, "sam-subject"); page.Status != http.StatusOK || !page.Has("no-grants") {
		t.Errorf("the Grants page with nothing on it: %d", page.Status)
	}
}

func TestRevoke_TheRepresentedUserMayRevokeWithoutBeingAReviewer(t *testing.T) {
	oa := oatest.Start(t, replaceRules(`  - match: {}
    requirements:
      - [sam]
`))
	gw := oa.Integration(gatewayToken)
	grant := reusableGrant(t, oa, gw, "bob-assistant", "sam-subject", "b")

	page := grantsPage(t, oa, "bob-subject").Form("revoke-" + grant).Submit()
	if page.Status != http.StatusOK || page.Has("revoke-"+grant) {
		t.Fatalf("after Bob revoked: %d", page.Status)
	}
	stillPending(t, authorize(gw, "bob-assistant", "after", "k"), "The Grant was revoked.")
}

func TestRevoke_AnAdminMayRevokeAnyGrantAndCutOffAnyRuntime(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	listRef := pendingRef(t, authorizeAs(gw, "list", "fakecrm.contacts.list", "read", "ask-list"))
	decideAs(t, oa, "alice-subject", listRef, "approve", map[string]string{"shape": "named-reusable"})
	alices := grantOf(t, gw, listRef)

	// Alice, an admin, revokes one of Bob's Grants, then cuts off his
	// Runtime once he has another.
	first := reusableGrant(t, oa, gw, "bob-assistant", "bob-subject", "b1")
	if page := grantsPage(t, oa, "alice-subject").Form("revoke-" + first).Submit(); page.Status != http.StatusOK || page.Has("revoke-"+first) {
		t.Fatalf("after the admin revoked Bob's Grant: %d", page.Status)
	}
	second := reusableGrant(t, oa, gw, "bob-assistant", "bob-subject", "b2")
	page := grantsPage(t, oa, "alice-subject").Form("kill-gateway-bob-assistant").Submit()
	if page.Status != http.StatusOK || page.Has("revoke-"+second) || page.Has("kill-gateway-bob-assistant") || !page.Has("revoke-"+alices) {
		t.Fatalf("after the admin cut off Bob's Runtime: %d", page.Status)
	}
	stillPending(t, authorize(gw, "bob-assistant", "after", "k"), "The Grant was revoked.")
	if kill := eventsOfType(oa.AuditEvents(), "runtime.kill_switch"); len(kill) != 1 || kill[0]["data"].(map[string]any)["revoked"] != "1" {
		t.Errorf("runtime.kill_switch events = %v", kill)
	}
}

func TestAcceptance_ARevokedGrantStopsAtTheNextAuthorizationAndItsClaimStillReportsItsOutcome(t *testing.T) {
	oa := oatest.Start(t, eitherAliceOrSam)
	gw := oa.Integration(gatewayToken)
	grant := reusableGrant(t, oa, gw, "alice-assistant", "alice-subject", "a")
	claim := allowed(t, authorize(gw, "alice-assistant", "in-flight", "k1"))

	// Sam, an eligible Reviewer, revokes it.
	page := grantsPage(t, oa, "sam-subject").Form("revoke-" + grant).Submit()
	if page.Status != http.StatusOK || page.Has("revoke-"+grant) {
		t.Fatalf("after revoking: %d, still listed %v", page.Status, page.Has("revoke-"+grant))
	}
	stillPending(t, authorize(gw, "alice-assistant", "next", "k2"), "The Grant was revoked.")

	// The claim made before still records its Outcome.
	res := gw.Post("/v1/authorizations/"+claim.Id.String()+"/outcome", map[string]any{"outcome": "executed"}, "k3")
	if res.Status != http.StatusOK {
		t.Errorf("reporting the in-flight claim's Outcome: %d %s", res.Status, res.Body)
	}
	revoked := eventsOfType(oa.AuditEvents(), "grant.revoked")
	if len(revoked) != 1 || revoked[0]["grant_id"] != grant || revoked[0]["actor"].(map[string]any)["id"] != "sam" ||
		revoked[0]["data"].(map[string]any)["kill_switch"] != "false" {
		t.Errorf("grant.revoked events = %v", revoked)
	}
	// Revoking it again changes nothing.
	again := oa.Browser(t)
	again.SignIn("sam-subject")
	if p := again.PostForm("/grants/"+grant+"/revoke", nil, oatest.PublicURL); p.Status != http.StatusConflict {
		t.Errorf("revoking a revoked Grant: %d", p.Status)
	}
}

func TestRevoke_OnlyThoseWhoMayRevokeCan(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	alices := reusableGrant(t, oa, gw, "alice-assistant", "alice-subject", "a")

	for _, subject := range []string{"bob-subject", "sam-subject"} {
		b := oa.Browser(t)
		b.SignIn(subject)
		if p := b.PostForm("/grants/"+alices+"/revoke", nil, oatest.PublicURL); p.Status != http.StatusNotFound {
			t.Errorf("%s revoking Alice's Grant: %d", subject, p.Status)
		}
		if p := b.PostForm("/runtimes/gateway/alice-assistant/kill-switch", nil, oatest.PublicURL); p.Status != http.StatusForbidden {
			t.Errorf("%s using Alice's kill switch: %d", subject, p.Status)
		}
		// Nor does the answer tell them which Runtimes exist.
		if p := b.PostForm("/runtimes/gateway/no-such-runtime/kill-switch", nil, oatest.PublicURL); p.Status != http.StatusForbidden {
			t.Errorf("%s using an unknown Runtime's kill switch: %d", subject, p.Status)
		}
	}
	allowed(t, authorize(gw, "alice-assistant", "still", "k"))
	if n := len(eventsOfType(oa.AuditEvents(), "grant.revoked")); n != 0 {
		t.Errorf("%d Grants were revoked", n)
	}
}

func TestAcceptance_TheKillSwitchRevokesEveryActiveGrantOfTheRuntime(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	first := reusableGrant(t, oa, gw, "alice-assistant", "alice-subject", "a")
	listRef := pendingRef(t, authorizeAs(gw, "list", "fakecrm.contacts.list", "read", "ask-list"))
	decideAs(t, oa, "alice-subject", listRef, "approve", map[string]string{"shape": "named-reusable"})
	second := grantOf(t, gw, listRef)
	bobs := reusableGrant(t, oa, gw, "bob-assistant", "bob-subject", "b")

	page := grantsPage(t, oa, "alice-subject").Form("kill-gateway-alice-assistant").Submit()
	if page.Status != http.StatusOK || page.Has("revoke-"+first) || page.Has("revoke-"+second) || !page.Has("revoke-"+bobs) {
		t.Fatalf("after Revoke all: %d", page.Status)
	}
	stillPending(t, authorize(gw, "alice-assistant", "after", "k1"), "The Grant was revoked.")
	allowed(t, authorize(gw, "bob-assistant", "bob-after", "k2"))

	events := oa.AuditEvents()
	kill := eventsOfType(events, "runtime.kill_switch")
	if len(kill) != 1 || kill[0]["requester"] != "alice-assistant" || kill[0]["actor"].(map[string]any)["id"] != "alice" ||
		kill[0]["data"].(map[string]any)["revoked"] != "2" {
		t.Errorf("runtime.kill_switch events = %v", kill)
	}
	revoked := eventsOfType(events, "grant.revoked")
	if len(revoked) != 2 {
		t.Fatalf("grant.revoked events = %v", revoked)
	}
	for _, ev := range revoked {
		if ev["data"].(map[string]any)["kill_switch"] != "true" || (ev["grant_id"] != first && ev["grant_id"] != second) {
			t.Errorf("grant.revoked = %v", ev)
		}
	}
}

func TestKillSwitch_ARepresentedUserCanCutOffTheirOwnRuntime(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	reusableGrant(t, oa, gw, "bob-assistant", "bob-subject", "b")
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	if p := bob.PostForm("/runtimes/gateway/bob-assistant/kill-switch", url.Values{}, oatest.PublicURL); p.Status != http.StatusOK {
		t.Fatalf("Bob's kill switch: %d", p.Status)
	}
	stillPending(t, authorize(gw, "bob-assistant", "after", "k"), "The Grant was revoked.")
}

// Acceptance: no Authorization racing a revocation uses the Grant after
// the revocation is recorded.
func TestAcceptance_ConcurrentAuthorizationsNeverUseAGrantAfterItsRevocation(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	grant := reusableGrant(t, oa, gw, "alice-assistant", "alice-subject", "a")
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")

	var wg sync.WaitGroup
	for i := range 30 {
		wg.Go(func() { authorize(gw, "alice-assistant", fmt.Sprintf("race-%d", i), fmt.Sprintf("k-%d", i)) })
		if i == 10 {
			wg.Go(func() {
				if p := alice.PostForm("/grants/"+grant+"/revoke", nil, oatest.PublicURL); p.Status != http.StatusOK {
					t.Errorf("revoking: %d", p.Status)
				}
			})
		}
	}
	wg.Wait()
	revoked := false
	for _, ev := range oa.AuditEvents() {
		switch {
		case ev["type"] == "grant.revoked":
			revoked = true
		case ev["type"] == "authorization.allowed" && revoked:
			t.Fatalf("an Authorization used the Grant after its revocation: %v", ev)
		}
	}
	if !revoked {
		t.Fatal("the Grant was not revoked")
	}
}

func TestKillSwitch_TheRuntimesNewRepresentedUserCanCutItOffAfterARemap(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	grant := reusableGrant(t, oa, gw, "alice-assistant", "alice-subject", "a")
	oa = oa.Restart(strings.Replace(household, "alice-assistant:\n      person: alice", "alice-assistant:\n      person: bob", 1))

	// The Grant is Alice's, so Bob may not revoke it alone, but the Runtime
	// is now his to cut off.
	page := grantsPage(t, oa, "bob-subject")
	if page.Has("revoke-"+grant) || !page.Has("kill-gateway-alice-assistant") || !page.Has("none-alone-gateway-alice-assistant") {
		t.Fatalf("Bob's Grants page: Revoke %v, Revoke all %v", page.Has("revoke-"+grant), page.Has("kill-gateway-alice-assistant"))
	}
	if page = page.Form("kill-gateway-alice-assistant").Submit(); page.Status != http.StatusOK || !page.Has("no-grants") {
		t.Fatalf("after Revoke all: %d", page.Status)
	}
	if revoked := eventsOfType(oa.AuditEvents(), "grant.revoked"); len(revoked) != 1 || revoked[0]["grant_id"] != grant {
		t.Errorf("grant.revoked events = %v", revoked)
	}
}
