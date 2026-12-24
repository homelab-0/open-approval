package app_test

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// approvedInvocation has Alice approve "just this call" for her Runtime's Invocation
// with the seed, and returns the request.
func approvedInvocation(t *testing.T, oa *oatest.Instance, gw *oatest.Client, seed string) *gen.ApprovalRequestRef {
	t.Helper()
	ref := pendingRef(t, authorize(gw, "alice-assistant", seed, "ask-"+seed))
	decide(t, oa, "alice-subject", ref, "approve")
	return ref
}

// stillPending checks that an Authorization was refused with approval_pending,
// its detail giving the cause.
func stillPending(t *testing.T, res *oatest.Response, cause string) {
	t.Helper()
	refusedWith(t, res, "approval_pending")
	if detail := res.Problem(t).Detail; detail == nil || !strings.Contains(*detail, cause) {
		t.Errorf("detail = %s, want the cause %q", res.Body, cause)
	}
}

func TestAcceptance_AGrantNeverAuthorizesAnotherRuntimeOrConnection(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "dana-phone")

	// Bob's Runtime makes the identical call.
	refusedWith(t, authorize(gw, "bob-assistant", "dana-phone", "bob"), "approval_pending")

	// Alice's Runtime makes it through another connection.
	inv := invocation("alice-assistant", "dana-phone")
	inv["connection"].(map[string]any)["id"] = "conn-other-crm"
	refusedWith(t, gw.Post("/v1/authorizations", map[string]any{"invocation": inv}, "other-conn"), "approval_pending")

	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "alice"))
}

func revision(doc string, n int) string {
	before, after, ok := strings.Cut(doc, "runtime_revision: ")
	if !ok {
		panic("missing revision in fixture")
	}
	_, rest, _ := strings.Cut(after, "\n")
	return before + fmt.Sprintf("runtime_revision: %d\n", n) + rest
}
func remapAlice() string {
	s := strings.Replace(household, "person: alice", "person: bob", 1)
	return revision(strings.Replace(s, oatest.Hash("alice-assistant"), oatest.Hash("new-bob"), 1), 2)
}
func disableAlice() string {
	return revision(strings.Replace(household, "person: alice", "person: alice\n      enabled: false", 1), 2)
}
func removeAliceRuntime(doc string) string {
	return revision(doc[:strings.Index(doc, "    alice-assistant:")]+doc[strings.Index(doc, "    bob-assistant:"):], 2)
}
func withCredential(gw *oatest.Client, credential, seed, key string) *oatest.Response {
	inv := invocation("alice-assistant", seed)
	inv["credential_id"] = oatest.Hash(credential)
	return gw.Post("/v1/authorizations", map[string]any{"invocation": inv}, key)
}
func TestAcceptance_ReassignmentPermanentlyRevokesGrants(t *testing.T) {
	oa := oatest.Start(t, household)
	approvedInvocation(t, oa, oa.Integration(gatewayToken), "write")
	oa = oa.Restart(remapAlice())
	gw := oa.Integration(gatewayToken)
	refusedWith(t, authorize(gw, "alice-assistant", "write", "old"), "runtime_disabled")
	pendingRef(t, withCredential(gw, "new-bob", "write", "remapped"))
	oa = oa.Restart(revision(strings.Replace(household, oatest.Hash("alice-assistant"), oatest.Hash("new-alice"), 1), 3))
	pendingRef(t, withCredential(oa.Integration(gatewayToken), "new-alice", "write", "back"))
}

func TestAcceptance_DisablementPermanentlyRevokesGrants(t *testing.T) {
	oa := oatest.Start(t, household)
	approvedInvocation(t, oa, oa.Integration(gatewayToken), "write")
	oa = oa.Restart(disableAlice())
	refusedWith(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "write", "disabled"), "runtime_disabled")
	oa = oa.Restart(revision(household, 3))
	refusedWith(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "write", "enabled"), "approval_pending")
}

// onAccount is the household's Invocation with the seed through a connection
// whose label and provider account are as given.
func onAccount(seed, label, id string, verified bool) map[string]any {
	inv := invocation("alice-assistant", seed)
	inv["connection"] = map[string]any{
		"id": "conn-household-crm", "label": label,
		"account": map[string]any{"id": id, "verified": verified},
	}
	return map[string]any{"invocation": inv}
}

func TestAcceptance_AGrantStopsWhileTheConnectionsAccountIsAnother(t *testing.T) {
	for name, tc := range map[string]struct {
		approved, now map[string]any
		changed       bool
	}{
		"another verified account": {
			approved: onAccount("s", "Household CRM", "acct-42", true),
			now:      onAccount("s", "Household CRM", "acct-43", true),
			changed:  true,
		},
		"a verified account relabelled": {
			approved: onAccount("s", "Household CRM", "acct-42", true),
			now:      onAccount("s", "Renamed CRM", "acct-42", true),
		},
		"the account no longer verified": {
			approved: onAccount("s", "Household CRM", "acct-42", true),
			now:      onAccount("s", "Household CRM", "acct-42", false),
			changed:  true,
		},
		"only whether it is verified, under a label like its id": {
			approved: onAccount("s", "acct-42", "acct-42", true),
			now:      onAccount("s", "acct-42", "acct-42", false),
			changed:  true,
		},
		"an unverified account now verified": {
			approved: onAccount("s", "Household CRM", "acct-42", false),
			now:      onAccount("s", "Household CRM", "acct-42", true),
			changed:  true,
		},
		"an unverified account relabelled": {
			approved: onAccount("s", "Household CRM", "acct-42", false),
			now:      onAccount("s", "Another CRM", "acct-42", false),
			changed:  true,
		},
		"an unverified account under the same label": {
			approved: onAccount("s", "Household CRM", "acct-42", false),
			now:      onAccount("s", "Household CRM", "acct-99", false),
		},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, household)
			gw := oa.Integration(gatewayToken)
			ref := pendingRef(t, gw.Post("/v1/authorizations", tc.approved, "ask"))
			decide(t, oa, "alice-subject", ref, "approve")

			res := gw.Post("/v1/authorizations", tc.now, "now")
			if !tc.changed {
				allowed(t, res)
				return
			}
			stillPending(t, res, "provider account changed")
			// Back on the account it was approved for, the Grant applies again.
			allowed(t, gw.Post("/v1/authorizations", tc.approved, "back"))
		})
	}
}

func TestAcceptance_AGrantStopsWhileAFloorRaisesTheInvocationAboveItsCeiling(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "dana-phone")

	oa = oa.Restart(withFloors("  fakecrm.contacts.update: destructive\n"))
	gw = oa.Integration(gatewayToken)
	stillPending(t, authorize(gw, "alice-assistant", "dana-phone", "raised"), "above the Grant's ceiling")

	oa = oa.Restart(household)
	gw = oa.Integration(gatewayToken)
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "lowered"))
}

func TestAcceptance_AGrantStopsWhileARuleNoLongerAllowsItsShape(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	approveAs(t, oa, ref, map[string]string{"shape": "named-reusable"})

	for name, setting := range map[string]string{
		"exact only":    "    max_shape: exact\n",
		"one-time only": "    allow_reusable: false\n",
	} {
		t.Run(name, func(t *testing.T) {
			oa = oa.Restart(household + setting)
			gw = oa.Integration(gatewayToken)
			stillPending(t, authorize(gw, "alice-assistant", "other-input", name), "no longer allows the Grant's shape")

			oa = oa.Restart(household)
			gw = oa.Integration(gatewayToken)
			allowed(t, authorize(gw, "alice-assistant", "other-input", name+" undone"))
		})
	}
}

func TestAuthorize_SaysWhenTheGrantWasUsedUpOrHasExpired(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "dana-phone")
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "once"))
	stillPending(t, authorize(gw, "alice-assistant", "dana-phone", "twice"), "consumed")

	approvedInvocation(t, oa, gw, "dana-email")
	oa.Clock.Advance(15 * time.Minute)
	stillPending(t, authorize(gw, "alice-assistant", "dana-email", "late"), "expired")
}

// status fetches an Approval Request's status.
func status(t *testing.T, gw *oatest.Client, ref *gen.ApprovalRequestRef) gen.ApprovalRequest {
	t.Helper()
	var s gen.ApprovalRequest
	gw.Get("/v1/approval-requests/"+ref.Id.String()).JSON(t, &s)
	return s
}

// cancelled checks that a request was cancelled for the reason.
func cancelled(t *testing.T, gw *oatest.Client, ref *gen.ApprovalRequestRef, reason string) {
	t.Helper()
	if s := status(t, gw, ref); s.State != gen.Cancelled || s.Reason == nil || *s.Reason != reason {
		t.Errorf("want the request cancelled because %q, got %+v", reason, s)
	}
}

func TestRequest_AnotherAccountOnItsConnectionCancelsIt(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	asked := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	inv := invocation("alice-assistant", "elsewhere")
	inv["connection"].(map[string]any)["id"] = "conn-other-crm"
	elsewhere := pendingRef(t, gw.Post("/v1/authorizations", map[string]any{"invocation": inv}, "elsewhere"))

	// Bob's Runtime shows the connection now reaches another account.
	pendingRef(t, gw.Post("/v1/authorizations", onAccount("bob", "Household CRM", "acct-43", true), "bob"))

	const reason = "The connection's provider account changed."
	cancelled(t, gw, asked, reason)
	if s := status(t, gw, elsewhere); s.State != gen.Pending {
		t.Errorf("a request on another connection: %+v", s)
	}
	events := eventsOfType(oa.AuditEvents(), "approval_request.cancelled")
	if len(events) != 1 || events[0]["approval_request_id"] != asked.Id.String() || events[0]["reason"] != reason {
		t.Errorf("approval_request.cancelled events = %v", events)
	}
	// Asking again opens a new request rather than returning the cancelled one.
	if again := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "again")); again.Id == asked.Id {
		t.Error("the cancelled request was returned")
	}
}

func TestPolicyLoad_CancelsTheRequestsItMakesInvalid(t *testing.T) {
	for name, tc := range map[string]struct {
		policy, reason string
		// aliceOnly marks a change to Alice's Runtime alone: Bob's request
		// stays pending.
		aliceOnly bool
	}{
		"remapped":     {remapAlice(), "The Runtime's Represented User changed.", true},
		"disabled":     {disableAlice(), "The Runtime is disabled.", true},
		"unregistered": {removeAliceRuntime(household), "The Runtime is no longer registered to the Integration.", true},
		"a raised floor": {
			withFloors("  fakecrm.contacts.update: destructive\n"),
			"The action's effective Permission rose to destructive.", false,
		},
		"no rule": {
			strings.Replace(household, `action: "fakecrm.*"`, `action: "calendar.*"`, 1),
			"No Policy rule allows this action any more.", false,
		},
		"a deny rule": {
			household + "  - match: {action: fakecrm.contacts.update}\n    effect: deny\n",
			"A Policy rule now denies this action.", false,
		},
		"no eligible Reviewer": {
			replaceRules("  - match: {action: \"fakecrm.*\"}\n    requirements:\n      - [represented_user]\n      - [sam]\n      - [sam]\n"),
			"No eligible Reviewers can meet every Review Requirement any more.", false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, household)
			gw := oa.Integration(gatewayToken)
			ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
			bobs := pendingRef(t, authorize(gw, "bob-assistant", "dana-phone", "bob"))

			oa = oa.Restart(tc.policy)
			gw = oa.Integration(gatewayToken)
			cancelled(t, gw, ref, tc.reason)
			if s := status(t, gw, bobs); tc.aliceOnly && s.State != gen.Pending {
				t.Errorf("bob's request: %+v", s)
			}
		})
	}
}

func TestPolicyReload_CancelsTheRequestsItMakesInvalid(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))

	writePolicy(t, oa, "tenant.yaml", remapAlice())
	waitFor(t, func() bool { return status(t, gw, ref).State == gen.Cancelled })
	cancelled(t, gw, ref, "The Runtime's Represented User changed.")
	events := eventsOfType(oa.AuditEvents(), "approval_request.cancelled")
	if len(events) != 1 || events[0]["policy_version"] != float64(2) {
		t.Errorf("approval_request.cancelled events = %v", events)
	}
}

func TestPolicyLoad_ApprovesARequestItsApprovalsNowMeet(t *testing.T) {
	oa := oatest.Start(t, selfAndParent)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	decideAs(t, oa, "alice-subject", ref, "approve", map[string]string{"shape": "named-reusable", "lifetime-named-reusable": "30m0s"})

	oa.Clock.Advance(10 * time.Minute)
	oa = oa.Restart(household)
	gw = oa.Integration(gatewayToken)
	s := status(t, gw, ref)
	if s.State != gen.Approved || s.Grant == nil || s.Grant.Shape != gen.Named ||
		!s.Grant.ExpiresAt.Equal(oatest.Epoch.Add(40*time.Minute)) {
		t.Fatalf("want approved with the named Grant Alice chose, for 30 minutes from the load: %+v", s)
	}
	allowed(t, authorize(gw, "alice-assistant", "other-input", "named"))
	if n := len(eventsOfType(oa.AuditEvents(), "grant.issued")); n != 1 {
		t.Errorf("grant.issued events = %d, want 1", n)
	}
}

func TestPolicyLoad_CancelsARequestWhoseChosenGrantItNoLongerAllows(t *testing.T) {
	oa := oatest.Start(t, selfAndParent)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	decideAs(t, oa, "alice-subject", ref, "approve", map[string]string{"shape": "named-reusable"})

	oa = oa.Restart(household + "    allow_reusable: false\n")
	gw = oa.Integration(gatewayToken)
	cancelled(t, gw, ref, "The Policy no longer allows the Grant the last Reviewer to approve chose.")
}

func TestInbox_SaysWhyARequestWasCancelled(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	oa = oa.Restart(strings.Replace(household, `action: "fakecrm.*"`, `action: "calendar.*"`, 1))

	const reason = "No Policy rule allows this action any more."
	alice := oa.Browser(t).SignIn("alice-subject")
	if row := alice.Text(rowID(ref)); !strings.Contains(row, "Cancelled") || !strings.Contains(row, reason) {
		t.Errorf("Recently decided row = %q", row)
	}
	page := requestPage(t, oa, "alice-subject", ref)
	if page.Text("state") != "Cancelled" || page.Text("cancel-reason") != reason {
		t.Errorf("request page: state %q, reason %q", page.Text("state"), page.Text("cancel-reason"))
	}
}

func TestDecide_AStaleFormOnACancelledRequestSaysWhy(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	form := requestPage(t, oa, "alice-subject", ref).Form("decision")

	pendingRef(t, gw.Post("/v1/authorizations", onAccount("other", "Household CRM", "acct-43", true), "other"))
	page := form.Set("verdict", "approve").Submit()
	if page.Status != http.StatusConflict || !strings.Contains(page.Body, "The connection&#39;s provider account changed.") {
		t.Errorf("a Decision on the cancelled request: %d\n%s", page.Status, page.Body)
	}
	cancelled(t, gw, ref, "The connection's provider account changed.")
}

func TestPolicyLoad_IssuesTheGrantOfTheLastReviewerWhoseApprovalCounts(t *testing.T) {
	everyone := replaceRules("  - match: {action: \"fakecrm.*\"}\n    requirements:\n      - [represented_user]\n      - [bob]\n      - [sam]\n")
	oa := oatest.Start(t, everyone)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	decideAs(t, oa, "alice-subject", ref, "approve", map[string]string{"shape": "exact"})
	decideAs(t, oa, "sam-subject", ref, "approve", map[string]string{"shape": "named-reusable"})

	// Only Alice's approval is needed now, and only hers counts.
	oa = oa.Restart(strings.Replace(everyone, "      - [bob]\n      - [sam]\n", "", 1))
	gw = oa.Integration(gatewayToken)
	if s := status(t, gw, ref); s.State != gen.Approved || s.Grant == nil || s.Grant.Shape != gen.Exact {
		t.Errorf("want approved with Alice's exact Grant, not Sam's: %+v", s)
	}
}

func TestRequest_ItsAccountNoLongerVerifiedCancelsIt(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	asked := pendingRef(t, gw.Post("/v1/authorizations", onAccount("s", "acct-42", "acct-42", true), "ask"))
	pendingRef(t, gw.Post("/v1/authorizations", onAccount("t", "acct-42", "acct-42", false), "unverified"))
	cancelled(t, gw, asked, "The connection's provider account changed.")
}

func TestRequest_ADisabledRuntimeShowingAnotherAccountCancelsIt(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	asked := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	inv := onAccount("retired", "Household CRM", "acct-43", true)
	inv["invocation"].(map[string]any)["runtime_id"] = "retired-assistant"
	inv["invocation"].(map[string]any)["credential_id"] = oatest.Hash("retired-assistant")
	refusedWith(t, gw.Post("/v1/authorizations", inv, "retired"), "runtime_disabled")
	cancelled(t, gw, asked, "The connection's provider account changed.")
}

func TestPolicyLoad_RecordsTheReviewerWhoseChoiceItIssues(t *testing.T) {
	oa := oatest.Start(t, selfAndParent)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	decideAs(t, oa, "alice-subject", ref, "approve", nil)
	oa = oa.Restart(household)

	for _, typ := range []string{"approval_request.approved", "grant.issued"} {
		if ev := eventsOfType(oa.AuditEvents(), typ); len(ev) != 1 || ev[0]["reviewer"] != "alice" {
			t.Errorf("%s events = %v, want one naming alice", typ, ev)
		}
	}
}

func TestAuthorize_KeepsTheCauseWhenTheIdenticalRequestWasDenied(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "dana-phone")
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "once"))
	again := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "twice"))
	decide(t, oa, "alice-subject", again, "deny")

	res := authorize(gw, "alice-assistant", "dana-phone", "thrice")
	refusedWith(t, res, "approval_denied")
	if detail := res.Problem(t).Detail; detail == nil || !strings.Contains(*detail, "The Grant was consumed.") {
		t.Errorf("detail = %s, want the cause", res.Body)
	}
}

func TestPolicyReload_RetriesAReCheckThatFailed(t *testing.T) {
	oa := oatest.Start(t, selfAndParent, reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "ask"))
	decideAs(t, oa, "alice-subject", ref, "approve", nil)

	// The approval the reload would record can't be written for now.
	if err := oa.AsDatabaseAdmin(`ALTER TABLE audit_events ADD CONSTRAINT refuse_approved CHECK (type <> 'approval_request.approved')`); err != nil {
		t.Fatal(err)
	}
	writePolicy(t, oa, "tenant.yaml", household)
	waitFor(t, func() bool { return strings.Contains(oa.Logs(), "re-checking pending requests failed") })
	if s := status(t, gw, ref); s.State != gen.Pending {
		t.Fatalf("while the re-check fails: %+v", s)
	}

	// Once it can be, the next check approves it, though the Policy is unchanged.
	if err := oa.AsDatabaseAdmin(`ALTER TABLE audit_events DROP CONSTRAINT refuse_approved`); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return status(t, gw, ref).State == gen.Approved })
}

// Acceptance: an account change cancelling several pending requests while
// their Reviewer decides them settles each request one way or the other.
func TestAcceptance_ConcurrentAccountChangeAndDecisionsSettleEachRequest(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	for round := range 5 {
		var refs []*gen.ApprovalRequestRef
		var forms []*oatest.Form
		for i := range 4 {
			seed := fmt.Sprintf("r%d-%d", round, i)
			ref := pendingRef(t, gw.Post("/v1/authorizations", onAccount(seed, "Household CRM", fmt.Sprint("acct-", round), true), seed))
			refs = append(refs, ref)
			forms = append(forms, alice.Get(requestPath(ref)).Form("decision").Set("verdict", "approve"))
		}
		var wg sync.WaitGroup
		var changed *oatest.Response
		wg.Go(func() {
			changed = gw.Post("/v1/authorizations", onAccount(fmt.Sprint("change-", round), "Household CRM", fmt.Sprint("acct-", round+1), true), fmt.Sprint("change-", round))
		})
		pages := make([]*oatest.Page, len(forms))
		for i, f := range forms {
			wg.Go(func() { pages[i] = f.Submit() })
		}
		wg.Wait()
		if changed.Status != http.StatusForbidden {
			t.Errorf("round %d: the Authorization showing the new account got %d: %s", round, changed.Status, changed.Body)
		}
		for i, p := range pages {
			if p.Status != http.StatusOK && p.Status != http.StatusConflict {
				t.Errorf("round %d: a Decision got %d", round, p.Status)
			}
			if s := status(t, gw, refs[i]); s.State != gen.Approved && s.State != gen.Cancelled {
				t.Errorf("round %d: request %d is %s", round, i, s.State)
			}
		}
	}
}

func TestRevocation_PreventsReplayOfAnEarlierSuccess(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "transfer")
	first := allowed(t, authorize(gw, "alice-assistant", "transfer", "retry"))
	if again := allowed(t, authorize(gw, "alice-assistant", "transfer", "retry")); again.Id != first.Id {
		t.Fatal("retry consumed another Grant")
	}
	oa = oa.Restart(disableAlice())
	oa = oa.Restart(revision(household, 3))
	refusedWith(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "transfer", "retry"), "runtime_disabled")
}
