package app_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// reusableRequest has Alice approve "this action, repeatedly" for her
// Runtime, and returns the request that issued the Grant.
func reusableRequest(t *testing.T, oa *oatest.Instance, gw *oatest.Client) *gen.ApprovalRequestRef {
	t.Helper()
	ref := pendingRef(t, authorize(gw, "alice-assistant", "ask", "ask"))
	decideAs(t, oa, "alice-subject", ref, "approve", map[string]string{"shape": "named-reusable"})
	return ref
}

// reportOutcome reports a claim's Outcome.
func reportOutcome(gw *oatest.Client, claim gen.Authorization, outcome, key string) *oatest.Response {
	return gw.Post("/v1/authorizations/"+claim.Id.String()+"/outcome", map[string]any{"outcome": outcome}, key)
}

// unsettled checks that a call was refused with outcome_unsettled, pointing
// at the request page where it can be settled.
func unsettled(t *testing.T, res *oatest.Response, ref *gen.ApprovalRequestRef) {
	t.Helper()
	refusedWith(t, res, "outcome_unsettled")
	p := res.Problem(t)
	want := oatest.PublicURL + requestPath(ref)
	if p.Detail == nil || !strings.Contains(*p.Detail, want) || p.SettleUrl == nil || *p.SettleUrl != want || p.ApprovalRequest != nil {
		t.Fatalf("outcome_unsettled: %s", res.Body)
	}
}

func TestAcceptance_AnUnknownOutcomeBlocksOnlyTheIdenticalCall(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := reusableRequest(t, oa, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "doubtful", "k1"))

	if res := reportOutcome(gw, claim, "unknown", "o1"); res.Status != http.StatusOK {
		t.Fatalf("reporting unknown: %d %s", res.Status, res.Body)
	}
	unsettled(t, authorize(gw, "alice-assistant", "doubtful", "k2"), ref)
	unsettled(t, gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "doubtful")}, "k3"), ref)
	// Another Invocation, and the same one from another Runtime, are unaffected.
	allowed(t, authorize(gw, "alice-assistant", "another", "k4"))
	pendingRef(t, authorize(gw, "bob-assistant", "doubtful", "k5"))

	// Each refusal is on the record.
	events := oa.AuditEvents()
	for _, typ := range []string{"authorization.denied", "approval_request.refused"} {
		n := 0
		for _, ev := range eventsOfType(events, typ) {
			if ev["code"] == "outcome_unsettled" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d %s events for outcome_unsettled, want 1", n, typ)
		}
	}
}

func TestAcceptance_AClaimWithNoReportBecomesUnknownAndALateReportSettlesIt(t *testing.T) {
	oa := oatest.Start(t, household, sweeping())
	gw := oa.Integration(gatewayToken)
	ref := reusableRequest(t, oa, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "silent", "k1"))

	oa.Clock.Advance(5 * time.Minute)
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "outcome.timed_out")) == 1 })
	if ev := eventsOfType(oa.AuditEvents(), "outcome.timed_out")[0]; ev["authorization_id"] != claim.Id.String() ||
		ev["actor"].(map[string]any)["kind"] != "system" || ev["approval_request_id"] != ref.Id.String() {
		t.Errorf("outcome.timed_out = %v", ev)
	}
	unsettled(t, authorize(gw, "alice-assistant", "silent", "k2"), ref)

	// The Integration finds out after all: that settles it.
	if res := reportOutcome(gw, claim, "executed", "o1"); res.Status != http.StatusOK {
		t.Fatalf("the late report: %d %s", res.Status, res.Body)
	}
	settled := eventsOfType(oa.AuditEvents(), "outcome.settled")
	if len(settled) != 1 || settled[0]["authorization_id"] != claim.Id.String() ||
		settled[0]["actor"].(map[string]any)["kind"] != "integration" || settled[0]["actor"].(map[string]any)["id"] != "gateway" ||
		settled[0]["data"].(map[string]any)["outcome"] != "executed" {
		t.Errorf("outcome.settled events = %v", settled)
	}
	allowed(t, authorize(gw, "alice-assistant", "silent", "k3"))
	for _, outcome := range []string{"not-executed", "unknown"} {
		if res := reportOutcome(gw, claim, outcome, "again-"+outcome); res.Status != http.StatusConflict || res.Problem(t).Code != "outcome_reported" {
			t.Errorf("reporting %s after settling: %d %s", outcome, res.Status, res.Body)
		}
	}
}

func TestOutcome_AnUnknownReportIsNotASettlement(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := reusableRequest(t, oa, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "doubtful", "k1"))
	reportOutcome(gw, claim, "unknown", "o1")

	// Unknown again is nothing new.
	if res := reportOutcome(gw, claim, "unknown", "o2"); res.Status != http.StatusOK {
		t.Errorf("reporting unknown twice: %d %s", res.Status, res.Body)
	}
	unsettled(t, authorize(gw, "alice-assistant", "doubtful", "k2"), ref)
	if res := reportOutcome(gw, claim, "not-executed", "o3"); res.Status != http.StatusOK {
		t.Fatalf("settling: %d %s", res.Status, res.Body)
	}
	allowed(t, authorize(gw, "alice-assistant", "doubtful", "k3"))
	reported := eventsOfType(oa.AuditEvents(), "outcome.reported")
	if len(reported) != 1 || reported[0]["data"].(map[string]any)["outcome"] != "unknown" {
		t.Errorf("outcome.reported events = %v", reported)
	}
}

func TestOutcome_AReportAfterTheClaimWindowSettlesItEvenBeforeTheSweep(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	reusableRequest(t, oa, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "late", "k1"))
	oa.Clock.Advance(5 * time.Minute)

	if res := reportOutcome(gw, claim, "not-executed", "o1"); res.Status != http.StatusOK {
		t.Fatalf("the late report: %d %s", res.Status, res.Body)
	}
	events := oa.AuditEvents()
	if len(eventsOfType(events, "outcome.timed_out")) != 1 || len(eventsOfType(events, "outcome.settled")) != 1 || len(eventsOfType(events, "outcome.reported")) != 0 {
		t.Errorf("events: %d timed out, %d settled, %d reported", len(eventsOfType(events, "outcome.timed_out")),
			len(eventsOfType(events, "outcome.settled")), len(eventsOfType(events, "outcome.reported")))
	}
	allowed(t, authorize(gw, "alice-assistant", "late", "k2"))
}

// inboxPage signs subject in and opens the inbox.
func inboxPage(t *testing.T, oa *oatest.Instance, subject string) *oatest.Page {
	t.Helper()
	b := oa.Browser(t)
	b.SignIn(subject)
	return b.Get("/")
}

// settleFrom submits a settle form on the request page as subject.
func settleFrom(t *testing.T, oa *oatest.Instance, subject string, ref *gen.ApprovalRequestRef, claim gen.Authorization, outcome string) *oatest.Page {
	t.Helper()
	page := requestPage(t, oa, subject, ref)
	form := page.Form("settle-" + claim.Id.String())
	if form == nil {
		t.Fatalf("%s has no settle form: %d", subject, page.Status)
	}
	form.Set("outcome", outcome)
	return form.Submit()
}

func TestAcceptance_APersonSettlesAnUnknownOutcomeFromTheRequestPage(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := reusableRequest(t, oa, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "doubtful", "k1"))
	reportOutcome(gw, claim, "unknown", "o1")

	// Alice, the Represented User, is told in her inbox; Bob isn't.
	inbox := inboxPage(t, oa, "alice-subject")
	if callout := inbox.Text("unknown-" + claim.Id.String()); !strings.Contains(callout, "alice-assistant") || !strings.Contains(callout, "fakecrm.contacts.update") {
		t.Errorf("Alice's callout: %q", callout)
	}
	if href := inbox.Attr("unknown-"+claim.Id.String(), "href"); href != "/outcomes/"+claim.Id.String() {
		t.Errorf("the callout links to %q", href)
	}
	// On the request page, each callout names the Invocation it settles.
	if callout := requestPage(t, oa, "alice-subject", ref).Text("unknown-" + claim.Id.String()); !strings.Contains(callout, claim.Id.String()) {
		t.Errorf("the request page's callout doesn't name its Authorization: %q", callout)
	}
	if inboxPage(t, oa, "bob-subject").Has("unknown-" + claim.Id.String()) {
		t.Errorf("Bob is shown Alice's unknown Outcome")
	}

	page := settleFrom(t, oa, "alice-subject", ref, claim, "not-executed")
	if page.Status != http.StatusOK || page.Has("settle-"+claim.Id.String()) {
		t.Fatalf("after settling: %d", page.Status)
	}
	if inboxPage(t, oa, "alice-subject").Has("unknown-" + claim.Id.String()) {
		t.Errorf("the callout outlived the settlement")
	}
	settled := eventsOfType(oa.AuditEvents(), "outcome.settled")
	if len(settled) != 1 || settled[0]["actor"].(map[string]any)["kind"] != "person" || settled[0]["actor"].(map[string]any)["id"] != "alice" ||
		settled[0]["data"].(map[string]any)["outcome"] != "not-executed" {
		t.Errorf("outcome.settled events = %v", settled)
	}
	allowed(t, authorize(gw, "alice-assistant", "doubtful", "k2"))

	// Settling it again changes nothing; nor does the Integration's report.
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	if p := alice.PostForm("/outcomes/"+claim.Id.String()+"/settle", url.Values{"outcome": {"executed"}}, oatest.PublicURL); p.Status != http.StatusConflict {
		t.Errorf("settling again: %d", p.Status)
	}
	if res := reportOutcome(gw, claim, "executed", "o2"); res.Status != http.StatusConflict {
		t.Errorf("a report after settling: %d", res.Status)
	}
}

func TestSettle_TheRepresentedUserAnEligibleReviewerOrAnAdminMay(t *testing.T) {
	onlySam := replaceRules(`  - match: {}
    requirements:
      - [sam]
`)
	for name, tc := range map[string]struct {
		policy, runtime, approver, settler string
	}{
		"the Represented User": {onlySam, "bob-assistant", "sam-subject", "bob-subject"},
		"an eligible Reviewer": {onlySam, "bob-assistant", "sam-subject", "sam-subject"},
		"an admin":             {household, "bob-assistant", "bob-subject", "alice-subject"},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, tc.policy)
			gw := oa.Integration(gatewayToken)
			ref := pendingRef(t, authorize(gw, tc.runtime, "ask", "ask"))
			decideAs(t, oa, tc.approver, ref, "approve", map[string]string{"shape": "named-reusable"})
			claim := allowed(t, authorize(gw, tc.runtime, "doubtful", "k1"))
			reportOutcome(gw, claim, "unknown", "o1")

			if !inboxPage(t, oa, tc.settler).Has("unknown-" + claim.Id.String()) {
				t.Errorf("no callout")
			}
			if page := settleFrom(t, oa, tc.settler, ref, claim, "executed"); page.Status != http.StatusOK {
				t.Fatalf("settling: %d", page.Status)
			}
			allowed(t, authorize(gw, tc.runtime, "doubtful", "k2"))
		})
	}
}

func TestSettle_NoOneElseMay(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	reusableRequest(t, oa, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "doubtful", "k1"))
	reportOutcome(gw, claim, "unknown", "o1")

	for _, subject := range []string{"bob-subject", "sam-subject"} {
		b := oa.Browser(t)
		b.SignIn(subject)
		if p := b.PostForm("/outcomes/"+claim.Id.String()+"/settle", url.Values{"outcome": {"executed"}}, oatest.PublicURL); p.Status != http.StatusNotFound {
			t.Errorf("%s settling: %d", subject, p.Status)
		}
	}
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	if p := alice.PostForm("/outcomes/"+claim.Id.String()+"/settle", url.Values{"outcome": {"unknown"}}, oatest.PublicURL); p.Status != http.StatusBadRequest {
		t.Errorf("settling as unknown: %d", p.Status)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "outcome.settled")); n != 0 {
		t.Errorf("%d settlements", n)
	}
}

func TestSettle_NeverRestoresTheGrant(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := approvedInvocation(t, oa, gw, "once")
	claim := allowed(t, authorize(gw, "alice-assistant", "once", "k1"))
	reportOutcome(gw, claim, "unknown", "o1")

	settleFrom(t, oa, "alice-subject", ref, claim, "not-executed")
	// It didn't run, but its one-time Grant is still used up.
	pendingRef(t, authorize(gw, "alice-assistant", "once", "k2"))
}

func TestAcceptance_AClaimPastItsWindowIsUnknownBeforeTheSweepRuns(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := reusableRequest(t, oa, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "silent", "k1"))
	oa.Clock.Advance(5 * time.Minute)

	unsettled(t, authorize(gw, "alice-assistant", "silent", "k2"), ref)
	if !inboxPage(t, oa, "alice-subject").Has("unknown-" + claim.Id.String()) {
		t.Errorf("no callout")
	}
	// The Integration doesn't know either: nothing new, but it is on record.
	if res := reportOutcome(gw, claim, "unknown", "o1"); res.Status != http.StatusOK {
		t.Errorf("a late unknown: %d %s", res.Status, res.Body)
	}
	if page := settleFrom(t, oa, "alice-subject", ref, claim, "executed"); page.Status != http.StatusOK {
		t.Fatalf("settling: %d", page.Status)
	}
	events := oa.AuditEvents()
	if len(eventsOfType(events, "outcome.timed_out")) != 1 || len(eventsOfType(events, "outcome.settled")) != 1 {
		t.Errorf("events: %d timed out, %d settled", len(eventsOfType(events, "outcome.timed_out")), len(eventsOfType(events, "outcome.settled")))
	}
	allowed(t, authorize(gw, "alice-assistant", "silent", "k3"))
}

func TestSettle_EligibilityIsForTheUnknownInvocationNotTheRequest(t *testing.T) {
	oa := oatest.Start(t, replaceRules(`  - match: {action: fakecrm.contacts.update}
    requirements:
      - [sam]
  - match: {action: fakecrm.contacts.delete}
    requirements:
      - [represented_user]
`))
	gw := oa.Integration(gatewayToken)
	// Sam, who reviews only updates, approves a lease over the whole CRM.
	ref := pendingRef(t, authorize(gw, "alice-assistant", "ask", "ask"))
	decideAs(t, oa, "sam-subject", ref, "approve", map[string]string{"shape": "lease", "ceiling": "write"})
	claim := allowed(t, authorizeAs(gw, "doubtful", "fakecrm.contacts.delete", "write", "k1"))
	reportOutcome(gw, claim, "unknown", "o1")

	// The unknown Invocation is a delete, which Sam may not review.
	if inboxPage(t, oa, "sam-subject").Has("unknown-" + claim.Id.String()) {
		t.Errorf("Sam is shown the unknown delete")
	}
	sam := oa.Browser(t)
	sam.SignIn("sam-subject")
	if p := sam.PostForm("/outcomes/"+claim.Id.String()+"/settle", url.Values{"outcome": {"executed"}}, oatest.PublicURL); p.Status != http.StatusNotFound {
		t.Errorf("Sam settling the unknown delete: %d", p.Status)
	}
	if page := settleFrom(t, oa, "alice-subject", ref, claim, "executed"); page.Status != http.StatusOK {
		t.Fatalf("Alice settling: %d", page.Status)
	}
}

func TestSettle_AReviewerOfOnlyTheUnknownInvocationSettlesItFromItsOwnPage(t *testing.T) {
	oa := oatest.Start(t, replaceRules(`  - match: {action: fakecrm.contacts.update}
    requirements:
      - [sam]
  - match: {action: fakecrm.contacts.delete}
    requirements:
      - [bob]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "ask", "ask"))
	decideAs(t, oa, "sam-subject", ref, "approve", map[string]string{"shape": "lease", "ceiling": "write"})
	claim := allowed(t, authorizeAs(gw, "doubtful", "fakecrm.contacts.delete", "write", "k1"))
	reportOutcome(gw, claim, "unknown", "o1")

	// Bob reviews deletes, so he may settle it, but not see the update
	// request whose Grant authorized it.
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	inbox := bob.Get("/")
	href := inbox.Attr("unknown-"+claim.Id.String(), "href")
	if href == "" {
		t.Fatal("Bob has no callout")
	}
	if p := bob.Get(requestPath(ref)); p.Status != http.StatusNotFound {
		t.Errorf("Bob opened the update request: %d", p.Status)
	}
	page := bob.Get(href)
	if page.Status != http.StatusOK || !strings.Contains(page.Text("invocation"), "fakecrm.contacts.delete") || page.Has("request-link") {
		t.Fatalf("Bob's Outcome page: %d %q, request link %v", page.Status, page.Text("invocation"), page.Has("request-link"))
	}
	form := page.Form("settle-" + claim.Id.String())
	if form == nil {
		t.Fatal("no settle form")
	}
	form.Set("outcome", "not-executed")
	if page = form.Submit(); page.Status != http.StatusOK || page.Has("settle-"+claim.Id.String()) || !strings.Contains(page.Text("settlement"), "bob") {
		t.Fatalf("after settling: %d %q", page.Status, page.Text("settlement"))
	}
	allowed(t, authorizeAs(gw, "doubtful", "fakecrm.contacts.delete", "write", "k2"))

	// Sam approved the Grant, but doesn't review deletes.
	sam := oa.Browser(t)
	sam.SignIn("sam-subject")
	if p := sam.Get(href); p.Status != http.StatusNotFound {
		t.Errorf("Sam opened the Outcome page: %d", p.Status)
	}
}

func TestOutcomePage_ShowsOnlyAnOutcomeThatIsOrWasUnknown(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	reusableRequest(t, oa, gw)
	inFlight := allowed(t, authorize(gw, "alice-assistant", "in-flight", "k1"))
	known := allowed(t, authorize(gw, "alice-assistant", "known", "k2"))
	reportOutcome(gw, known, "executed", "o1")
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")

	for name, claim := range map[string]gen.Authorization{"in flight": inFlight, "reported": known} {
		if p := alice.Get("/outcomes/" + claim.Id.String()); p.Status != http.StatusNotFound {
			t.Errorf("the page of a claim %s: %d", name, p.Status)
		}
	}
	// Once its window ends unreported it is unknown, swept or not.
	oa.Clock.Advance(5 * time.Minute)
	if p := alice.Get("/outcomes/" + inFlight.Id.String()); p.Status != http.StatusOK || !p.Has("settle-"+inFlight.Id.String()) {
		t.Errorf("the page of a claim past its window: %d", p.Status)
	}
}
