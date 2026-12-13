package app_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// decide signs subject in, opens the request page and submits the decision
// form with the verdict. It returns the page the form leads to.
func decide(t *testing.T, oa *oatest.Instance, subject string, ref *gen.ApprovalRequestRef, verdict string) *oatest.Page {
	t.Helper()
	b := oa.Browser(t)
	b.SignIn(subject)
	page := b.Get(requestPath(ref))
	form := page.Form("decision")
	if form == nil {
		t.Fatalf("%s has no decision form on %s (%d):\n%s", subject, page.URL, page.Status, page.Body)
	}
	return form.Set("verdict", verdict).Submit()
}

func requestPath(ref *gen.ApprovalRequestRef) string { return "/requests/" + ref.Id.String() }

// allowed decodes a successful Authorization.
func allowed(t *testing.T, res *oatest.Response) gen.Authorization {
	t.Helper()
	if res.Status != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", res.Status, res.Body)
	}
	var a gen.Authorization
	res.JSON(t, &a)
	return a
}

func TestApprove_JustThisCallLetsTheRetriedCallThroughOnce(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))

	oa.Clock.Advance(2 * time.Minute)
	page := decide(t, oa, "alice-subject", ref, "approve")
	if page.Status != http.StatusOK || page.Text("state") != "Approved" {
		t.Fatalf("after approving: %d, state %q", page.Status, page.Text("state"))
	}

	decidedAt := oatest.Epoch.Add(2 * time.Minute)
	statusRes := gw.Get("/v1/approval-requests/" + ref.Id.String())
	var status gen.ApprovalRequest
	statusRes.JSON(t, &status)
	if status.State != gen.Approved || status.UnmetRequirements != 0 || status.Grant == nil ||
		status.Grant.Shape != gen.Exact || !status.Grant.ExpiresAt.Equal(decidedAt.Add(15*time.Minute)) {
		t.Errorf("status once approved = %s", statusRes.Body)
	}
	authorizeRes := authorize(gw, "alice-assistant", "dana-phone", "k2")
	a := allowed(t, authorizeRes)
	if a.Grant.Id != status.Grant.Id {
		t.Errorf("the call was authorized under Grant %s, not the request's %s", a.Grant.Id, status.Grant.Id)
	}
	// Integrations never learn who decided.
	for _, body := range [][]byte{statusRes.Body, authorizeRes.Body} {
		if strings.Contains(string(body), "alice") || strings.Contains(string(body), "inbox") {
			t.Errorf("an Integration was told who decided, or how: %s", body)
		}
	}
	if a.Grant.Shape != gen.Exact || !a.Grant.ExpiresAt.Equal(decidedAt.Add(15*time.Minute)) {
		t.Errorf("grant = %+v, want an exact Grant for 15 minutes from the Decision", a.Grant)
	}
	if a.OutcomeDueBy == nil || !a.OutcomeDueBy.Equal(decidedAt.Add(5*time.Minute)) {
		t.Errorf("outcome_due_by = %v, want the claim window from now", a.OutcomeDueBy)
	}

	// The Grant was for one call: the next identical call asks again.
	again := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k3"))
	if again.Id == ref.Id {
		t.Error("a consumed Grant's request was reused")
	}
}

func TestApprove_AnotherPayloadOpensANewRequest(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decide(t, oa, "alice-subject", ref, "approve")

	other := pendingRef(t, authorize(gw, "alice-assistant", "dana-email", "k2"))
	if other.Id == ref.Id {
		t.Fatal("a changed payload used the approved request")
	}
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k3"))
}

func TestDeny_TheIdenticalCallIsDeniedUntilTheRequestWouldHaveExpired(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))

	page := decide(t, oa, "alice-subject", ref, "deny")
	if page.Text("state") != "Denied" || page.Has("decision") {
		t.Fatalf("after denying: state %q, decision form shown %v", page.Text("state"), page.Has("decision"))
	}
	var status gen.ApprovalRequest
	gw.Get("/v1/approval-requests/"+ref.Id.String()).JSON(t, &status)
	if status.State != gen.Denied || status.Grant != nil {
		t.Errorf("status after a denial = %+v", status)
	}

	for _, res := range []*oatest.Response{
		authorize(gw, "alice-assistant", "dana-phone", "k2"),
		gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "dana-phone")}, "k3"),
	} {
		p := res.Problem(t)
		if res.Status != http.StatusForbidden || p.Code != "approval_denied" || p.DeniedUntil == nil || !p.DeniedUntil.Equal(ref.ExpiresAt) {
			t.Fatalf("the identical call after a denial: %d %s", res.Status, res.Body)
		}
		if p.ApprovalRequest == nil || p.ApprovalRequest.Id != ref.Id {
			t.Errorf("the denial does not point at the denied request: %s", res.Body)
		}
	}

	oa.Clock.Advance(time.Hour)
	if again := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k4")); again.Id == ref.Id {
		t.Fatal("the denied request was reopened")
	}
}

// Acceptance: only an eligible Reviewer can decide.
func TestAcceptance_OnlyAnEligibleReviewerCanDecide(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "bob-assistant", "bob-call", "k1"))
	forge := func(b *oatest.Browser) *oatest.Page {
		return b.PostForm(requestPath(ref)+"/decision", url.Values{"verdict": {"approve"}, "shape": {"exact"}}, oatest.PublicURL)
	}

	// Alice, an admin, sees Bob's request but isn't one of its Reviewers.
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	if page := alice.Get(requestPath(ref)); page.Status != http.StatusOK || page.Has("decision") {
		t.Fatalf("the admin's view of Bob's request: %d, decision form shown %v", page.Status, page.Has("decision"))
	}
	if page := forge(alice); page.Status != http.StatusForbidden || !page.Has("not-eligible") {
		t.Fatalf("a forged decision by an ineligible admin: %d", page.Status)
	}
	// Sam can't even see it, so learns nothing of it; his attempt is recorded.
	sam := oa.Browser(t)
	sam.SignIn("sam-subject")
	if page := forge(sam); page.Status != http.StatusNotFound {
		t.Fatalf("a decision by someone who can't see the request: %d", page.Status)
	}
	assertPending(t, gw, ref)
	refused := eventsOfType(oa.AuditEvents(), "decision.refused")
	if len(refused) != 2 || refused[0]["reviewer"] != "alice" || refused[1]["reviewer"] != "sam" ||
		refused[0]["code"] != "not_eligible" || refused[1]["code"] != "not_eligible" {
		t.Fatalf("decision.refused events = %v", refused)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "decision.recorded")); n != 0 {
		t.Fatalf("%d Decisions were recorded", n)
	}

	// Bob is eligible, but Policy changes while his page is open so that
	// only Alice may review: the Decision is re-checked when he submits it.
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	form := bob.Get(requestPath(ref)).Form("decision")
	if form == nil {
		t.Fatal("Bob, the Represented User, has no decision form")
	}
	oa = oa.Restart(strings.Replace(household, "      - [represented_user]", "      - [alice]", 1))
	if page := forge(bob.On(oa)); page.Status != http.StatusForbidden {
		t.Fatalf("a decision no longer allowed by Policy: %d", page.Status)
	}
	assertPending(t, oa.Integration(gatewayToken), ref)
}

func TestDecide_ALateDecisionIsRefusedAndSaysWhy(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	form := url.Values{"verdict": {"approve"}, "shape": {"exact"}}

	// Alice's page stayed open past the request's expiry.
	oa.Clock.Advance(61 * time.Minute)
	page := alice.PostForm(requestPath(ref)+"/decision", form, oatest.PublicURL)
	if page.Status != http.StatusConflict || !page.Has("not-pending") || !strings.Contains(page.Text("not-pending"), "expired") {
		t.Fatalf("a decision on an expired request: %d %q", page.Status, page.Text("not-pending"))
	}
	if n := len(eventsOfType(oa.AuditEvents(), "decision.recorded")); n != 0 {
		t.Fatalf("%d Decisions were recorded", n)
	}
	refused := eventsOfType(oa.AuditEvents(), "decision.refused")
	if len(refused) != 1 || refused[0]["reviewer"] != "alice" || refused[0]["code"] != "not_pending" {
		t.Fatalf("decision.refused events = %v", refused)
	}

	// Submitting your own Decision twice is no refusal: the page shows it.
	ref = pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
	decide(t, oa, "alice-subject", ref, "approve")
	if page := alice.PostForm(requestPath(ref)+"/decision", form, oatest.PublicURL); page.Status != http.StatusOK || page.Text("state") != "Approved" {
		t.Fatalf("a repeated decision: %d, state %q", page.Status, page.Text("state"))
	}
	if n := len(eventsOfType(oa.AuditEvents(), "decision.refused")); n != 1 {
		t.Fatalf("a repeated decision was refused: %d refusals", n)
	}
}

func assertPending(t *testing.T, gw *oatest.Client, ref *gen.ApprovalRequestRef) {
	t.Helper()
	var status gen.ApprovalRequest
	gw.Get("/v1/approval-requests/"+ref.Id.String()).JSON(t, &status)
	if status.State != gen.Pending {
		t.Fatalf("the request is %s, want still pending", status.State)
	}
}

// Acceptance: a double-submitted decision form records one Decision.
func TestAcceptance_ConcurrentDecisionSubmissionsRecordOneDecision(t *testing.T) {
	oa := oatest.Start(t, household)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	form := alice.Get(requestPath(ref)).Form("decision").Set("verdict", "approve")

	pages := make([]*oatest.Page, 2)
	var wg sync.WaitGroup
	for i := range pages {
		wg.Go(func() { pages[i] = form.Submit() })
	}
	wg.Wait()
	for _, p := range pages {
		if p.Status != http.StatusOK || p.Text("state") != "Approved" {
			t.Errorf("a submission ended at %d, state %q", p.Status, p.Text("state"))
		}
	}
	events := oa.AuditEvents()
	if n, g := len(eventsOfType(events, "decision.recorded")), len(eventsOfType(events, "grant.issued")); n != 1 || g != 1 {
		t.Fatalf("%d Decisions recorded and %d Grants issued, want 1 and 1", n, g)
	}
	if n := len(alice.Get(requestPath(ref)).All(hasClass("decision-approve"))); n != 1 {
		t.Fatalf("the request page shows %d approvals", n)
	}
}

// Acceptance: 50 Authorizations race for one one-time Grant, and exactly one
// claim succeeds.
func TestAcceptance_ConcurrentCallsConsumeAOneTimeGrantOnce(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k0"))
	decide(t, oa, "alice-subject", ref, "approve")

	statuses := make([]int, 50)
	var wg sync.WaitGroup
	for i := range statuses {
		wg.Go(func() { statuses[i] = authorize(gw, "alice-assistant", "dana-phone", fmt.Sprintf("race-%d", i)).Status })
	}
	wg.Wait()
	ok := 0
	for _, s := range statuses {
		switch s {
		case http.StatusOK:
			ok++
		case http.StatusForbidden:
		default:
			t.Errorf("a racing call got %d", s)
		}
	}
	events := oa.AuditEvents()
	if ok != 1 || len(eventsOfType(events, "grant.consumed")) != 1 || len(eventsOfType(events, "authorization.allowed")) != 1 {
		t.Fatalf("%d calls were authorized, %d consumptions recorded; want exactly one",
			ok, len(eventsOfType(events, "grant.consumed")))
	}
}

// Acceptance: a retried Authorization with the same Idempotency-Key returns
// the same claim.
func TestAcceptance_ARetriedAuthorizationReturnsTheSameClaim(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k0"))
	decide(t, oa, "alice-subject", ref, "approve")

	first := allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	retry := authorize(gw, "alice-assistant", "dana-phone", "k1")
	if again := allowed(t, retry); again.Id != first.Id || retry.Header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("the retry got claim %s (replayed %q), want %s", again.Id, retry.Header.Get("Idempotent-Replayed"), first.Id)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "grant.consumed")); n != 1 {
		t.Fatalf("the Grant was consumed %d times", n)
	}
}

func TestAuthorize_AReadGetsNoClaim(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	read := invocation("alice-assistant", "dana-lookup")
	read["action"] = map[string]any{"id": "fakecrm.contacts.get", "title": "Look up a contact", "declared_permission": "read"}
	body := map[string]any{"invocation": read}
	ref := pendingRef(t, gw.Post("/v1/authorizations", body, "k1"))
	decide(t, oa, "alice-subject", ref, "approve")

	a := allowed(t, gw.Post("/v1/authorizations", body, "k2"))
	if a.OutcomeDueBy != nil {
		t.Errorf("a read was given a claim due by %s", a.OutcomeDueBy)
	}
	// The Grant was still for one call.
	pendingRef(t, gw.Post("/v1/authorizations", body, "k3"))
}

func TestAuthorize_AnApprovedWriteRedeclaredAsAReadStillGetsAClaim(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decide(t, oa, "alice-subject", ref, "approve")

	// The same input, now declared a read: it is still the write approved.
	inv := invocation("alice-assistant", "dana-phone")
	inv["action"].(map[string]any)["declared_permission"] = "read"
	a := allowed(t, gw.Post("/v1/authorizations", map[string]any{"invocation": inv}, "k2"))
	if a.OutcomeDueBy == nil {
		t.Error("the approved write dispatched with no claim on its Outcome")
	}
}

func hasClass(class string) func(*html.Node) bool {
	return func(n *html.Node) bool {
		for _, a := range n.Attr {
			if a.Key == "class" && slices.Contains(strings.Fields(a.Val), class) {
				return true
			}
		}
		return false
	}
}

func TestOutcome_IsRecordedOnceAndNeverRestoresTheGrant(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithPolicyFile("neighbours.yaml", neighbours))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k0"))
	decide(t, oa, "alice-subject", ref, "approve")
	claim := allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	path := "/v1/authorizations/" + claim.Id.String() + "/outcome"

	if res := oa.Integration(otherToken).Post(path, map[string]any{"outcome": "executed"}, "o1"); res.Status != http.StatusNotFound {
		t.Fatalf("another Integration reported this claim's Outcome: %d", res.Status)
	}
	res := gw.Post(path, map[string]any{"outcome": "not-executed"}, "o2")
	var got gen.OutcomeReport
	if res.Status != http.StatusOK {
		t.Fatalf("reporting the Outcome: %d %s", res.Status, res.Body)
	}
	res.JSON(t, &got)
	if got.Outcome != gen.NotExecuted {
		t.Errorf("recorded %q", got.Outcome)
	}
	if res := gw.Post(path, map[string]any{"outcome": "executed"}, "o3"); res.Status != http.StatusConflict || res.Problem(t).Code != "outcome_reported" {
		t.Fatalf("a second report: %d %s", res.Status, res.Body)
	}
	reported := eventsOfType(oa.AuditEvents(), "outcome.reported")
	if len(reported) != 1 || reported[0]["authorization_id"] != claim.Id.String() || reported[0]["data"].(map[string]any)["outcome"] != "not-executed" {
		t.Fatalf("outcome.reported events = %v", reported)
	}

	// The call didn't run, but its Grant is still used up.
	pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
}

func TestOutcome_AReadHasNoClaimToReport(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	read := invocation("alice-assistant", "dana-lookup")
	read["action"] = map[string]any{"id": "fakecrm.contacts.get", "title": "Look up a contact", "declared_permission": "read"}
	body := map[string]any{"invocation": read}
	ref := pendingRef(t, gw.Post("/v1/authorizations", body, "k1"))
	decide(t, oa, "alice-subject", ref, "approve")
	a := allowed(t, gw.Post("/v1/authorizations", body, "k2"))

	if res := gw.Post("/v1/authorizations/"+a.Id.String()+"/outcome", map[string]any{"outcome": "executed"}, "o1"); res.Status != http.StatusNotFound {
		t.Fatalf("an Outcome for a read: %d %s", res.Status, res.Body)
	}
}

func TestRequestPage_ShowsWhatIsAskedAndDecidesNothing(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))

	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	// An approval link opens the page; a crafted query decides nothing.
	page := alice.Get(requestPath(ref) + "?verdict=approve&shape=exact")
	for id, want := range map[string]string{
		"state":            "Pending",
		"title":            "Update a contact",
		"runtime":          "alice-assistant",
		"represented-user": "alice",
		"action":           "fakecrm.contacts.update",
		"account":          "acct-42",
		"permission":       "write",
		"digest":           oatest.Hash("dana-phone"),
		"reported":         "reported by the gateway",
		"preview":          "Contact Dana",
	} {
		if got := page.Text(id); got != want {
			t.Errorf("#%s = %q, want %q", id, got, want)
		}
	}
	if !strings.Contains(page.Text("connection"), "Household CRM") {
		t.Errorf("#connection = %q", page.Text("connection"))
	}
	if f := page.Form("decision"); f == nil || !page.Has("approve") || !page.Has("deny") {
		t.Error("the eligible Reviewer has no Approve and Deny")
	}
	assertPending(t, gw, ref)
	if n := len(eventsOfType(oa.AuditEvents(), "decision.recorded")); n != 0 {
		t.Fatalf("opening the page recorded %d Decisions", n)
	}

	// Only those who may see the request can open it.
	sam := oa.Browser(t)
	sam.SignIn("sam-subject")
	if page := sam.Get(requestPath(ref)); page.Status != http.StatusNotFound {
		t.Fatalf("Sam opened Alice's request: %d", page.Status)
	}
	if page := oa.Browser(t).Get(requestPath(ref)); !page.Has("login") {
		t.Fatalf("a signed-out browser was not sent to sign in: %d at %s", page.Status, page.URL)
	}
}

func TestInbox_RecentlyDecidedSaysHowEachWasDecided(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approved := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	denied := pendingRef(t, authorize(gw, "alice-assistant", "dana-email", "k2"))
	open := pendingRef(t, authorize(gw, "alice-assistant", "dana-notes", "k3"))
	decide(t, oa, "alice-subject", approved, "approve")
	oa.Clock.Advance(time.Minute)
	decide(t, oa, "alice-subject", denied, "deny")

	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	page := alice.Get("/")
	if got, want := page.RowIDs("recent"), []string{rowID(denied), rowID(approved)}; !slices.Equal(got, want) {
		t.Fatalf("recently decided = %v, want %v", got, want)
	}
	if got := page.Text(rowID(approved)); !strings.Contains(got, "Approved") || !strings.Contains(got, "alice via inbox") {
		t.Errorf("the approved row says %q", got)
	}
	if got := page.Text(rowID(denied)); !strings.Contains(got, "Denied") {
		t.Errorf("the denied row says %q", got)
	}
	if got := page.RowIDs("needs"); !slices.Equal(got, []string{rowID(open)}) {
		t.Errorf("needs your decision = %v", got)
	}
	links := page.All(func(n *html.Node) bool { return n.Data == "a" && attrOf(n, "href") == requestPath(open) })
	if len(links) == 0 {
		t.Error("the pending row does not link to its request page")
	}

	// Bob sees none of Alice's requests.
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	if got := bob.Get("/").RowIDs("recent"); len(got) != 0 {
		t.Errorf("Bob sees Alice's decided requests: %v", got)
	}
}

func TestAudit_AnApprovalAndItsUseAreRecorded(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decide(t, oa, "alice-subject", ref, "approve")
	claim := allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
	gw.Post("/v1/authorizations/"+claim.Id.String()+"/outcome", map[string]any{"outcome": "executed"}, "o1")

	var types []string
	var grantID string
	for _, e := range oa.AuditEvents() {
		if strings.HasPrefix(e["type"].(string), "session.") || strings.HasPrefix(e["type"].(string), "policy.") {
			continue
		}
		types = append(types, e["type"].(string))
		switch e["type"] {
		case "decision.recorded":
			if e["reviewer"] != "alice" || e["represented_user"] != "alice" || e["requester"] != "alice-assistant" {
				t.Errorf("decision.recorded = %v", e)
			}
			if p, _ := e["provenance"].(map[string]any); p["via"] != "inbox" {
				t.Errorf("decision.recorded provenance = %v", e["provenance"])
			}
		case "grant.issued":
			grantID, _ = e["grant_id"].(string)
		case "grant.consumed", "authorization.allowed", "outcome.reported":
			if e["grant_id"] != grantID || e["authorization_id"] != claim.Id.String() {
				t.Errorf("%s does not name the Grant and the Authorization: %v", e["type"], e)
			}
			scope, _ := e["scope"].(map[string]any)
			if e["represented_user"] != "alice" || e["approval_request_id"] != ref.Id.String() ||
				scope["connection"] != "conn-household-crm" || scope["account"] != "acct-42" ||
				scope["action"] != "fakecrm.contacts.update" || scope["permission"] != "write" {
				t.Errorf("%s does not say whose call it was, or where it went: %v", e["type"], e)
			}
		}
	}
	want := []string{
		"approval_request.created", "authorization.denied",
		"decision.recorded", "approval_request.approved", "grant.issued",
		"grant.consumed", "authorization.allowed", "outcome.reported",
	}
	if !slices.Equal(types, want) {
		t.Fatalf("events = %v\nwant %v", types, want)
	}
	if grantID != claim.Grant.Id.String() {
		t.Errorf("grant.issued names %s, the Authorization %s", grantID, claim.Grant.Id)
	}
}

func attrOf(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}
