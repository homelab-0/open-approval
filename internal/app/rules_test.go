package app_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// replaceRules replaces the household's rules.
func replaceRules(rules string) string {
	head, _, _ := strings.Cut(household, "rules:\n")
	return head + "rules:\n" + rules
}

// refusedWith checks that an Authorization was refused with the code.
func refusedWith(t *testing.T, res *oatest.Response, code string) {
	t.Helper()
	if res.Status != http.StatusForbidden || string(res.Problem(t).Code) != code {
		t.Fatalf("want 403 %s, got %d: %s", code, res.Status, res.Body)
	}
}

func TestRules_SelectorsMatchEveryScopeField(t *testing.T) {
	// The household's call: Integration gateway, Runtime alice-assistant on
	// behalf of alice, connection conn-household-crm, action
	// fakecrm.contacts.update at write.
	for name, tc := range map[string]struct {
		match   string
		matches bool
	}{
		"integration":                  {"integration: gateway", true},
		"another integration":          {"integration: [other]", false},
		"runtime":                      {"runtime: alice-assistant", true},
		"another runtime":              {"runtime: bob-assistant", false},
		"one of several runtimes":      {"runtime: [bob-assistant, alice-assistant]", true},
		"represented user":             {"represented_user: alice", true},
		"another represented user":     {"represented_user: bob", false},
		"connection":                   {"connection: conn-household-crm", true},
		"another connection":           {"connection: conn-office", false},
		"action pattern":               {"action: \"fakecrm.contacts.*\"", true},
		"another action":               {"action: fakecrm.contacts.delete", false},
		"permission":                   {"permission: write", true},
		"another permission":           {"permission: [read, destructive]", false},
		"every selector":               {"{integration: gateway, runtime: alice-assistant, represented_user: alice, connection: conn-household-crm, action: \"fakecrm.*\", permission: write}", true},
		"every selector but one":       {"{integration: gateway, runtime: alice-assistant, represented_user: alice, connection: conn-office, action: \"fakecrm.*\", permission: write}", false},
		"no selector matches anything": {"{}", true},
	} {
		t.Run(name, func(t *testing.T) {
			match := tc.match
			if !strings.HasPrefix(match, "{") {
				match = "{" + match + "}"
			}
			oa := oatest.Start(t, strings.Replace(replaceRules("  - match: "+match+"\n    requirements:\n      - [represented_user]\n"),
				"integrations:\n", "integrations:\n  other:\n    token_sha256: [\""+oatest.Hash("oai_test-other-integration-token-01")+"\"]\n", 1))
			res := authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1")
			if tc.matches {
				pendingRef(t, res)
			} else {
				refusedWith(t, res, "no_matching_rule")
			}
		})
	}
}

func TestRules_ADenyRuleWins(t *testing.T) {
	oa := oatest.Start(t, replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [represented_user]
  - match: {action: fakecrm.contacts.delete}
    effect: deny
  - match: {permission: destructive}
    effect: deny
`))
	gw := oa.Integration(gatewayToken)
	refusedWith(t, authorizeAs(gw, "delete", "fakecrm.contacts.delete", "write", "k1"), "denied_by_rule")
	refusedWith(t, authorizeAs(gw, "purge", "fakecrm.contacts.purge", "destructive", "k2"), "denied_by_rule")
	pendingRef(t, authorizeAs(gw, "update", "fakecrm.contacts.update", "write", "k3"))
	refusedWith(t, authorizeAs(gw, "other", "calendar.events.list", "read", "k4"), "no_matching_rule")
	// Asking in advance is refused alike.
	res := gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "x")}, "k5")
	if res.Status != http.StatusCreated {
		t.Fatalf("create an allowed request: %d %s", res.Status, res.Body)
	}
	inv := invocation("alice-assistant", "y")
	inv["action"].(map[string]any)["id"] = "fakecrm.contacts.delete"
	refusedWith(t, gw.Post("/v1/approval-requests", map[string]any{"invocation": inv}, "k6"), "denied_by_rule")
}

// withGroups gives the household Reviewer groups and replaces its rules.
func withGroups(groups, rules string) string {
	return strings.Replace(replaceRules(rules), "integrations:\n", "groups:\n"+groups+"integrations:\n", 1)
}

// decideAs records a Decision on the request page as the Person signed in
// with subject.
func decideAs(t *testing.T, oa *oatest.Instance, subject string, ref *gen.ApprovalRequestRef, verdict string, fields map[string]string) *oatest.Page {
	t.Helper()
	page := requestPage(t, oa, subject, ref)
	form := page.Form("decision")
	if form == nil {
		t.Fatalf("%s has no decision form: %d\n%s", subject, page.Status, page.Body)
	}
	form.Set("verdict", verdict)
	for k, v := range fields {
		form.Set(k, v)
	}
	return form.Submit()
}

// cannotDecide checks that the Person sees the request but has no decision form.
func cannotDecide(t *testing.T, oa *oatest.Instance, subject string, ref *gen.ApprovalRequestRef) {
	t.Helper()
	if page := requestPage(t, oa, subject, ref); page.Status != http.StatusOK || page.Form("decision") != nil {
		t.Errorf("%s: want the request without a decision form, got %d", subject, page.Status)
	}
}

func TestRules_AGroupNamesReviewersButNeverTheRepresentedUser(t *testing.T) {
	oa := oatest.Start(t, withGroups("  parents: [alice, bob]\n", `  - match: {action: "fakecrm.*"}
    requirements:
      - [group:parents]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))

	// Alice is a parent, but she is also the Represented User: only an
	// explicit represented_user lets her decide. She sees it as its
	// Represented User (and an admin).
	cannotDecide(t, oa, "alice-subject", ref)
	if page := requestPage(t, oa, "sam-subject", ref); page.Status != http.StatusNotFound {
		t.Errorf("sam, who isn't a parent, got %d", page.Status)
	}
	decideAs(t, oa, "bob-subject", ref, "approve", nil)
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
}

func TestRules_AHandleNamesAReviewerAndAdminsAreNotImplicitReviewers(t *testing.T) {
	oa := oatest.Start(t, replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [sam]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "bob-assistant", "dana-phone", "k1"))
	cannotDecide(t, oa, "alice-subject", ref) // an admin
	cannotDecide(t, oa, "bob-subject", ref)   // the Represented User
	decideAs(t, oa, "sam-subject", ref, "approve", nil)
	allowed(t, authorize(gw, "bob-assistant", "dana-phone", "k2"))
}

func TestRules_ARequestNoOneCanReviewIsRefused(t *testing.T) {
	for name, tc := range map[string]struct{ runtime, requirements string }{
		"the Represented User by handle":         {"alice-assistant", "      - [alice]\n"},
		"a group of only the Represented User":   {"alice-assistant", "      - [group:just-alice]\n"},
		"an empty group":                         {"alice-assistant", "      - [group:nobody]\n"},
		"represented_user when acting for none":  {"house-assistant", "      - [represented_user]\n"},
		"two requirements only one Person meets": {"alice-assistant", "      - [bob]\n      - [group:just-bob]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			policy := withGroups("  just-alice: [alice]\n  just-bob: [bob]\n  nobody: []\n", "  - match: {action: \"fakecrm.*\"}\n    requirements:\n      - [represented_user, bob, sam]\n  - match: {action: \"fakecrm.*\"}\n    requirements:\n"+tc.requirements)
			policy = strings.Replace(policy, "runtimes:\n  gateway:\n", "runtimes:\n  gateway:\n    house-assistant: {}\n", 1)
			oa := oatest.Start(t, policy)
			gw := oa.Integration(gatewayToken)
			refusedWith(t, authorize(gw, tc.runtime, "dana-phone", "k1"), "no_eligible_reviewer")
			refusedWith(t, gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation(tc.runtime, "x")}, "k2"), "no_eligible_reviewer")
		})
	}
}

// selfAndParent needs the Represented User and a parent other than them.
var selfAndParent = withGroups("  parents: [alice, bob, sam]\n", `  - match: {action: "fakecrm.*"}
    requirements:
      - [represented_user]
      - [group:parents]
`)

// unmet is how many Review Requirements the Integration sees still unmet.
func unmet(t *testing.T, gw *oatest.Client, ref *gen.ApprovalRequestRef) int {
	t.Helper()
	var status gen.ApprovalRequest
	gw.Get("/v1/approval-requests/"+ref.Id.String()).JSON(t, &status)
	if status.State != gen.Pending {
		t.Fatalf("the request is %s, want pending", status.State)
	}
	return status.UnmetRequirements
}

func TestRules_EveryRequirementNeedsADistinctPersonInAnyOrder(t *testing.T) {
	for name, order := range map[string][]string{
		"the Represented User first": {"alice-subject", "bob-subject"},
		"the parent first":           {"bob-subject", "alice-subject"},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, selfAndParent)
			gw := oa.Integration(gatewayToken)
			ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
			if n := unmet(t, gw, ref); n != 2 {
				t.Errorf("unmet = %d, want 2", n)
			}

			first, last := order[0], order[1]
			page := requestPage(t, oa, first, ref)
			if want := "Your approval is one of 2 needed; the last Reviewer to approve chooses the Grant."; page.Text("one-of-n") != want {
				t.Errorf("first Reviewer's note = %q, want %q", page.Text("one-of-n"), want)
			}
			// The first Reviewer's choice isn't the Grant.
			decideAs(t, oa, first, ref, "approve", map[string]string{"shape": "named-reusable"})
			if n := unmet(t, gw, ref); n != 1 {
				t.Errorf("unmet after one approval = %d, want 1", n)
			}
			pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))

			page = requestPage(t, oa, last, ref)
			if page.Has("one-of-n") {
				t.Errorf("the last Reviewer to approve is told %q", page.Text("one-of-n"))
			}
			if got := page.Text("approvals"); got != "1 of 2 approved" {
				t.Errorf("approvals = %q", got)
			}
			decideAs(t, oa, last, ref, "approve", nil)
			if a := allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k3")); a.Grant.Shape != gen.Exact {
				t.Errorf("grant shape = %s, want the last Reviewer's exact", a.Grant.Shape)
			}
		})
	}
}

func TestRules_OneEligibleDenialDenies(t *testing.T) {
	oa := oatest.Start(t, selfAndParent)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decideAs(t, oa, "alice-subject", ref, "approve", nil)
	decideAs(t, oa, "sam-subject", ref, "deny", nil)
	refusedWith(t, authorize(gw, "alice-assistant", "dana-phone", "k2"), "approval_denied")
}

func TestRules_AnApprovalCountsOnlyWhileItsReviewerIsEligible(t *testing.T) {
	oa := oatest.Start(t, selfAndParent, reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decideAs(t, oa, "bob-subject", ref, "approve", nil)

	// Bob leaves the parents.
	writePolicy(t, oa, "tenant.yaml", strings.Replace(selfAndParent, "[alice, bob, sam]", "[alice, sam]", 1))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 2 })
	if n := unmet(t, gw, ref); n != 2 {
		t.Errorf("unmet once bob's approval lapsed = %d, want 2", n)
	}
	if got := requestPage(t, oa, "alice-subject", ref).Text("approvals"); got != "0 of 2 approved" {
		t.Errorf("approvals once bob's approval lapsed = %q", got)
	}
	decideAs(t, oa, "alice-subject", ref, "approve", nil)
	if n := unmet(t, gw, ref); n != 1 {
		t.Errorf("unmet after alice's approval = %d, want 1", n)
	}
	pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
	decideAs(t, oa, "sam-subject", ref, "approve", nil)
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k3"))
}

func TestRules_AuthorizationAppliesThePolicyToEachInvocation(t *testing.T) {
	oa := oatest.Start(t, replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [represented_user]
  - match: {action: fakecrm.contacts.delete}
    max_shape: exact
    requirements:
      - [represented_user]
  - match: {action: fakecrm.contacts.export}
    allow_reusable: false
    requirements:
      - [represented_user]
  - match: {action: fakecrm.contacts.purge}
    max_ceiling: write
    requirements:
      - [represented_user]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	approveAs(t, oa, ref, map[string]string{"shape": "lease", "ceiling": "destructive"})

	// The lease covers fakecrm's actions up to destructive, except where a
	// rule matching the Invocation narrows what may cover it.
	allowed(t, authorizeAs(gw, "list", "fakecrm.contacts.list", "read", "k2"))
	pendingRef(t, authorizeAs(gw, "delete", "fakecrm.contacts.delete", "write", "k3"))
	pendingRef(t, authorizeAs(gw, "export", "fakecrm.contacts.export", "read", "k4"))
	pendingRef(t, authorizeAs(gw, "purge", "fakecrm.contacts.purge", "destructive", "k5"))
	allowed(t, authorizeAs(gw, "merge", "fakecrm.contacts.merge", "destructive", "k6"))
}

func TestRules_TheReviewsTimelineShowsEachRequirement(t *testing.T) {
	oa := oatest.Start(t, withGroups("  parents: [alice, bob]\n", `  - match: {action: "fakecrm.*"}
    requirements:
      - [represented_user]
      - [sam, group:parents]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	timeline := func(when string, want ...string) {
		t.Helper()
		page := requestPage(t, oa, "sam-subject", ref)
		for i, w := range want {
			if got := page.Text(fmt.Sprint("requirement-", i+1)); got != w {
				t.Errorf("%s: requirement %d = %q, want %q", when, i+1, got, w)
			}
		}
	}
	timeline("before", "alice, the Represented User: waiting", "sam or anyone in parents: waiting")
	decideAs(t, oa, "alice-subject", ref, "approve", map[string]string{"shape": "named-reusable"})
	timeline("after", "alice, the Represented User: approved by alice, this action, via inbox", "sam or anyone in parents: waiting")
}

func TestRules_ReviewersAreMatchedToRequirementsTheyCanMeet(t *testing.T) {
	// Bob could meet either requirement, sam only the first: bob must take
	// the second, whoever approves first.
	oa := oatest.Start(t, replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [bob, sam]
      - [bob]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decideAs(t, oa, "bob-subject", ref, "approve", nil)
	if n := unmet(t, gw, ref); n != 1 {
		t.Errorf("unmet after bob = %d, want 1", n)
	}
	decideAs(t, oa, "sam-subject", ref, "approve", nil)
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
}

func TestRules_RulesAskingForTheSameReviewersAskOnce(t *testing.T) {
	oa := oatest.Start(t, replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [represented_user, sam]
  - match: {action: "fakecrm.contacts.*"}
    max_shape: named
    requirements:
      - [sam, represented_user]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	if n := unmet(t, gw, ref); n != 1 {
		t.Errorf("unmet = %d, want one requirement", n)
	}
	decideAs(t, oa, "alice-subject", ref, "approve", nil)
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
}

func TestRules_TheInboxAsksOnlyThoseWhoseApprovalWouldCount(t *testing.T) {
	oa := oatest.Start(t, replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [bob, sam]
      - [represented_user]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decideAs(t, oa, "bob-subject", ref, "approve", nil)

	// Sam could have met the first requirement, but bob has: only alice is
	// still needed.
	for subject, needed := range map[string]bool{"alice-subject": true, "sam-subject": false} {
		page := oa.Browser(t).SignIn(subject)
		if got := slices.Contains(page.RowIDs("needs"), rowID(ref)); got != needed {
			t.Errorf("%s is asked for a decision: %v, want %v", subject, got, needed)
		}
		if got := slices.Contains(page.RowIDs("waiting"), rowID(ref)); got == needed {
			t.Errorf("%s sees it waiting on others: %v, want %v", subject, got, !needed)
		}
	}
}

func TestRules_ARuleAskingTwiceNeedsTwoPeople(t *testing.T) {
	oa := oatest.Start(t, withGroups("  parents: [bob, sam]\n", `  - match: {action: "fakecrm.*"}
    requirements:
      - [group:parents]
      - [group:parents]
  - match: {action: "fakecrm.*"}
    max_shape: named
    requirements:
      - [group:parents]
`))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	if n := unmet(t, gw, ref); n != 2 {
		t.Errorf("unmet = %d, want two parents", n)
	}
}

func TestRules_ADecisionByAReviewerWhoLeftIsRefused(t *testing.T) {
	oa := oatest.Start(t, selfAndParent, reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	page := requestPage(t, oa, "bob-subject", ref)
	form := page.Form("decision")

	// Bob leaves the parents while his page is open.
	writePolicy(t, oa, "tenant.yaml", strings.Replace(selfAndParent, "[alice, bob, sam]", "[alice, sam]", 1))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 2 })
	form.Set("verdict", "approve")
	// He may no longer see it, so learns nothing of it; the attempt is recorded.
	if page := form.Submit(); page.Status != http.StatusNotFound {
		t.Errorf("bob's Decision got %d", page.Status)
	}
	assertPending(t, gw, ref)
	if refused := eventsOfType(oa.AuditEvents(), "decision.refused"); len(refused) != 1 || refused[0]["reviewer"] != "bob" || refused[0]["code"] != "not_eligible" {
		t.Errorf("decision.refused = %v", refused)
	}
}

func TestRules_ARepeatedDecisionByAReviewerWhoLeftIsRefused(t *testing.T) {
	oa := oatest.Start(t, selfAndParent, reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	form := requestPage(t, oa, "bob-subject", ref).Form("decision")
	form.Set("verdict", "approve")
	form.Submit()

	writePolicy(t, oa, "tenant.yaml", strings.Replace(selfAndParent, "[alice, bob, sam]", "[alice, sam]", 1))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 2 })
	if page := form.Submit(); page.Status != http.StatusNotFound {
		t.Errorf("bob's repeated Decision got %d", page.Status)
	}
	if refused := eventsOfType(oa.AuditEvents(), "decision.refused"); len(refused) != 1 || refused[0]["reviewer"] != "bob" {
		t.Errorf("decision.refused = %v", refused)
	}
}

func TestRules_ARequestThePolicyNoLongerAllowsCountsNoApprovals(t *testing.T) {
	oa := oatest.Start(t, selfAndParent, reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decideAs(t, oa, "alice-subject", ref, "approve", nil)

	writePolicy(t, oa, "tenant.yaml", strings.Replace(selfAndParent, `"fakecrm.*"`, `"calendar.*"`, 1))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 2 })
	if got := requestPage(t, oa, "alice-subject", ref).Text("approvals"); got != "0 of 2 approved" {
		t.Errorf("approvals = %q", got)
	}
}

func TestRules_ARepresentedUserRemovedFromThePolicyNoLongerMeetsARequirement(t *testing.T) {
	policy := replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [represented_user, sam]
      - [bob]
`)
	oa := oatest.Start(t, policy, reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decideAs(t, oa, "alice-subject", ref, "approve", nil)

	// Alice leaves the household; her Runtime now acts for no one.
	gone := strings.Replace(policy, "  alice:\n    subject: alice-subject\n", "", 1)
	gone = strings.Replace(gone, "admins: [alice]", "admins: [bob]", 1)
	gone = strings.Replace(gone, "    alice-assistant:\n      person: alice\n", "    alice-assistant: {}\n", 1)
	writePolicy(t, oa, "tenant.yaml", gone)
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 2 })
	decideAs(t, oa, "bob-subject", ref, "approve", nil)
	if n := unmet(t, gw, ref); n != 1 {
		t.Errorf("unmet = %d, want sam still needed", n)
	}
}

func TestRules_AskingAgainReportsTheRequirementsStillUnmet(t *testing.T) {
	oa := oatest.Start(t, selfAndParent)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	decideAs(t, oa, "alice-subject", ref, "approve", nil)

	res := gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "dana-phone")}, "k2")
	var again gen.ApprovalRequest
	res.JSON(t, &again)
	if res.Status != http.StatusOK || again.Id != ref.Id || again.UnmetRequirements != 1 {
		t.Errorf("asking again: %d, request %s, unmet %d; want the same request with 1 unmet", res.Status, again.Id, again.UnmetRequirements)
	}
}
