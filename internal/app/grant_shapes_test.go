package app_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// withFloors gives household Policy floors.
func withFloors(floors string) string {
	return strings.Replace(household, "rules:\n", "floors:\n"+floors+"rules:\n", 1)
}

// authorizeAs asks to authorize the household's usual Invocation, with the
// action and declared Permission changed (declared "" declares none).
func authorizeAs(c *oatest.Client, seed, action, declared, key string) *oatest.Response {
	inv := invocation("alice-assistant", seed)
	a := inv["action"].(map[string]any)
	a["id"] = action
	if declared == "" {
		delete(a, "declared_permission")
	} else {
		a["declared_permission"] = declared
	}
	return c.Post("/v1/authorizations", map[string]any{"invocation": inv}, key)
}

func TestPermission_FloorsRaiseTheDeclaredLevel(t *testing.T) {
	oa := oatest.Start(t, withFloors("  fakecrm.contacts.update: destructive\n  integration:gateway: write\n"))
	gw := oa.Integration(gatewayToken)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	for _, c := range []struct{ action, declared, want string }{
		{"fakecrm.contacts.update", "write", "destructive"}, // an action's floor
		{"fakecrm.contacts.list", "read", "write"},          // the Integration's floor
		{"fakecrm.contacts.delete", "destructive", "destructive"},
	} {
		ref := pendingRef(t, authorizeAs(gw, c.action, c.action, c.declared, "k-"+c.action))
		if got := b.Get(requestPath(ref)).Text("permission"); got != c.want {
			t.Errorf("%s declared %s: effective Permission %q, want %q", c.action, c.declared, got, c.want)
		}
	}
}

func TestPermission_AMissingOrUnrecognizedLevelIsDestructive(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	for _, declared := range []string{"", "catastrophic"} {
		res := authorizeAs(gw, "seed-"+declared, "fakecrm.contacts.update", declared, "k-"+declared)
		if res.Status != http.StatusForbidden {
			t.Fatalf("declared %q: %d %s", declared, res.Status, res.Body)
		}
		if got := b.Get(requestPath(pendingRef(t, res))).Text("permission"); got != "destructive" {
			t.Errorf("declared %q: effective Permission %q, want destructive", declared, got)
		}
		approveAs(t, oa, pendingRef(t, res), map[string]string{"shape": "exact"})
		auth := allowed(t, authorizeAs(gw, "seed-"+declared, "fakecrm.contacts.update", declared, "execute-"+declared))
		if auth.OutcomeDueBy == nil || reportOutcome(gw, auth, "executed", "report-"+declared).Status != http.StatusOK {
			t.Fatalf("declared %q: missing claim or outcome", declared)
		}
	}
}

// withRule adds settings to the household's rule.
func withRule(settings string) string {
	return strings.Replace(household, "    requirements:\n      - [represented_user]\n", "    requirements:\n      - [represented_user]\n"+settings, 1)
}

func TestLifetimes_ARuleSetsThePendingLifetime(t *testing.T) {
	oa := oatest.Start(t, withRule("    pending_lifetime: 30m\n"))
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	if want := oatest.Epoch.Add(30 * time.Minute); !ref.ExpiresAt.Equal(want) {
		t.Errorf("expires_at = %s, want %s", ref.ExpiresAt, want)
	}
}

// cards are the decision panel's shape cards, in order.
var cards = []string{"exact", "named-once", "named-reusable", "lease"}

// selectOptions lists a select's option values and the selected one.
func selectOptions(t *testing.T, page *oatest.Page, id string) (values []string, selected string) {
	t.Helper()
	values, selected, ok := page.Options(id)
	if !ok {
		t.Fatalf("no select %q on %s", id, page.URL)
	}
	return values, selected
}

// requestPage signs subject in and opens the request page.
func requestPage(t *testing.T, oa *oatest.Instance, subject string, ref *gen.ApprovalRequestRef) *oatest.Page {
	t.Helper()
	b := oa.Browser(t)
	b.SignIn(subject)
	return b.Get(requestPath(ref))
}

func TestDecisionPanel_OffersEveryShapeThePolicyAllows(t *testing.T) {
	oa := oatest.Start(t, household)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	page := requestPage(t, oa, "alice-subject", ref)

	for _, c := range cards {
		if !page.Has("shape-"+c) || page.HasAttr("shape-"+c, "disabled") || page.Has("reason-"+c) {
			t.Errorf("card %s isn't on offer", c)
		}
	}
	if !page.HasAttr("shape-exact", "checked") {
		t.Error(`"Just this call" isn't the default`)
	}
	// Each duration picker offers lifetimes up to the Policy's, which is the default.
	for c, want := range map[string]string{"exact": "15m0s", "named-once": "15m0s", "named-reusable": "1h0m0s", "lease": "1h0m0s"} {
		values, selected := selectOptions(t, page, "lifetime-"+c)
		if selected != want || values[len(values)-1] != want {
			t.Errorf("lifetime-%s: options %v, selected %q, want up to and at %s", c, values, selected, want)
		}
	}
	// The lease reaches from this call's Permission up to the Policy's ceiling.
	if values, selected := selectOptions(t, page, "ceiling"); strings.Join(values, ",") != "write,destructive" || selected != "write" {
		t.Errorf("ceiling: options %v, selected %q", values, selected)
	}
}

func TestDecisionPanel_GreysOutShapesThePolicyDisallows(t *testing.T) {
	for name, tc := range map[string]struct {
		settings string
		reasons  map[string]string
	}{
		"max_shape named": {"    max_shape: named\n", map[string]string{"lease": "The Policy allows at most this action, not a lease."}},
		"max_shape exact": {"    max_shape: exact\n", map[string]string{
			"named-once": "The Policy allows only this exact call.", "named-reusable": "The Policy allows only this exact call.",
			"lease": "The Policy allows only this exact call."}},
		"one-time only": {"    allow_reusable: false\n", map[string]string{
			"named-reusable": "The Policy allows only one-time Grants.", "lease": "The Policy allows only one-time Grants."}},
		"ceiling below the call": {"    max_ceiling: read\n", map[string]string{"lease": "The Policy caps a lease at read, below this call's write."}},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, withRule(tc.settings))
			ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
			page := requestPage(t, oa, "alice-subject", ref)
			for _, c := range cards {
				want, disallowed := tc.reasons[c]
				if got := page.HasAttr("shape-"+c, "disabled"); got != disallowed {
					t.Errorf("card %s disabled = %v, want %v", c, got, disallowed)
				}
				if got := page.Text("reason-" + c); got != want {
					t.Errorf("card %s reason %q, want %q", c, got, want)
				}
			}
		})
	}
}

func TestDecisionPanel_ShortensLifetimesToThePolicys(t *testing.T) {
	oa := oatest.Start(t, withRule("    one_time_lifetime: 10m\n    reusable_lifetime: 3d\n    max_ceiling: write\n"))
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	page := requestPage(t, oa, "alice-subject", ref)
	if values, selected := selectOptions(t, page, "lifetime-exact"); strings.Join(values, ",") != "5m0s,10m0s" || selected != "10m0s" {
		t.Errorf("lifetime-exact: options %v, selected %q", values, selected)
	}
	if values, selected := selectOptions(t, page, "lifetime-lease"); values[len(values)-1] != "72h0m0s" || selected != "72h0m0s" {
		t.Errorf("lifetime-lease: options %v, selected %q", values, selected)
	}
	if values, _ := selectOptions(t, page, "ceiling"); strings.Join(values, ",") != "write" {
		t.Errorf("ceiling: options %v", values)
	}
}

func TestDecisionPanel_LabelsEachLifetimeExactly(t *testing.T) {
	oa := oatest.Start(t, withRule("    one_time_lifetime: 90m\n"))
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	page := requestPage(t, oa, "alice-subject", ref)
	if got := page.Text("lifetime-exact"); !strings.HasSuffix(got, "for 1 hour for 1 hour 30 minutes") {
		t.Errorf("lifetime-exact options read %q", got)
	}
}

func TestDecide_AnUpgradeKeepsEarlierDecisions(t *testing.T) {
	oa := oatest.Start(t, household)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	approveAs(t, oa, ref, nil)
	// Back to before Decisions recorded more than their shape.
	rollBackTo(t, oa, 6)
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", household))
	if code, _, msg := run(t, env, "migrate"); code != 0 {
		t.Fatal(msg)
	}
	if code, _, msg := run(t, env, "runtime", "adopt", "household", oatest.Hash(household)); code != 0 {
		t.Fatal(msg)
	}
	if code, _, msg := run(t, env, "identity", "adopt", "household", oatest.Hash(household)); code != 0 {
		t.Fatal(msg)
	}
	if code, _, stderr := run(t, env, "serve"); code != 0 {
		t.Fatalf("serve after the upgrade: exit %d\n%s", code, stderr)
	}
}

func TestSuggestedShape_IsMarkedOnTheDecisionPanel(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	// Asked for in advance, suggesting a lease.
	created := gw.Post("/v1/approval-requests", map[string]any{
		"invocation": invocation("alice-assistant", "lease-please"), "suggested_shape": "lease"}, "k1")
	if created.Status != http.StatusCreated {
		t.Fatalf("create: %d %s", created.Status, created.Body)
	}
	var req gen.ApprovalRequest
	created.JSON(t, &req)
	// Authorized, suggesting the named action.
	ref := pendingRef(t, gw.Post("/v1/authorizations", map[string]any{
		"invocation": invocation("alice-assistant", "named-please"), "suggested_shape": "named"}, "k2"))

	for _, c := range []struct {
		path      string
		suggested []string
	}{
		{"/requests/" + req.Id.String(), []string{"lease"}},
		{requestPath(ref), []string{"named-once", "named-reusable"}},
	} {
		b := oa.Browser(t)
		b.SignIn("alice-subject")
		page := b.Get(c.path)
		for _, card := range cards {
			if got, want := page.Has("suggested-"+card), slices.Contains(c.suggested, card); got != want {
				t.Errorf("%s: card %s suggested = %v, want %v", c.path, card, got, want)
			}
		}
		if !page.HasAttr("shape-exact", "checked") {
			t.Errorf(`%s: a suggestion replaced "Just this call" as the default`, c.path)
		}
	}
}

// approveAs approves the request on alice's behalf with the card's fields.
func approveAs(t *testing.T, oa *oatest.Instance, ref *gen.ApprovalRequestRef, fields map[string]string) *oatest.Page {
	t.Helper()
	page := requestPage(t, oa, "alice-subject", ref)
	form := page.Form("decision")
	if form == nil {
		t.Fatalf("no decision form:\n%s", page.Body)
	}
	form.Set("verdict", "approve")
	for k, v := range fields {
		form.Set(k, v)
	}
	return form.Submit()
}

func TestGrant_AReusableNamedGrantAuthorizesRepeatedlyUntilItExpires(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	page := approveAs(t, oa, ref, map[string]string{"shape": "named-reusable", "lifetime-named-reusable": "30m0s"})
	if page.Text("state") != "Approved" || page.Text("grant-shape") != "this action" {
		t.Fatalf("after approving: %d %q, Grant %q", page.Status, page.Text("state"), page.Text("grant-shape"))
	}
	// The Decision records the whole choice.
	recorded := eventsOfType(oa.AuditEvents(), "decision.recorded")[0]["data"].(map[string]any)
	if recorded["shape"] != "named" || recorded["one_time"] != "false" || recorded["lifetime"] != "30m0s" || recorded["ceiling"] != "write" {
		t.Errorf("decision.recorded data = %v", recorded)
	}

	// The same action with other input, several times.
	var grant string
	for i, seed := range []string{"dana-phone", "dana-email", "erin-phone"} {
		a := allowed(t, authorize(gw, "alice-assistant", seed, fmt.Sprint("again-", i)))
		if a.Grant.Shape != gen.Named || !a.Grant.ExpiresAt.Equal(oatest.Epoch.Add(30*time.Minute)) {
			t.Errorf("grant = %+v, want a named Grant for 30 minutes", a.Grant)
		}
		if grant != "" && a.Grant.Id.String() != grant {
			t.Errorf("authorized under another Grant")
		}
		grant = a.Grant.Id.String()
	}
	// Another action isn't covered.
	pendingRef(t, authorizeAs(gw, "other", "fakecrm.contacts.delete", "write", "other"))
	// Nor is anything once it expires. (The calls above, never reported,
	// are unknown by then, so a new one shows it.)
	oa.Clock.Advance(30 * time.Minute)
	pendingRef(t, authorize(gw, "alice-assistant", "frank-phone", "late"))
}

func TestGrant_AOneTimeNamedGrantAuthorizesOneCallOfTheAction(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	approveAs(t, oa, ref, map[string]string{"shape": "named-once"})
	if a := allowed(t, authorize(gw, "alice-assistant", "other-input", "k2")); a.Grant.Shape != gen.Named {
		t.Errorf("grant = %+v", a.Grant)
	}
	pendingRef(t, authorize(gw, "alice-assistant", "third-input", "k3"))
}

func TestAcceptance_AReadGrantCannotAuthorizeAWrite(t *testing.T) {
	oa := oatest.Start(t, withFloors("  fakecrm.contacts.update: write\n"))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorizeAs(gw, "list", "fakecrm.contacts.list", "read", "k1"))
	approveAs(t, oa, ref, map[string]string{"shape": "lease", "lifetime-lease": "1h0m0s", "ceiling": "read"})

	a := allowed(t, authorizeAs(gw, "get", "fakecrm.contacts.get", "read", "k2"))
	if a.Grant.Shape != gen.Lease {
		t.Errorf("a read under the lease: grant %+v", a.Grant)
	}
	// A write of the same service isn't covered, nor is one that declares read but a floor raises.
	pendingRef(t, authorizeAs(gw, "update", "fakecrm.contacts.update", "write", "k3"))
	pendingRef(t, authorizeAs(gw, "update-quietly", "fakecrm.contacts.update", "read", "k4"))
}

func TestDecide_ReviewersCannotWidenPastThePolicy(t *testing.T) {
	for name, fields := range map[string]map[string]string{
		"a shape above max_shape":             {"shape": "lease", "ceiling": "write", "lifetime-lease": "1h0m0s"},
		"a reusable Grant when only one-time": {"shape": "named-reusable", "lifetime-named-reusable": "1h0m0s"},
		"a lifetime above the Policy's":       {"shape": "exact", "lifetime-exact": "20m0s"},
		"an unreadable lifetime":              {"shape": "exact", "lifetime-exact": "soon"},
		"a lifetime not on offer":             {"shape": "exact", "lifetime-exact": "7m30s"},
		"an unknown card":                     {"shape": "forever"},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, withRule("    max_shape: named\n    allow_reusable: false\n    one_time_lifetime: 15m\n"))
			gw := oa.Integration(gatewayToken)
			ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
			page := approveAs(t, oa, ref, fields)
			assertNotAllowed(t, oa, gw, ref, page)
		})
	}
}

// assertNotAllowed checks that a Decision approving a Grant the Policy
// doesn't allow was refused, recorded, and left the request pending.
func assertNotAllowed(t *testing.T, oa *oatest.Instance, gw *oatest.Client, ref *gen.ApprovalRequestRef, page *oatest.Page) {
	t.Helper()
	if page.Status != http.StatusUnprocessableEntity || !page.Has("not-allowed") {
		t.Fatalf("want a 422 not-allowed page, got %d:\n%s", page.Status, page.Body)
	}
	assertPending(t, gw, ref)
	if refused := eventsOfType(oa.AuditEvents(), "decision.refused"); len(refused) != 1 || refused[0]["code"] != "not_allowed" {
		t.Errorf("decision.refused = %v", refused)
	}
}

func TestDecide_ALeaseCeilingStaysWithinThePolicy(t *testing.T) {
	oa := oatest.Start(t, withRule("    max_ceiling: write\n"))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorizeAs(gw, "list", "fakecrm.contacts.list", "read", "k1"))
	page := approveAs(t, oa, ref, map[string]string{"shape": "lease", "ceiling": "destructive"})
	assertNotAllowed(t, oa, gw, ref, page)
}

func TestDecide_TheLeaseCeilingMustCoverTheCall(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1")) // a write
	page := approveAs(t, oa, ref, map[string]string{"shape": "lease", "ceiling": "read"})
	assertNotAllowed(t, oa, gw, ref, page)
}
