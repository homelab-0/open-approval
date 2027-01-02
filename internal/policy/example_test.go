package policy_test

import (
	"slices"
	"testing"

	"github.com/homelab-0/open-approval/internal/policy"
)

// Load the published file through the service parser. Each row is a promise
// in the example, including where a reusable service lease must stop.
func TestPolicyDispatchExample(t *testing.T) {
	set, err := policy.LoadDispatch("../../examples/policy-dispatch", "https://issuer.example.org")
	if err != nil {
		t.Fatal(err)
	}
	tenant, ok := set.Tenant("example")
	if !ok {
		t.Fatal("missing example Tenant")
	}
	for _, tc := range []struct {
		action     string
		permission policy.Permission
		admission  policy.Admission
		rule       string
		lease      bool
	}{
		{"read", policy.Read, policy.Direct, "read-contact", false},
		{"note", policy.Write, policy.Allowed, "edit-contact", true},
		{"update", policy.Write, policy.Allowed, "edit-contact", true},
		{"export", policy.Read, policy.DeniedByRule, "block-export", false},
		{"list", policy.Read, policy.Allowed, "review-other", false},
	} {
		t.Run(tc.action, func(t *testing.T) {
			call := readCall()
			call.Connection = "fakecrm"
			call.Action = call.Connection + ".contacts." + tc.action
			call.Declared = tc.permission
			got := tenant.EvaluateCall(call)
			if got.Admission != tc.admission || !slices.Equal(got.RuleIDs, []string{tc.rule}) ||
				got.Bound.AllowsGrant(policy.ShapeLease, true, policy.Write) != tc.lease {
				t.Fatalf("unexpected admission or lease eligibility: %+v", got)
			}
			if tc.action == "list" && (got.Bound.MaxShape != policy.ShapeExact || got.Bound.AllowReusable || got.Bound.ChannelDecisions) {
				t.Fatalf("unlisted action needs one exact inbox review: %+v", got)
			}
			call.Connection = "elsewhere"
			if got := tenant.EvaluateCall(call); got.Admission != policy.NoMatchingRule {
				t.Fatalf("rule escaped the example connection: %+v", got)
			}
		})
	}
}
