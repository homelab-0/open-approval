package policy_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/policy"
)

const enrollment = `tenant: example
runtime_revision: 1
people:
  sam: {subject: sam-subject}
  jo: {subject: jo-subject}
integrations:
  tools:
    token_sha256: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
runtimes:
  tools:
    case-assistant:
      type: personal
      person: sam
      credential_ids: ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
`

const readContact = `  - id: read-contact
    match: {integration: tools, runtime: case-assistant, connection: sandbox, action: fakecrm.contacts.read, permission: read}
    approval: none
`

func compile(t *testing.T, document string) *policy.Preview {
	t.Helper()
	p, err := policy.CompilePreview([]byte(document), "https://issuer.example.org")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func readCall() policy.Call {
	return policy.Call{
		Integration: "tools", Runtime: "case-assistant", Connection: "sandbox",
		Action: "fakecrm.contacts.read", Declared: policy.Read, Source: policy.Operator,
	}
}

func TestExactDirectRule(t *testing.T) {
	p := compile(t, enrollment+"rules:\n"+readContact)
	call := readCall()
	got := p.Evaluate(call)
	if got.Admission != policy.Direct || got.Permission != policy.Read || !slices.Equal(got.RuleIDs, []string{"read-contact"}) {
		t.Fatalf("direct read = %+v", got)
	}
	if len(got.Requirements) != 0 || got.Bound != (policy.Bound{}) {
		t.Fatalf("direct access cannot issue a Grant: %+v", got)
	}
	call.Action = "fakecrm.contacts.list"
	if got := p.Evaluate(call); got.Admission != policy.NoMatchingRule || len(got.RuleIDs) != 0 {
		t.Fatalf("unlisted sibling = %+v", got)
	}
}

func TestDirectNeedsATrustedDeclarationAndExactEffectivePermission(t *testing.T) {
	writeContact := strings.ReplaceAll(readContact, "read", "write")
	for _, tc := range []struct {
		name, rules, floors string
		source              policy.DeclarationSource
		declared, effective policy.Permission
		want                policy.Admission
	}{
		{"operator", readContact, "", policy.Operator, policy.Read, policy.Read, policy.Direct},
		{"provider", readContact, "", policy.Provider, policy.Read, policy.Read, policy.NoMatchingRule},
		{"no source", readContact, "", "", policy.Read, policy.Read, policy.NoMatchingRule},
		{"unknown source", readContact, "", "external", policy.Read, policy.Read, policy.NoMatchingRule},
		{"missing level", readContact, "", policy.Operator, "", policy.Destructive, policy.NoMatchingRule},
		{"unknown level", readContact, "", policy.Operator, "other", policy.Destructive, policy.NoMatchingRule},
		{"destructive", readContact, "", policy.Operator, policy.Destructive, policy.Destructive, policy.NoMatchingRule},
		{"read cannot cover write", readContact, "", policy.Operator, policy.Write, policy.Write, policy.NoMatchingRule},
		{"write cannot cover read", writeContact, "", policy.Operator, policy.Read, policy.Read, policy.NoMatchingRule},
		{"write", writeContact, "", policy.Operator, policy.Write, policy.Write, policy.Direct},
		{"raised to write", writeContact, "floors: {fakecrm.*: write}\n", policy.Operator, policy.Read, policy.Write, policy.Direct},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := compile(t, enrollment+tc.floors+"rules:\n"+tc.rules)
			call := readCall()
			if tc.rules == writeContact {
				call.Action = "fakecrm.contacts.write"
			}
			call.Declared, call.Source = tc.declared, tc.source
			got := p.Evaluate(call)
			if got.Admission != tc.want || got.Permission != tc.effective || (len(got.RuleIDs) != 0) != (tc.want == policy.Direct) {
				t.Fatalf("result = %+v, want %v at %s", got, tc.want, tc.effective)
			}
		})
	}
}

func TestInvalidDirectRulesRejectTheWholeDocument(t *testing.T) {
	change := func(old, replacement string) string {
		return strings.Replace(readContact, old, replacement, 1)
	}
	invalid := map[string]string{
		"missing ID":                    change("id: read-contact\n    ", ""),
		"blank ID":                      change("id: read-contact", "id: ''"),
		"duplicate ID":                  readContact + readContact,
		"wildcard ID":                   change("id: read-contact", "id: '*'"),
		"missing Integration":           change("integration: tools, ", ""),
		"missing Runtime":               change("runtime: case-assistant, ", ""),
		"missing connection":            change("connection: sandbox, ", ""),
		"oversized connection":          change("sandbox", strings.Repeat("a", 257)),
		"missing action":                change("action: fakecrm.contacts.read, ", ""),
		"numeric action":                change("fakecrm.contacts.read", "1.2"),
		"numeric action in list":        change("fakecrm.contacts.read", "[fakecrm.contacts.read, 1.2]"),
		"list for Runtime":              change("case-assistant", "[case-assistant]"),
		"list for Permission":           change("permission: read", "permission: [read]"),
		"additional selector":           change("permission: read", "permission: read, represented_user: sam"),
		"no action with extra selector": change("action: fakecrm.contacts.read", "represented_user: sam"),
		"missing Permission":            change(", permission: read", ""),
		"unknown Integration":           change("integration: tools", "integration: other"),
		"unregistered Runtime":          change("case-assistant", "other"),
		"multiple connections":          change("sandbox", "[sandbox, elsewhere]"),
		"wildcard connection":           change("sandbox", "'*'"),
		"wildcard action":               change("fakecrm.contacts.read", "fakecrm.*"),
		"one wildcard in a list":        change("fakecrm.contacts.read", "[fakecrm.contacts.read, fakecrm.*]"),
		"null action in a list":         change("fakecrm.contacts.read", "[fakecrm.contacts.read, null]"),
		"empty list":                    change("fakecrm.contacts.read", "[]"),
		"null selector":                 change("permission: read", "permission: null"),
		"multiple levels":               change("permission: read", "permission: [read, write]"),
		"destructive":                   change("permission: read", "permission: destructive"),
		"invalid approval":              change("approval: none", "approval: sometimes"),
		"conflicting deny":              readContact + "    effect: deny\n",
		"unknown key":                   readContact + "    permissive: true\n",
		"null rule":                     readContact + "  - null\n",
		"trailing document":             readContact + "---\ntenant: other\n",
	}
	for _, setting := range []string{
		"requirements: [[sam]]", "requirements: null", "requirements: []", "max_shape: exact",
		"max_ceiling: read", "allow_reusable: false", "channel_decisions: false",
		"pending_lifetime: null", "one_time_lifetime: 1h", "reusable_lifetime: ''",
	} {
		invalid[setting] = readContact + "    " + setting + "\n"
	}
	for name, rules := range invalid {
		t.Run(name, func(t *testing.T) {
			reject(t, enrollment+"rules:\n"+rules)
		})
	}
}

func reject(t *testing.T, document string) {
	t.Helper()
	if p, err := policy.CompilePreview([]byte(document), "https://issuer.example.org"); p != nil || err == nil {
		t.Fatal("accepted invalid Policy")
	}
}

func TestDirectChecksAllListedActionsAgainstEveryFloor(t *testing.T) {
	rules := "rules:\n" + strings.Replace(readContact, "fakecrm.contacts.read", "[fakecrm.contacts.read, fakecrm.contacts.list]", 1)
	for _, floor := range []string{
		"fakecrm.contacts.list: destructive", "fakecrm.*: destructive",
		"integration:tools: destructive", "fakecrm.contacts.*: write",
	} {
		t.Run(floor, func(t *testing.T) {
			reject(t, enrollment+"floors:\n  "+floor+"\n"+rules)
		})
	}
	p := compile(t, enrollment+"floors: {fakecrm.contacts.delete: destructive}\n"+rules)
	call := readCall()
	call.Action = "fakecrm.contacts.list"
	if got := p.Evaluate(call); got.Admission != policy.Direct {
		t.Fatalf("listed sibling = %+v", got)
	}
}

const (
	reviewService = `  - id: service
    match: {action: fakecrm.*}
    requirements: [[jo]]
    max_shape: named
    channel_decisions: true
    pending_lifetime: 20m
    one_time_lifetime: 3m
`
	reviewOwner = `  - id: owner
    match: {represented_user: sam, permission: read}
    requirements: [[represented_user], [jo]]
    allow_reusable: false
    max_ceiling: read
    pending_lifetime: 10m
    one_time_lifetime: 6m
`
	denyRead = `  - id: blocked
    match: {action: fakecrm.contacts.read}
    effect: deny
`
)

func inEveryOrder(t *testing.T, rules []string, check func(policy.RuleResult)) {
	t.Helper()
	var first *policy.RuleResult
	var permute func(int)
	permute = func(n int) {
		if n == len(rules) {
			p := compile(t, enrollment+"rules:\n"+strings.Join(rules, ""))
			got := p.Evaluate(readCall())
			if first == nil {
				first = &got
				check(got)
			} else if !reflect.DeepEqual(*first, got) {
				t.Fatalf("reordering rules changed %+v to %+v", *first, got)
			}
			return
		}
		for j := n; j < len(rules); j++ {
			rules[n], rules[j] = rules[j], rules[n]
			permute(n + 1)
			rules[n], rules[j] = rules[j], rules[n]
		}
	}
	permute(0)
}

func TestEveryReviewAppliesBeforeDirectAccess(t *testing.T) {
	inEveryOrder(t, []string{readContact, reviewService, reviewOwner}, func(got policy.RuleResult) {
		want := policy.Bound{
			MaxShape: policy.ShapeNamed, MaxCeiling: policy.Read, AllowReusable: false, ChannelDecisions: false,
			PendingLifetime: 10 * time.Minute, OneTimeLifetime: 3 * time.Minute, ReusableLifetime: policy.DefaultReusableLifetime,
		}
		if got.Admission != policy.Allowed || len(got.Requirements) != 2 || got.Bound != want ||
			!slices.Equal(got.RuleIDs, []string{"owner", "read-contact", "service"}) {
			t.Fatalf("overlapping reviews = %+v", got)
		}
	})
}

func TestDenyWinsAndRetainsAllMatchingIDs(t *testing.T) {
	inEveryOrder(t, []string{readContact, reviewOwner, denyRead, reviewService}, func(got policy.RuleResult) {
		if got.Admission != policy.DeniedByRule || len(got.Requirements) != 0 || got.Bound != (policy.Bound{}) ||
			!slices.Equal(got.RuleIDs, []string{"blocked", "owner", "read-contact", "service"}) {
			t.Fatalf("denial = %+v", got)
		}
	})
}

func TestUnassignableReviewRefusesEvenWithDirectMatch(t *testing.T) {
	impossible := strings.Replace(reviewService, "[[jo]]", "[[jo], [jo]]", 1)
	inEveryOrder(t, []string{impossible, readContact}, func(got policy.RuleResult) {
		if got.Admission != policy.NoEligibleReviewer || got.Bound != (policy.Bound{}) || !slices.Equal(got.RuleIDs, []string{"read-contact", "service"}) {
			t.Fatalf("impossible review = %+v", got)
		}
	})
}

const reviewUnlisted = `  - id: unlisted
    match: {integration: tools, runtime: case-assistant, connection: sandbox}
    approval: review_unlisted
    requirements: [[represented_user]]
`

func TestReviewUnlistedRestrictsWildcardReviews(t *testing.T) {
	inEveryOrder(t, []string{reviewService, reviewUnlisted}, func(got policy.RuleResult) {
		if got.Admission != policy.Allowed || len(got.Requirements) != 2 || got.Bound.MaxShape != policy.ShapeExact ||
			got.Bound.AllowReusable || got.Bound.ChannelDecisions || got.Bound.OneTimeLifetime != 3*time.Minute ||
			!slices.Equal(got.RuleIDs, []string{"service", "unlisted"}) {
			t.Fatalf("unlisted action = %+v", got)
		}
	})
	p := compile(t, enrollment+"rules:\n"+reviewUnlisted)
	call := readCall()
	if got := p.Evaluate(call); got.Admission != policy.Allowed || got.Bound.MaxShape != policy.ShapeExact || got.Bound.AllowReusable {
		t.Fatalf("fallback alone = %+v", got)
	}
	call.Connection = "another"
	if got := p.Evaluate(call); got.Admission != policy.NoMatchingRule {
		t.Fatalf("fallback escaped its connection: %+v", got)
	}
}

func TestOnlyAnApplicableLiteralRuleListsAnAction(t *testing.T) {
	exactReview := strings.Replace(reviewService, "fakecrm.*", "[fakecrm.*, fakecrm.contacts.read]", 1)
	for _, tc := range []struct {
		name, rules string
		source      policy.DeclarationSource
		want        policy.Admission
		shape       policy.Shape
		ids         []string
	}{
		{"direct", readContact, policy.Operator, policy.Direct, "", []string{"read-contact"}},
		{"direct plus wildcard", readContact + reviewService, policy.Operator, policy.Allowed, policy.ShapeNamed, []string{"read-contact", "service"}},
		{"literal review", exactReview, policy.Operator, policy.Allowed, policy.ShapeNamed, []string{"service"}},
		{"deny", denyRead, policy.Operator, policy.DeniedByRule, "", []string{"blocked"}},
		{"other connection", strings.Replace(readContact, "sandbox", "other", 1), policy.Operator, policy.Allowed, policy.ShapeExact, []string{"unlisted"}},
		{"other level", strings.Replace(readContact, "permission: read", "permission: write", 1), policy.Operator, policy.Allowed, policy.ShapeExact, []string{"unlisted"}},
		{"provider hint", readContact + reviewService, policy.Provider, policy.Allowed, policy.ShapeExact, []string{"service", "unlisted"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := readCall()
			call.Source = tc.source
			for _, order := range []string{reviewUnlisted + tc.rules, tc.rules + reviewUnlisted} {
				got := compile(t, enrollment+"rules:\n"+order).Evaluate(call)
				if got.Admission != tc.want || got.Bound.MaxShape != tc.shape || !slices.Equal(got.RuleIDs, tc.ids) {
					t.Fatalf("result = %+v", got)
				}
			}
		})
	}
}

func TestReviewUnlistedNeedsANamedScopeAndRealReview(t *testing.T) {
	for _, selector := range []string{"integration: tools, ", "runtime: case-assistant, ", ", connection: sandbox"} {
		reject(t, enrollment+"rules:\n"+strings.Replace(reviewUnlisted, selector, "", 1))
	}
	for _, s := range []string{"", "requirements: null", "requirements: []", "requirements: [[]]", "requirements: [[nobody]]"} {
		reject(t, enrollment+"rules:\n"+strings.Replace(reviewUnlisted, "requirements: [[represented_user]]", s, 1))
	}
	for _, more := range []string{"effect: deny", "max_shape: lease", "allow_reusable: true", "reusable_lifetime: 1h"} {
		reject(t, enrollment+"rules:\n"+reviewUnlisted+"    "+more+"\n")
	}
	for _, s := range []string{"action: fakecrm.*", "permission: read", "represented_user: sam"} {
		reject(t, enrollment+"rules:\n"+strings.Replace(reviewUnlisted, "sandbox}", "sandbox, "+s+"}", 1))
	}
}

func TestUnlistedSiblingCannotUseANamedGrantOrServiceLease(t *testing.T) {
	legacy := `  - match: {action: fakecrm.*}
    requirements: [[jo]]
`
	read := readCall()
	sibling := read
	sibling.Action = "fakecrm.contacts.list"
	old := compile(t, enrollment+"rules:\n"+legacy).Evaluate(sibling)
	if old.Admission != policy.Allowed || !old.Bound.AllowsGrant(policy.ShapeLease, true, policy.Read) {
		t.Fatal("legacy service lease should cover the sibling")
	}
	literal := `  - id: listed
    match: {action: fakecrm.contacts.read}
    requirements: [[jo]]
`
	p := compile(t, enrollment+"rules:\n"+legacy+literal+reviewUnlisted)
	if !p.Evaluate(read).Bound.AllowsGrant(policy.ShapeLease, true, policy.Read) {
		t.Fatal("fallback narrowed a listed action")
	}
	got := p.Evaluate(sibling)
	if got.Admission != policy.Allowed || !slices.Equal(got.RuleIDs, []string{"unlisted"}) {
		t.Fatalf("sibling = %+v", got)
	}
	for _, grant := range []struct {
		shape        policy.Shape
		reusable, ok bool
	}{
		{policy.ShapeExact, false, true},
		{policy.ShapeExact, true, false},
		{policy.ShapeNamed, false, false},
		{policy.ShapeNamed, true, false},
		{policy.ShapeLease, true, false},
		{"unknown", false, false},
	} {
		if got.Bound.AllowsGrant(grant.shape, grant.reusable, policy.Read) != grant.ok {
			t.Errorf("unexpected limit for %+v", grant)
		}
	}
}

const protected = `tenant: example
runtime_revision: 1
people:
  jo: {subject: jo-subject}
integrations:
  tools:
    gate_spiffe_id: spiffe://example.org/gate
runtimes:
  tools:
    case-assistant:
      type: automation
      workload:
        spiffe_id: spiffe://example.org/assistant
        binding_id: primary
        assignment_revision: 1
        route: fakecrm
        account: sandbox-account
        resource: contacts
        actions: [fakecrm.contacts.read, fakecrm.contacts.list]
        ceiling: read
`

func TestProtectedReviewAndDirectStayWithinTheConfiguredBinding(t *testing.T) {
	direct := strings.Replace(readContact, "connection: sandbox", "connection: fakecrm", 1)
	fallback := strings.NewReplacer("sandbox", "fakecrm", "represented_user", "jo").Replace(reviewUnlisted)
	doc := protected + "rules:\n" + direct + fallback
	p := compile(t, doc)
	call := readCall()
	call.Account, call.Resource, call.Connection = "sandbox-account", new("contacts"), "fakecrm"
	if got := p.Evaluate(call); got.Admission != policy.Direct {
		t.Fatalf("bound automation = %+v", got)
	}
	call.Action = "fakecrm.contacts.list"
	if got := p.Evaluate(call); got.Admission != policy.Allowed || got.Bound.MaxShape != policy.ShapeExact {
		t.Fatalf("unlisted but configured = %+v", got)
	}
	for name, change := range map[string]func(*policy.Call){
		"unconfigured":      func(c *policy.Call) { c.Source = "" },
		"hint only":         func(c *policy.Call) { c.Source = policy.Provider },
		"missing level":     func(c *policy.Call) { c.Declared = "" },
		"higher level":      func(c *policy.Call) { c.Declared = policy.Write },
		"unbound tool":      func(c *policy.Call) { c.Action = "fakecrm.contacts.export" },
		"other account":     func(c *policy.Call) { c.Account = "other" },
		"other resource":    func(c *policy.Call) { c.Resource = new("other") },
		"missing resource":  func(c *policy.Call) { c.Resource = nil },
		"other connection":  func(c *policy.Call) { c.Connection = "other" },
		"other runtime":     func(c *policy.Call) { c.Runtime = "other" },
		"other integration": func(c *policy.Call) { c.Integration = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			for _, action := range []string{"fakecrm.contacts.read", "fakecrm.contacts.list"} {
				attempt := call
				attempt.Action = action
				change(&attempt)
				if got := p.Evaluate(attempt); got.Admission != policy.OutsideRegistration || len(got.RuleIDs) != 0 {
					t.Fatalf("%s escaped registration: %+v", action, got)
				}
			}
		})
	}
	raised := compile(t, doc+"floors: {fakecrm.contacts.list: write}\n")
	if got := raised.Evaluate(call); got.Admission != policy.OutsideRegistration || got.Permission != policy.Write {
		t.Fatalf("floor exceeded binding ceiling: %+v", got)
	}
	reject(t, strings.Replace(doc, "connection: fakecrm", "connection: other", 1))
	reject(t, strings.Replace(doc, "action: fakecrm.contacts.read", "action: fakecrm.contacts.export", 1))
	reject(t, strings.Replace(doc, "permission: read", "permission: write", 1))
}

func TestScopedRulesCannotExtendRuntimeRegistration(t *testing.T) {
	second := strings.Replace(enrollment, "integrations:\n", `integrations:
  another:
    token_sha256: ["cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]
`, 1)
	for _, rule := range []string{readContact, reviewUnlisted} {
		reject(t, second+"rules:\n"+strings.Replace(rule, "integration: tools", "integration: another", 1))
		disabled := strings.Replace(enrollment, "type: personal", "type: personal\n      enabled: false", 1)
		if got := compile(t, disabled+"rules:\n"+rule).Evaluate(readCall()); got.Admission != policy.OutsideRegistration {
			t.Fatalf("disabled Runtime = %+v", got)
		}
	}
}

func TestExactScopeCannotCrossAnotherEnabledRuntimeOrIntegration(t *testing.T) {
	// The same Runtime ID can be registered under two Integrations.
	document := strings.Replace(enrollment, "integrations:\n", `integrations:
  other:
    token_sha256: ["cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]
`, 1) + `    another:
      type: personal
      person: sam
      credential_ids: ["dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"]
  other:
    case-assistant:
      type: personal
      person: sam
      credential_ids: ["eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"]
`
	p := compile(t, document+"rules:\n"+readContact+reviewUnlisted)
	for _, pair := range [][2]string{{"tools", "another"}, {"other", "case-assistant"}} {
		call := readCall()
		call.Integration, call.Runtime = pair[0], pair[1]
		if got := p.Evaluate(call); got.Admission != policy.NoMatchingRule || len(got.RuleIDs) != 0 {
			t.Fatalf("rules escaped to %v: %+v", pair, got)
		}
	}
	reject(t, strings.Replace(document, "jo-subject", "sam-subject", 1)+"rules:\n"+readContact)
}

func TestAChangedPolicyCannotTurnAPendingReviewIntoDirectAccess(t *testing.T) {
	call := readCall()
	original := compile(t, enrollment+"rules:\n"+readContact+reviewService)
	pending := original.Evaluate(call)
	if pending.Admission != policy.Allowed {
		t.Fatalf("expected a review: %+v", pending)
	}
	if kept := original.RecheckReview(call, pending.Permission); !reflect.DeepEqual(kept, pending) {
		t.Fatalf("unchanged review = %+v", kept)
	}
	relaxed := compile(t, enrollment+"rules:\n"+readContact)
	if got := relaxed.RecheckReview(call, pending.Permission); got.Admission != policy.ReviewObsolete || got.Bound != (policy.Bound{}) {
		t.Fatalf("review became executable: %+v", got)
	}
	if got := relaxed.Evaluate(call); got.Admission != policy.Direct {
		t.Fatalf("fresh invocation = %+v", got)
	}
	raised := compile(t, enrollment+"floors: {fakecrm.*: destructive}\nrules:\n"+reviewService)
	if got := raised.RecheckReview(call, pending.Permission); got.Admission != policy.ReviewObsolete ||
		got.Permission != policy.Destructive || got.Bound != (policy.Bound{}) {
		t.Fatalf("old review reused after Permission changed: %+v", got)
	}
	blocked := compile(t, enrollment+"rules:\n"+readContact+denyRead)
	if got := blocked.RecheckReview(call, pending.Permission); got.Admission != policy.DeniedByRule {
		t.Fatalf("ignored new deny: %+v", got)
	}
}

func TestNamedAndLegacyReviewsKeepTheirRequirements(t *testing.T) {
	for _, rule := range []string{
		"  - match: {action: fakecrm.*}\n",
		"  - id: unavailable\n    match: {action: fakecrm.*}\n",
	} {
		for _, requirement := range []string{"", "null", "[]", "[[]]", "[[jo], null]", "[[jo, null]]"} {
			body := rule
			if requirement != "" {
				body += "    requirements: " + requirement + "\n"
			}
			t.Run(requirement, func(t *testing.T) {
				reject(t, enrollment+"rules:\n"+readContact+body)
			})
		}
	}
	for _, field := range []string{"approval: null", "approval: ''", "id: null", "id: ''", "id: read-contact"} {
		reject(t, enrollment+"rules:\n"+readContact+"  - "+field+"\n    requirements: [[jo]]\n")
	}
	inEveryOrder(t, []string{readContact, "  - requirements: [[jo]]\n", "  - requirements: [[represented_user]]\n"}, func(got policy.RuleResult) {
		if got.Admission != policy.Allowed || len(got.Requirements) != 2 || !slices.Equal(got.RuleIDs, []string{"read-contact"}) {
			t.Fatalf("legacy overlap = %+v", got)
		}
	})
}

func TestAllMatchingDirectIDsAreEvidence(t *testing.T) {
	also := strings.Replace(readContact, "id: read-contact", "id: second", 1)
	inEveryOrder(t, []string{also, readContact}, func(got policy.RuleResult) {
		if got.Admission != policy.Direct || !slices.Equal(got.RuleIDs, []string{"read-contact", "second"}) {
			t.Fatalf("multiple direct matches = %+v", got)
		}
	})
}

func TestPreviewResultsCannotChangeTheNextEvaluation(t *testing.T) {
	p := compile(t, enrollment+"rules:\n"+reviewService)
	got := p.Evaluate(readCall())
	clear(got.Requirements[0])
	got.RuleIDs[0] = "edited"
	if next := p.Evaluate(readCall()); next.Admission != policy.Allowed || next.Requirements[0].Words("sam") != "jo" || !slices.Equal(next.RuleIDs, []string{"service"}) {
		t.Fatalf("preview was mutated by a previous result: %+v", next)
	}
}

func TestReviewCannotCatchAnInvalidAction(t *testing.T) {
	p := compile(t, enrollment+"rules:\n"+reviewUnlisted+reviewService)
	for _, name := range []string{"", "fakecrm", "fakecrm.*", "fakecrm.a b", "fakecrm." + strings.Repeat("x", 256)} {
		call := readCall()
		call.Action = name
		if got := p.Evaluate(call); got.Admission == policy.Allowed || got.Admission == policy.Direct || len(got.RuleIDs) != 0 {
			t.Errorf("malformed action matched %v", got.RuleIDs)
		}
	}
}
