package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Preview evaluates one candidate Policy offline. It exposes neither a
// Tenant nor a Set that the service could install.
type Preview struct {
	tenant *Tenant
}

type previewRuleDoc struct {
	ID       string `yaml:"id" json:",omitempty"`
	Approval string `yaml:"approval" json:",omitempty"`
	ruleDoc  `yaml:",inline"`
}

type previewRule struct {
	id       string
	order    string
	approval string
	rule
}

// CompilePreview validates a single candidate document without installing it.
func CompilePreview(raw []byte, issuer string) (*Preview, error) {
	t, err := compileExact("preview.yaml", raw)
	if err != nil {
		return nil, err
	}
	_, rejected := assemble([]*Tenant{t}, issuer)
	if len(rejected) > 0 {
		return nil, errors.Join(rejected["preview.yaml"]...)
	}
	return &Preview{tenant: t}, nil
}

func compileExact(file string, raw []byte) (*Tenant, error) {
	t, rules, errs := parseDocument[previewRuleDoc](file, raw)
	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}
	// The strict typed decoder maps omitted, null and explicit zero values
	// to the same Go value. Check actual key presence as well.
	var fields struct{ Rules []map[string]any }
	if err := yaml.Unmarshal(raw, &fields); err != nil || len(fields.Rules) != len(rules) {
		return nil, errors.New("rules: expected a list of mappings")
	}
	t.exactRules = make([]previewRule, 0, len(rules))
	ids := make(map[string]bool)
	for i, d := range rules {
		keys := fields.Rules[i]
		if containsNull(keys) {
			return nil, fmt.Errorf("rules[%d]: omit unused fields instead of setting null", i)
		}
		order := d.ID
		if _, named := keys["id"]; named || d.Approval != "" {
			if !idRe.MatchString(d.ID) || ids[d.ID] || keys["id"] != d.ID {
				return nil, fmt.Errorf("rules[%d].id: require a unique rule ID", i)
			}
			ids[d.ID] = true
		} else {
			// Preserve deterministic Requirement order without inventing
			// audit IDs for anonymous legacy rules.
			encoded, _ := json.Marshal(d.ruleDoc)
			order = string(encoded)
		}
		r, err := t.previewRule(i, d, keys)
		if err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		t.exactRules = append(t.exactRules, previewRule{id: d.ID, order: order, approval: d.Approval, rule: r})
	}
	slices.SortFunc(t.exactRules, func(a, b previewRule) int { return strings.Compare(a.order, b.order) })
	return t, nil
}

func containsNull(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case []any:
		return slices.ContainsFunc(v, containsNull)
	case map[string]any:
		for _, field := range v {
			if containsNull(field) {
				return true
			}
		}
	}
	return false
}

const (
	noReview       = "none"
	reviewUnlisted = "review_unlisted"
)

func (t *Tenant) previewRule(i int, d previewRuleDoc, fields map[string]any) (rule, error) {
	if _, specified := fields["approval"]; !specified {
		r, problems := t.parseRule(i, d.ruleDoc)
		return r, errors.Join(problems...)
	}
	match, _ := fields["match"].(map[string]any)
	for _, key := range []string{"integration", "runtime", "connection"} {
		if s, ok := match[key].(string); !ok || strings.TrimSpace(s) == "" || strings.ContainsAny(s, "*?") {
			return rule{}, fmt.Errorf("match.%s must name one literal value", key)
		}
	}
	m, problems := t.parseMatch(d.Match)
	if len(problems) > 0 {
		return rule{}, errors.Join(problems...)
	}
	rt, ok := t.Runtime(m.integration[0], m.runtime[0])
	if !ok {
		return rule{}, errors.New("Runtime does not belong to Integration")
	}
	if rt.Workload != nil && rt.Workload.Route != m.connection[0] {
		return rule{}, errors.New("connection is outside the Workload Binding")
	}
	if utf8.RuneCountInString(m.connection[0]) > 256 {
		return rule{}, errors.New("connection ID is too long")
	}
	switch d.Approval {
	case noReview:
		if len(fields) != 3 {
			return rule{}, errors.New("approval none takes only id, match and approval")
		}
		if err := t.validateDirect(m, match, rt.Workload); err != nil {
			return rule{}, err
		}
		return rule{match: m}, nil
	case reviewUnlisted:
		if len(match) != 3 {
			return rule{}, errors.New("review_unlisted matches only integration, runtime and connection")
		}
		for key := range fields {
			switch key {
			case "id", "match", "approval", "requirements", "pending_lifetime", "one_time_lifetime", "channel_decisions":
			default:
				return rule{}, fmt.Errorf("review_unlisted cannot set %s", key)
			}
		}
		r, problems := t.parseRule(i, d.ruleDoc)
		r.limits.maxShape = ShapeExact
		r.limits.allowReusable = new(false)
		return r, errors.Join(problems...)
	default:
		return rule{}, errors.New("approval must be none or review_unlisted")
	}
}

func (t *Tenant) validateDirect(m selectors, match map[string]any, binding *WorkloadBinding) error {
	if _, ok := match["permission"].(string); !ok || len(match) != 5 || len(m.permission) != 1 {
		return errors.New("direct access requires literal actions and one Permission")
	}
	level := m.permission[0]
	if level != Read && level != Write {
		return errors.New("direct access requires read or write")
	}
	actions, list := match["action"].([]any)
	if !list {
		actions = []any{match["action"]}
	}
	if len(m.action) == 0 || len(m.action) != len(actions) {
		return errors.New("require literal action names")
	}
	for i, action := range m.action {
		if actions[i] != action || !literalAction(action) {
			return errors.New("require literal action names")
		}
		if t.EffectivePermission(m.integration[0], action, &level) != level {
			return errors.New("direct Permission is below the action's floor")
		}
		if binding != nil && !binding.Covers(m.connection[0], binding.Account, action, binding.Resource, level) {
			return errors.New("direct action or Permission is outside the Workload Binding")
		}
	}
	return nil
}

func literalAction(action string) bool {
	return len(action) <= 256 && !strings.Contains(action, "*") && actionPatRe.MatchString(action)
}

// DeclarationSource records where the Gate got the declared Permission.
type DeclarationSource string

const (
	Operator     DeclarationSource = "operator"
	Provider     DeclarationSource = "provider"
	Unclassified DeclarationSource = "unknown"
)

// Call describes a candidate invocation using the Gate's declaration.
// The Policy resolves the Person and the effective Permission.
type Call struct {
	Integration, Runtime, Connection, Action string
	Account                                  string
	Resource                                 *string
	Declared                                 Permission
	Source                                   DeclarationSource
}

// RuleResult records applicable, explicitly named rules in stable ID order.
// ID-less legacy reviews and denies still apply. Direct has no Grant bounds.
type RuleResult struct {
	Evaluation
	Permission Permission
	RuleIDs    []string
}

// Evaluate checks the static rules for a fresh call. A match alone never
// authorizes execution. Authentication, live denials, assignment, Delegation
// and personal consent are separate service checks.
func (p *Preview) Evaluate(c Call) RuleResult {
	perm := p.tenant.EffectivePermission(c.Integration, c.Action, &c.Declared)
	res := RuleResult{Permission: perm, Evaluation: Evaluation{Admission: NoMatchingRule}}
	rt, ok := p.tenant.Runtime(c.Integration, c.Runtime)
	if !ok || !rt.Enabled || !literalAction(c.Action) || strings.TrimSpace(c.Connection) == "" || utf8.RuneCountInString(c.Connection) > 256 {
		res.Admission = OutsideRegistration
		return res
	}
	if b := rt.Workload; b != nil && (c.Source != Operator || !c.Declared.known() ||
		!b.Covers(c.Connection, c.Account, c.Action, c.Resource, perm)) {
		res.Admission = OutsideRegistration
		return res
	}
	inv := Invocation{
		Integration: c.Integration, Runtime: c.Runtime, Connection: c.Connection,
		Action: c.Action, Permission: perm, RepresentedUser: rt.Person, Source: c.Source,
	}
	return p.tenant.matchExact(inv)
}

// Decisions and settlement need the same precedence for stored Scope,
// even if the Runtime has since been retired or reassigned.
func (t *Tenant) matchExact(inv Invocation) RuleResult {
	res := RuleResult{Permission: inv.Permission, Evaluation: Evaluation{Admission: NoMatchingRule}}
	// A wildcard still imposes its reviews, but cannot list a new action.
	// Only a literal match applicable to this call can displace the fallback.
	applies := func(r previewRule) bool {
		return r.match.matches(inv) && (r.approval != noReview || inv.Source == Operator && (inv.Permission == Read || inv.Permission == Write))
	}
	listed := slices.ContainsFunc(t.exactRules, func(r previewRule) bool {
		return slices.Contains(r.match.action, inv.Action) && applies(r)
	})
	var reviews []rule
	for _, r := range t.exactRules {
		if !applies(r) || listed && r.approval == reviewUnlisted {
			continue
		}
		if r.approval == noReview {
			res.Admission = Direct
		} else {
			reviews = append(reviews, r.rule)
		}
		if r.id != "" {
			res.RuleIDs = append(res.RuleIDs, r.id)
		}
	}
	if len(reviews) != 0 {
		res.Evaluation = t.evaluate(inv, reviews)
		if res.Admission != Allowed {
			res.Bound = Bound{}
		}
		for i, req := range res.Requirements {
			res.Requirements[i] = slices.Clone(req)
		}
	}
	return res
}

// RecheckReview evaluates the same pending Invocation against the current
// Policy. A wait or recovery cannot switch sources or change Permission.
func (p *Preview) RecheckReview(c Call, pending Permission) RuleResult {
	result := p.Evaluate(c)
	if result.Admission == Direct || result.Admission == Allowed && result.Permission != pending {
		result.Evaluation = Evaluation{Admission: ReviewObsolete}
	}
	return result
}
