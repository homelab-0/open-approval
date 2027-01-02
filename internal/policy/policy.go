// Package policy loads and evaluates each Tenant's Policy: the declarative
// document that defines its Persons, admins, Integrations and Runtimes, and
// which Scopes may be requested and who reviews them (ADR-0002, ADR-0003).
//
// Rules select Invocations by Integration, Runtime, Represented User, connection,
// action pattern and effective Permission. Every matching rule applies: a
// matching deny rule refuses the Invocation, and one that matches no rule is
// refused too.
package policy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Set is every Tenant's Policy, as loaded together from one directory.
type Set struct {
	byGate    map[string]*Integration
	tenants   map[string]*Tenant
	byHash    map[[sha256.Size]byte]*Integration
	bySubject map[subjectKey]personRef
}

// personRef locates a Person: their Tenant and handle.
type personRef struct {
	tenant *Tenant
	handle string
}

// subjectKey identifies a Person across the deployment.
type subjectKey struct{ issuer, subject string }

// Tenant is one Tenant's Policy.
type Tenant struct {
	Delegation      DelegationLimits
	protectedRules  string
	OIDCRoles       bool
	RoleEpoch       int64
	roles           roleConfig
	reviewers       map[string]bool
	Slug            string
	RuntimeRevision int64
	people          map[string]Person
	admins          map[string]bool
	groups          map[string][]string
	integrations    map[string]*Integration
	runtimes        map[string]map[string]*Runtime
	rules           []rule
	exactRules      []previewRule // dispatch-capable deployments and offline previews
	floors          []floor
	hashes          map[string][]string // integration id -> token hashes
	version         Version
}

// Person is a human known to the Tenant, named in Policy by a handle.
type Person struct {
	Handle  string
	Issuer  string // the deployment's issuer unless Policy names another
	Subject string
}

// Integration is an authenticated service client of one Tenant.
type Integration struct {
	GateID string
	ID     string
	Tenant *Tenant
}

// Runtime is one agent backend identity within an Integration.
type Runtime struct {
	Workload      *WorkloadBinding `json:",omitempty"`
	Name          string
	CredentialIDs []string
	ID            string
	Integration   string
	// Person is the handle of the Represented User, or empty when the Runtime
	// acts for no one.
	Person  string
	Enabled bool
}

// Permission is how much an action may change provider state.
type Permission string

// Permission levels, in rising order.
const (
	Read        Permission = "read"
	Write       Permission = "write"
	Destructive Permission = "destructive"
)

// Rank orders Permissions: read < write < destructive. A level that is none
// of these ranks as destructive.
func (p Permission) Rank() int {
	switch p {
	case Read:
		return 0
	case Write:
		return 1
	}
	return 2
}

// known reports whether p is one of the three levels.
func (p Permission) known() bool { return p == Read || p == Write || p == Destructive }

// floor raises the effective Permission of the actions it matches: by action
// pattern, or every action of one Integration.
type floor struct {
	action      string // exact id or "<service>.*"; empty when integration is set
	integration string
	level       Permission
}

// floorIntegration prefixes a floor that covers every action of an Integration.
const floorIntegration = "integration:"

// EffectivePermission is the higher of the declared level and every floor
// matching the action. A missing or unrecognized declared level is
// destructive. The Integration never supplies the effective level.
func (t *Tenant) EffectivePermission(integration, action string, declared *Permission) Permission {
	p := Destructive
	if declared != nil && declared.known() {
		p = *declared
	}
	for _, f := range t.floors {
		matches := f.integration == integration || f.integration == "" && actionMatches(f.action, action)
		if matches && f.level.Rank() > p.Rank() {
			p = f.level
		}
	}
	return p
}

// Requirement is one Review Requirement: the entries naming its eligible
// Persons, of which any one may approve.
type Requirement []entry

// entry names eligible Persons in a Review Requirement: the Represented
// User, one Person by handle, or every member of a group.
type entry struct {
	kind entryKind
	name string // the handle or group; empty for the Represented User
}

type entryKind int

const (
	representedUserEntry entryKind = iota
	handleEntry
	groupEntry
)

// RepresentedUser names the Represented User in a Review Requirement.
const RepresentedUser = "represented_user"

// groupPrefix starts a Review Requirement entry naming a group.
const groupPrefix = "group:"

// parseEntry reads an entry as Policy writes it: represented_user, a handle,
// or group:<name>.
func parseEntry(s string) entry {
	if s == RepresentedUser {
		return entry{kind: representedUserEntry}
	}
	if group, ok := strings.CutPrefix(s, groupPrefix); ok {
		return entry{kind: groupEntry, name: group}
	}
	return entry{kind: handleEntry, name: s}
}

// same reports whether two requirements name the same entries, in any order.
func (r Requirement) same(other Requirement) bool {
	set := func(r Requirement) []entry {
		return slices.Compact(slices.SortedFunc(slices.Values(r), func(a, b entry) int {
			return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.name, b.name))
		}))
	}
	return slices.Equal(set(r), set(other))
}

// Words names the requirement's eligible Reviewers in plain words, for a
// request raised on behalf of representedUser.
func (r Requirement) Words(representedUser string) string {
	return r.WordsFor(representedUser, func(handle string) string { return handle })
}

// WordsFor applies viewer-specific labels to Person entries only. Group
// names and the handles used for eligibility are unchanged.
func (r Requirement) WordsFor(representedUser string, label func(string) string) string {
	words := make([]string, len(r))
	for i, e := range r {
		switch {
		case e.kind == groupEntry:
			words[i] = "anyone in " + e.name
		case e.kind == handleEntry:
			words[i] = label(e.name)
		case representedUser != "":
			words[i] = label(representedUser) + ", the Represented User"
		default:
			words[i] = "the Represented User"
		}
	}
	return strings.Join(words, " or ")
}

// Invocation is what a rule may select of an Invocation: who asks, for whom,
// through which connection, for which action, at which effective Permission.
type Invocation struct {
	Source          DeclarationSource
	Integration     string
	Runtime         string
	RepresentedUser string // empty when the Runtime acts for no one
	Connection      string
	Action          string
	Permission      Permission
}

type rule struct {
	match        selectors
	deny         bool
	requirements []Requirement
	limits       limits
}

// selectors are a rule's match. Each lists the values it accepts, any one of
// which matches; an empty list accepts anything. A rule matches an Invocation when
// every selector does.
type selectors struct {
	integration, runtime, representedUser, connection []string
	action                                            []string // exact ids or "<service>.*"
	permission                                        []Permission
}

func (m selectors) matches(inv Invocation) bool {
	anyOf := func(values []string, v string) bool { return len(values) == 0 || slices.Contains(values, v) }
	return anyOf(m.integration, inv.Integration) &&
		anyOf(m.runtime, inv.Runtime) &&
		anyOf(m.representedUser, inv.RepresentedUser) &&
		anyOf(m.connection, inv.Connection) &&
		(len(m.action) == 0 || slices.ContainsFunc(m.action, func(p string) bool { return actionMatches(p, inv.Action) })) &&
		(len(m.permission) == 0 || slices.Contains(m.permission, inv.Permission))
}

// limits are the Grant settings one rule sets. A zero value, or a nil
// allowReusable, is a setting the rule leaves to other rules or the default.
type limits struct {
	maxShape                   Shape
	maxCeiling                 Permission
	allowReusable              *bool
	channelDecisions           bool
	pending, oneTime, reusable time.Duration
}

// Shape is a Grant shape preset, ordered exact < named < lease.
type Shape string

// Grant shapes.
const (
	// ShapeExact authorizes one exact Invocation, once: an Exact-Action Grant.
	ShapeExact Shape = "exact"
	// ShapeNamed authorizes one action, once or repeatedly.
	ShapeNamed Shape = "named"
	// ShapeLease authorizes a service's actions up to a Permission ceiling.
	ShapeLease Shape = "lease"
)

// Rank orders shapes: exact < named < lease. Anything else is -1.
func (s Shape) Rank() int { return slices.Index([]Shape{ShapeExact, ShapeNamed, ShapeLease}, s) }

// Built-in lifetimes. A rule may set a lifetime up to its hard maximum;
// one it doesn't set is the default.
const (
	DefaultPendingLifetime  = time.Hour
	MaxPendingLifetime      = 24 * time.Hour
	DefaultOneTimeLifetime  = 15 * time.Minute
	MaxOneTimeLifetime      = 24 * time.Hour
	DefaultReusableLifetime = time.Hour
	MaxReusableLifetime     = 7 * 24 * time.Hour
)

// Bound is the widest Grant the Policy allows for an Invocation, and how
// long its Approval Request waits. Reviewers may narrow it, never widen it.
type Bound struct {
	MaxShape Shape
	// MaxCeiling caps a lease's Permission ceiling. Exact and named Grants
	// carry the Invocation's own effective Permission.
	MaxCeiling    Permission
	AllowReusable bool
	// ChannelDecisions is whether every matching rule lets the request be
	// decided in a Channel, as well as in the inbox.
	ChannelDecisions bool
	PendingLifetime  time.Duration
	OneTimeLifetime  time.Duration
	ReusableLifetime time.Duration
}

// AllowsGrant checks the same limits when offering a Grant and when using
// one issued for a different action or under an earlier Policy. A lease's
// ceiling may be higher than the current Invocation's Permission.
func (b Bound) AllowsGrant(shape Shape, reusable bool, ceiling Permission) bool {
	return shape.Rank() >= 0 && shape.Rank() <= b.MaxShape.Rank() &&
		(!reusable || b.AllowReusable && shape != ShapeExact) &&
		(shape != ShapeLease || ceiling.known() && ceiling.Rank() <= b.MaxCeiling.Rank())
}

// Admission is whether the Policy lets an Invocation be requested at all.
type Admission int

// Admissions.
const (
	// Allowed means a request can be reviewed. At least one Requirement applies.
	Allowed Admission = iota
	// NoMatchingRule means no allow rule matches.
	NoMatchingRule
	// DeniedByRule means a deny rule matches.
	DeniedByRule
	// NoEligibleReviewer means the Review Requirements can't all be met, each
	// by a distinct eligible Person.
	NoEligibleReviewer
	// Direct still requires live authority checks and a dispatch claim.
	Direct
	// OutsideRegistration means the candidate call is ineligible before
	// evaluating rules, including any review_unlisted fallback.
	OutsideRegistration
	// ReviewObsolete means a pending review requires a fresh Invocation.
	ReviewObsolete
)

// Evaluation is the combined result of every rule matching an Invocation.
type Evaluation struct {
	Admission    Admission
	Requirements []Requirement
	Bound        Bound
}

// IntegrationByToken resolves an Integration from the bearer token it
// presented. Policy holds only token hashes.
func (s *Set) IntegrationByToken(token string) (*Integration, bool) {
	if token == "" {
		return nil, false
	}
	i, ok := s.byHash[sha256.Sum256([]byte(token))]
	return i, ok
}

// PersonBySubject resolves the Person a sign-in belongs to, and their
// Tenant, from the issuer and subject the ID token carries.
func (s *Set) PersonBySubject(issuer, subject string) (*Tenant, Person, bool) {
	ref, ok := s.bySubject[subjectKey{issuer, subject}]
	if !ok {
		return nil, Person{}, false
	}
	return ref.tenant, ref.tenant.people[ref.handle], true
}

// IsAdmin reports whether the Person is one of the Tenant's admins. Being an
// admin grants oversight, never eligibility to review.
func (t *Tenant) IsAdmin(handle string) bool { return t.admins[handle] }

// Eligible reports whether the Person may review a request for the Invocation
// under the current Policy.
func (t *Tenant) Eligible(inv Invocation, handle string) bool {
	if t.OIDCRoles && !t.reviewers[handle] {
		return false
	}
	ev := t.Evaluate(inv)
	if ev.Admission != Allowed {
		return false
	}
	for _, req := range ev.Requirements {
		if t.satisfies(req, inv.RepresentedUser, handle) {
			return true
		}
	}
	return false
}

// Review is how far a request's Review Requirements are met.
type Review struct {
	Requirements []Requirement
	// MetBy is, for each requirement, the handle of the Reviewer whose
	// approval meets it, or "" while it waits.
	MetBy []string
}

// Unmet counts the requirements still waiting.
func (r Review) Unmet() int {
	unmet := 0
	for _, h := range r.MetBy {
		if h == "" {
			unmet++
		}
	}
	return unmet
}

// Review meets the Invocation's Review Requirements, under the current Policy,
// with the approvals of the Reviewers who approved, each meeting at most one:
// an approval counts only while its Reviewer is still eligible. ok is false
// when the Policy no longer allows the Invocation, which then can't be approved.
func (t *Tenant) Review(inv Invocation, approved []string) (r Review, ok bool) {
	ev := t.Evaluate(inv)
	if ev.Admission != Allowed {
		return Review{}, false
	}
	if t.OIDCRoles {
		approved = slices.DeleteFunc(slices.Clone(approved), func(h string) bool { return !t.reviewers[h] })
	}
	return Review{Requirements: ev.Requirements, MetBy: t.assign(ev.Requirements, inv.RepresentedUser, approved)}, true
}

// satisfies reports whether the Person may meet the requirement for a
// request raised on behalf of representedUser. The Represented User meets
// one only through an explicit represented_user, never as a named handle or
// a group's member, and only while still a Person of the Tenant.
func (t *Tenant) satisfies(r Requirement, representedUser, handle string) bool {
	if isRepresentedUser(representedUser, handle) {
		_, stillAPerson := t.people[handle]
		return stillAPerson && slices.Contains(r, entry{kind: representedUserEntry})
	}
	return slices.ContainsFunc(r, func(e entry) bool {
		return e.kind == handleEntry && e.name == handle ||
			e.kind == groupEntry && slices.Contains(t.groups[e.name], handle)
	})
}

// assign pairs Persons with the requirements they meet, each Person with at
// most one requirement, meeting as many as can be met. It gives the handle
// meeting each requirement, or "" for one left unmet.
func (t *Tenant) assign(reqs []Requirement, representedUser string, people []string) []string {
	by := make([]string, len(reqs))
	meeting := map[string]int{} // handle -> requirement it meets
	// augment finds the Person a requirement, moving others along a chain
	// of alternatives where needed (Kuhn's algorithm).
	var augment func(i int, tried map[string]bool) bool
	augment = func(i int, tried map[string]bool) bool {
		for _, h := range people {
			if tried[h] || !t.satisfies(reqs[i], representedUser, h) {
				continue
			}
			tried[h] = true
			j, taken := meeting[h]
			if !taken || augment(j, tried) {
				meeting[h], by[i] = i, h
				return true
			}
		}
		return false
	}
	for i := range reqs {
		augment(i, map[string]bool{})
	}
	return by
}

// CanSee reports whether the Person may see a request: as its Represented
// User, as an eligible Reviewer, or as a Tenant admin.
func (t *Tenant) CanSee(inv Invocation, handle string) bool {
	return isRepresentedUser(inv.RepresentedUser, handle) ||
		t.Eligible(inv, handle) || t.IsAdmin(handle)
}

func isRepresentedUser(representedUser, handle string) bool {
	return representedUser != "" && representedUser == handle
}

// Runtime returns a Runtime registered to the given Integration.
func (t *Tenant) Runtime(integration, id string) (*Runtime, bool) {
	r, ok := t.runtimes[integration][id]
	return r, ok
}

// Evaluate combines every rule that matches the Invocation. A matching deny rule
// wins; with none, at least one allow rule must match. Every matching allow
// rule's requirements apply, and for each setting the most restrictive value
// any of them sets wins; a setting none sets is the widest shape and
// ceiling, reusable allowed, or the built-in default lifetime. Channel
// Decisions, which no rule allows by default, need every matching rule to
// allow them.
func (t *Tenant) Evaluate(inv Invocation) Evaluation {
	return t.EvaluateRules(inv).Evaluation
}

// EvaluateRules keeps named review evidence on compatibility requests
// even when the Runtime has not enrolled in Policy dispatch.
func (t *Tenant) EvaluateRules(inv Invocation) RuleResult {
	if t.exactRules != nil {
		return t.matchExact(inv)
	}
	return RuleResult{Permission: inv.Permission, Evaluation: t.evaluate(inv, t.rules)}
}

func (t *Tenant) evaluate(inv Invocation, rules []rule) Evaluation {
	ev := Evaluation{Admission: NoMatchingRule}
	b := Bound{AllowReusable: true, ChannelDecisions: true}
	for _, r := range rules {
		if !r.match.matches(inv) {
			continue
		}
		if r.deny {
			return Evaluation{Admission: DeniedByRule}
		}
		ev.Admission = Allowed
		// Rules that ask for the same Reviewers ask once, so a rule that
		// only narrows the Grant adds no Person to find: a requirement is
		// needed as many times as the one rule asking most often asks it.
		used := map[int]bool{} // requirements this rule's have already matched
		for _, req := range r.requirements {
			i := len(ev.Requirements)
			for k, have := range ev.Requirements {
				if !used[k] && have.same(req) {
					i = k
					break
				}
			}
			if i == len(ev.Requirements) {
				ev.Requirements = append(ev.Requirements, req)
			}
			used[i] = true
		}
		l := r.limits
		if l.maxShape != "" && (b.MaxShape == "" || l.maxShape.Rank() < b.MaxShape.Rank()) {
			b.MaxShape = l.maxShape
		}
		if l.maxCeiling != "" && (b.MaxCeiling == "" || l.maxCeiling.Rank() < b.MaxCeiling.Rank()) {
			b.MaxCeiling = l.maxCeiling
		}
		if l.allowReusable != nil && !*l.allowReusable {
			b.AllowReusable = false
		}
		b.ChannelDecisions = b.ChannelDecisions && l.channelDecisions
		b.PendingLifetime = shortest(b.PendingLifetime, l.pending)
		b.OneTimeLifetime = shortest(b.OneTimeLifetime, l.oneTime)
		b.ReusableLifetime = shortest(b.ReusableLifetime, l.reusable)
	}
	b.ChannelDecisions = b.ChannelDecisions && ev.Admission == Allowed
	b.MaxShape = cmp.Or(b.MaxShape, ShapeLease)
	b.MaxCeiling = cmp.Or(b.MaxCeiling, Destructive)
	b.PendingLifetime = cmp.Or(b.PendingLifetime, DefaultPendingLifetime)
	b.OneTimeLifetime = cmp.Or(b.OneTimeLifetime, DefaultOneTimeLifetime)
	b.ReusableLifetime = cmp.Or(b.ReusableLifetime, DefaultReusableLifetime)
	ev.Bound = b
	if ev.Admission == Allowed && slices.Contains(t.assign(ev.Requirements, inv.RepresentedUser, sortedKeys(t.people)), "") {
		ev.Admission = NoEligibleReviewer
	}
	return ev
}

// shortest is the shorter of two lifetimes, where zero means unset.
func shortest(a, b time.Duration) time.Duration {
	if a == 0 || b != 0 && b < a {
		return b
	}
	return a
}

func actionMatches(pattern, action string) bool {
	switch {
	case pattern == "":
		return true
	case strings.HasSuffix(pattern, ".*"):
		return strings.HasPrefix(action, strings.TrimSuffix(pattern, "*"))
	default:
		return pattern == action
	}
}

// The YAML document. Unknown keys are rejected.
type document[R any] struct {
	Delegation      *delegationDoc                   `yaml:"delegation" json:",omitempty"`
	RoleSource      string                           `yaml:"role_source"`
	RuntimeRevision int64                            `yaml:"runtime_revision"`
	Tenant          string                           `yaml:"tenant"`
	People          map[string]personDoc             `yaml:"people"`
	Admins          []string                         `yaml:"admins"`
	Groups          map[string][]string              `yaml:"groups"`
	Integrations    map[string]integrationDoc        `yaml:"integrations"`
	Runtimes        map[string]map[string]runtimeDoc `yaml:"runtimes"`
	Floors          map[string]string                `yaml:"floors"`
	Rules           []R                              `yaml:"rules"`
}

type personDoc struct {
	Issuer  string `yaml:"issuer"`
	Subject string `yaml:"subject"`
}

type integrationDoc struct {
	GateID      string   `yaml:"gate_spiffe_id"`
	TokenSHA256 []string `yaml:"token_sha256"`
}

type runtimeDoc struct {
	Workload      *WorkloadBinding `yaml:"workload"`
	Name          string           `yaml:"name"`
	Type          string           `yaml:"type"`
	CredentialIDs []string         `yaml:"credential_ids"`
	Person        string           `yaml:"person"`
	Enabled       *bool            `yaml:"enabled"`
}

type ruleDoc struct {
	Match            matchDoc   `yaml:"match"`
	Effect           string     `yaml:"effect"`
	Requirements     [][]string `yaml:"requirements"`
	MaxShape         string     `yaml:"max_shape"`
	MaxCeiling       string     `yaml:"max_ceiling"`
	AllowReusable    *bool      `yaml:"allow_reusable"`
	ChannelDecisions bool       `yaml:"channel_decisions"`
	PendingLifetime  string     `yaml:"pending_lifetime"`
	OneTimeLifetime  string     `yaml:"one_time_lifetime"`
	ReusableLifetime string     `yaml:"reusable_lifetime"`
}

type matchDoc struct {
	Integration     oneOrMany `yaml:"integration"`
	Runtime         oneOrMany `yaml:"runtime"`
	RepresentedUser oneOrMany `yaml:"represented_user"`
	Connection      oneOrMany `yaml:"connection"`
	Action          oneOrMany `yaml:"action"`
	Permission      oneOrMany `yaml:"permission"`
}

// oneOrMany is a selector's values: one value, or a list of them.
type oneOrMany []string

// UnmarshalYAML reads a scalar as a list of one.
func (o *oneOrMany) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var v string
		if err := n.Decode(&v); err != nil {
			return err
		}
		*o = oneOrMany{v}
		return nil
	}
	var vs []string
	if err := n.Decode(&vs); err != nil {
		return err
	}
	*o = vs
	return nil
}

var (
	slugRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
	handleRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	idRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	hashRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	actionPatRe = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*(\.\*|(\.[A-Za-z0-9_-]+))$`)
)

// Load reads every *.yaml file in dir, one Tenant per file. A Person whose
// entry names no issuer belongs to deploymentIssuer, the one issuer the
// deployment trusts. The whole Set is rejected if any document is invalid;
// every problem is reported.
func Load(dir, deploymentIssuer string) (*Set, error) {
	return load(dir, deploymentIssuer, false)
}

// LoadDispatch understands both rule grammars. Installing an extended rule
// still requires enrollment under the registration lock in Live.
func LoadDispatch(dir, deploymentIssuer string) (*Set, error) {
	return load(dir, deploymentIssuer, true)
}

func load(dir, deploymentIssuer string, dispatch bool) (*Set, error) {
	files, err := policyFiles(dir)
	if err != nil {
		return nil, err
	}
	var tenants []*Tenant
	var errs []error
	for _, f := range files {
		t, ferrs := loadFile(f, dispatch)
		errs = append(errs, ferrs...)
		if t != nil && len(ferrs) == 0 {
			tenants = append(tenants, t)
		}
	}
	set, rejected := assemble(tenants, deploymentIssuer)
	for _, t := range tenants {
		errs = append(errs, rejected[t.version.Source]...)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return set, nil
}

// policyFiles lists the Policy files in dir, in name order.
func policyFiles(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("policy: no *.yaml files in %s", dir)
	}
	return files, nil
}

// assemble builds a Set from Tenants that are each valid on their own,
// checking what must be unique across the deployment. A Tenant that collides
// with one before it is left out, its problems reported by its source.
func assemble(tenants []*Tenant, deploymentIssuer string) (*Set, map[string][]error) {
	set := &Set{byGate: map[string]*Integration{}, tenants: map[string]*Tenant{}, byHash: map[[sha256.Size]byte]*Integration{}, bySubject: map[subjectKey]personRef{}}
	integrationOwner := map[string]string{}
	verified := map[subjectKey]personRef{}
	rejected := map[string][]error{}
	for _, t := range tenants {
		name := filepath.Base(t.version.Source)
		var errs []error
		if _, dup := set.tenants[t.Slug]; dup {
			errs = append(errs, fmt.Errorf("%s: tenant %q is defined twice", name, t.Slug))
		}
		gates := map[string]bool{}
		for _, id := range sortedKeys(t.integrations) {
			if peer := t.integrations[id].GateID; peer != "" {
				if gates[peer] || set.byGate[peer] != nil {
					errs = append(errs, fmt.Errorf("%s: a Gate must identify one Integration", name))
				}
				gates[peer] = true
			}
			if other, dup := integrationOwner[id]; dup {
				errs = append(errs, fmt.Errorf("%s: integration %q is already defined by tenant %q", name, id, other))
			}
		}
		// Each is checked against earlier Tenants and the Tenant's own
		// entries alike.
		ownSubjects := map[subjectKey]bool{}
		for _, h := range sortedKeys(t.people) {
			p := t.people[h]
			if p.Issuer == "" {
				p.Issuer = deploymentIssuer
				t.people[h] = p
			}
			key := subjectKey{p.Issuer, p.Subject}
			other, dup := t.Slug, ownSubjects[key]
			if ref, ok := set.bySubject[key]; ok {
				other, dup = ref.tenant.Slug, true
			}
			if dup {
				// Subjects stay out of logs and the audit trail.
				errs = append(errs, fmt.Errorf("%s: people.%s: the subject is already a Person in tenant %q", name, h, other))
			}
			ownSubjects[key] = true
		}
		links, ok := t.subjectMappings(verified)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: ambiguous interactive subject mapping", name))
		}
		ownHashes := map[[sha256.Size]byte]string{}
		for _, id := range sortedKeys(t.hashes) {
			for _, h := range t.hashes[id] {
				other, dup := ownHashes[tokenKey(h)]
				if prev, ok := set.byHash[tokenKey(h)]; ok {
					other, dup = prev.ID, true
				}
				if dup {
					errs = append(errs, fmt.Errorf("%s: integration %q reuses a token hash of integration %q", name, id, other))
				}
				ownHashes[tokenKey(h)] = id
			}
		}
		if len(errs) > 0 {
			rejected[t.version.Source] = errs
			continue
		}
		maps.Copy(verified, links)
		set.tenants[t.Slug] = t
		for id := range t.integrations {
			integrationOwner[id] = t.Slug
			if peer := t.integrations[id].GateID; peer != "" {
				set.byGate[peer] = t.integrations[id]
			}
		}
		for h, p := range t.people {
			set.bySubject[subjectKey{p.Issuer, p.Subject}] = personRef{tenant: t, handle: h}
		}
		for id, hashes := range t.hashes {
			for _, h := range hashes {
				set.byHash[tokenKey(h)] = t.integrations[id]
			}
		}
	}
	return set, rejected
}

// quotedValue is a value the YAML decoder quotes in an error, such as
// "cannot unmarshal !!str `alice-s...`". The value may itself hold
// backticks, unescaped, so everything from a line's first backtick to its
// last goes.
var quotedValue = regexp.MustCompile("`.*`")

// withoutValues is a YAML error without the document's values, which may be
// Policy subjects: logs and the audit trail never hold those.
func withoutValues(err error) string {
	return quotedValue.ReplaceAllString(err.Error(), "a value")
}

// tokenKey is a validated token hash as a map key.
func tokenKey(h string) (key [sha256.Size]byte) {
	_, _ = hex.Decode(key[:], []byte(h))
	return key
}

// loadFile reads and validates one Tenant's Policy file.
func loadFile(path string, dispatch bool) (*Tenant, []error) {
	raw, err := os.ReadFile(path) //nolint:gosec // files come from the operator's Policy directory
	if err != nil {
		return nil, []error{fmt.Errorf("%s: %w", filepath.Base(path), err)}
	}
	return parsePolicy(path, raw, dispatch)
}

func parsePolicy(path string, raw []byte, dispatch bool) (*Tenant, []error) {
	if !dispatch {
		return parse(path, raw)
	}
	t, err := compileExact(path, raw)
	if err != nil {
		return nil, []error{fmt.Errorf("%s: %w", filepath.Base(path), err)}
	}
	return t, nil
}

// parse validates one Tenant's Policy document, read from path.
func parse(path string, raw []byte) (*Tenant, []error) {
	t, rules, errs := parseDocument[ruleDoc](path, raw)
	for i, r := range rules {
		parsed, problems := t.parseRule(i, r)
		errs = append(errs, problems...)
		t.rules = append(t.rules, parsed)
	}
	return t, errs
}

// Keep the live rule grammar separate from the offline preview. Both validate
// the same enrollment, registration, Permission floors and document structure.
func parseDocument[R any](path string, raw []byte) (*Tenant, []R, []error) {
	name := filepath.Base(path)
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%s: "+format, append([]any{name}, args...)...)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var doc document[R]
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, []error{fail("%s", withoutValues(err))}
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, nil, []error{fail("a Policy file must hold exactly one YAML document")}
	}

	var errs []error
	if !slugRe.MatchString(doc.Tenant) {
		errs = append(errs, fail("tenant must be a lowercase slug, got %q", doc.Tenant))
	}
	t := &Tenant{
		Slug:         doc.Tenant,
		people:       map[string]Person{},
		admins:       map[string]bool{},
		groups:       map[string][]string{},
		integrations: map[string]*Integration{},
		runtimes:     map[string]map[string]*Runtime{},
		hashes:       map[string][]string{},
		version:      Version{Hash: hashOf(raw), Source: path, Document: string(raw)},
	}

	if !t.configureDelegation(doc.Delegation) {
		errs = append(errs, fail("delegation: require 1 <= standing_days <= max_standing_days <= 90 and 1 <= review_days <= 90"))
	}
	for _, h := range sortedKeys(doc.People) {
		p := doc.People[h]
		if !handleRe.MatchString(h) {
			errs = append(errs, fail("people: invalid handle %q", h))
		}
		if p.Subject == "" {
			errs = append(errs, fail("people.%s: subject is required", h))
		}
		t.people[h] = Person{Handle: h, Issuer: p.Issuer, Subject: p.Subject}
	}
	switch doc.RoleSource {
	case "", "policy":
	case "oidc":
		t.OIDCRoles = true
		if len(doc.Admins) > 0 {
			errs = append(errs, fail("role_source oidc does not allow static admins"))
		}
		if _, ok := doc.Groups["reviewers"]; ok {
			errs = append(errs, fail("role_source oidc reserves group:reviewers"))
		}
		// Admission checks whether a requirement could be met even when the
		// reviewer is offline. Eligibility and pending votes require a fresh role.
		t.groups["reviewers"] = sortedKeys(t.people)
	default:
		errs = append(errs, fail("role_source must be policy or oidc"))
	}
	for _, h := range doc.Admins {
		if _, ok := t.people[h]; !ok {
			errs = append(errs, fail("admins: unknown handle %q", h))
		}
		t.admins[h] = true
	}

	for _, g := range sortedKeys(doc.Groups) {
		if !handleRe.MatchString(g) {
			errs = append(errs, fail("groups: invalid group name %q", g))
		}
		for _, h := range doc.Groups[g] {
			if _, ok := t.people[h]; !ok {
				errs = append(errs, fail("groups.%s: unknown handle %q", g, h))
			}
		}
		t.groups[g] = slices.Clone(doc.Groups[g])
	}

	for _, id := range sortedKeys(doc.Integrations) {
		integ := doc.Integrations[id]
		if !slugRe.MatchString(id) {
			errs = append(errs, fail("integrations: invalid id %q", id))
		}
		if integ.GateID != "" {
			if !exactID(integ.GateID) || len(integ.TokenSHA256) != 0 {
				errs = append(errs, fail("integrations.%s: require an exact Gate SPIFFE ID without tokens", id))
			}
			rules := doc
			rules.People = nil
			rawRules, _ := json.Marshal(rules)
			t.protectedRules = hashOf(rawRules)
		} else if n := len(integ.TokenSHA256); n < 1 || n > 2 {
			errs = append(errs, fail("integrations.%s: token_sha256 must list one or two hashes", id))
		}
		for _, h := range integ.TokenSHA256 {
			if !hashRe.MatchString(h) {
				errs = append(errs, fail("integrations.%s: token_sha256 entries must be 64 lowercase hex characters", id))
			}
		}
		t.integrations[id] = &Integration{ID: id, Tenant: t, GateID: integ.GateID}
		t.hashes[id] = integ.TokenSHA256
	}

	t.RuntimeRevision = doc.RuntimeRevision
	if t.RuntimeRevision < 1 {
		errs = append(errs, fail("runtime_revision must be positive"))
	}
	credentials := map[string]bool{}
	origins := map[string]bool{}
	gateways := map[string]bool{}
	for _, integ := range sortedKeys(doc.Runtimes) {
		if _, ok := t.integrations[integ]; !ok {
			errs = append(errs, fail("runtimes: unknown integration %q", integ))
			continue
		}
		gatewayRoutes := map[string]bool{}
		t.runtimes[integ] = map[string]*Runtime{}
		for _, id := range sortedKeys(doc.Runtimes[integ]) {
			r := doc.Runtimes[integ][id]
			validType := r.Type == "personal" && r.Person != "" || r.Type == "automation" && r.Person == ""
			if !validType {
				errs = append(errs, fail("runtimes.%s.%s: require type personal with a person or automation without one", integ, id))
			}
			if gate := doc.Integrations[integ].GateID; gate != "" {
				if r.Workload == nil || !r.Workload.valid(gate) || r.Workload.Interactive != nil && r.Person == "" || len(r.CredentialIDs) > 0 || origins[r.Workload.Origin] {
					errs = append(errs, fail("runtimes.%s.%s: require one distinct workload binding without credentials", integ, id))
				} else {
					b := r.Workload
					origins[b.Origin] = true
					if b.Gateway != "" {
						gateways[b.Gateway] = true
						if gatewayRoutes[b.GatewayRoute] {
							errs = append(errs, fail("runtimes.%s: require distinct gateway routes", integ))
						}
						gatewayRoutes[b.GatewayRoute] = true
					}
					if gateways[b.Origin] || origins[b.Gateway] {
						errs = append(errs, fail("runtimes.%s: a gateway cannot be an originating Runtime", integ))
					}
				}
			} else if r.Workload != nil || len(r.CredentialIDs) < 1 || len(r.CredentialIDs) > 2 {
				errs = append(errs, fail("runtimes.%s.%s: specify one or two credential_ids", integ, id))
			}
			for _, c := range r.CredentialIDs {
				if !hashRe.MatchString(c) || credentials[c] {
					errs = append(errs, fail("runtimes.%s.%s: invalid or duplicate credential ID", integ, id))
				}
				credentials[c] = true
			}
			if !idRe.MatchString(id) {
				errs = append(errs, fail("runtimes.%s: invalid runtime id %q", integ, id))
			}
			if r.Person != "" {
				if _, ok := t.people[r.Person]; !ok {
					errs = append(errs, fail("runtimes.%s.%s: unknown person %q", integ, id, r.Person))
				}
			}
			enabled := r.Enabled == nil || *r.Enabled
			t.runtimes[integ][id] = &Runtime{Workload: r.Workload, Name: r.Name, CredentialIDs: r.CredentialIDs, ID: id, Integration: integ, Person: r.Person, Enabled: enabled}
		}
	}

	for _, pat := range sortedKeys(doc.Floors) {
		level := Permission(doc.Floors[pat])
		if !level.known() {
			errs = append(errs, fail("floors.%s: invalid Permission %q (read, write or destructive)", pat, doc.Floors[pat]))
		}
		f := floor{level: level}
		if id, ok := strings.CutPrefix(pat, floorIntegration); ok {
			if _, known := t.integrations[id]; !known {
				errs = append(errs, fail("floors: unknown integration %q", id))
			}
			f.integration = id
		} else {
			if !actionPatRe.MatchString(pat) {
				errs = append(errs, fail("floors: invalid action pattern %q", pat))
			}
			f.action = pat
		}
		t.floors = append(t.floors, f)
	}

	return t, doc.Rules, errs
}

func (t *Tenant) parseRule(i int, r ruleDoc) (rule, []error) {
	name := filepath.Base(t.version.Source)
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%s: "+format, append([]any{name}, args...)...)
	}
	var errs []error
	m, merrs := t.parseMatch(r.Match)
	for _, err := range merrs {
		errs = append(errs, fail("rules[%d].match.%v", i, err))
	}
	switch r.Effect {
	case "", "allow":
	case "deny":
		settings := r
		settings.Match, settings.Effect = matchDoc{}, ""
		if !reflect.DeepEqual(settings, ruleDoc{}) {
			errs = append(errs, fail("rules[%d]: a deny rule takes only match", i))
		}
		return rule{match: m, deny: true}, errs
	default:
		errs = append(errs, fail("rules[%d].effect: invalid effect %q (allow or deny)", i, r.Effect))
	}
	if len(r.Requirements) == 0 {
		errs = append(errs, fail("rules[%d]: requirements are required; every Grant needs a human Decision", i))
	}
	var reqs []Requirement
	for j, req := range r.Requirements {
		if len(req) == 0 {
			errs = append(errs, fail("rules[%d].requirements[%d]: must name at least one eligible Reviewer", i, j))
		}
		var parsed Requirement
		for _, written := range req {
			e := parseEntry(written)
			if err := t.checkEntry(e); err != nil {
				errs = append(errs, fail("rules[%d].requirements[%d]: %v", i, j, err))
			}
			parsed = append(parsed, e)
		}
		reqs = append(reqs, parsed)
	}
	l := limits{
		maxShape: Shape(r.MaxShape), maxCeiling: Permission(r.MaxCeiling), allowReusable: r.AllowReusable,
		channelDecisions: r.ChannelDecisions,
	}
	if r.MaxShape != "" && l.maxShape.Rank() < 0 {
		errs = append(errs, fail("rules[%d].max_shape: invalid shape %q (exact, named or lease)", i, r.MaxShape))
	}
	if r.MaxCeiling != "" && !l.maxCeiling.known() {
		errs = append(errs, fail("rules[%d].max_ceiling: invalid Permission %q (read, write or destructive)", i, r.MaxCeiling))
	}
	for _, lt := range []struct {
		key, value string
		max        time.Duration
		into       *time.Duration
	}{
		{"pending_lifetime", r.PendingLifetime, MaxPendingLifetime, &l.pending},
		{"one_time_lifetime", r.OneTimeLifetime, MaxOneTimeLifetime, &l.oneTime},
		{"reusable_lifetime", r.ReusableLifetime, MaxReusableLifetime, &l.reusable},
	} {
		if lt.value == "" {
			continue
		}
		d, err := parseLifetime(lt.value)
		switch {
		case err != nil:
			errs = append(errs, fail("rules[%d].%s: %v", i, lt.key, err))
		case d > lt.max:
			errs = append(errs, fail("rules[%d].%s: %s is above the hard maximum of %s", i, lt.key, lt.value, formatLifetime(lt.max)))
		}
		*lt.into = d
	}
	return rule{match: m, requirements: reqs, limits: l}, errs
}

// checkEntry validates one Review Requirement entry: a handle must name a
// Person of the Tenant, and a group one of its groups.
func (t *Tenant) checkEntry(e entry) error {
	switch e.kind {
	case groupEntry:
		if _, known := t.groups[e.name]; !known {
			return fmt.Errorf("unknown group %q", e.name)
		}
	case handleEntry:
		if _, known := t.people[e.name]; !known {
			return fmt.Errorf("unknown handle %q (an entry is %s, a handle or %s<name>)", e.name, RepresentedUser, groupPrefix)
		}
	}
	return nil
}

// parseMatch validates a rule's match against the Tenant's own Integrations,
// Runtimes and Persons. Connection ids are the Integration's own and are
// taken as written.
func (t *Tenant) parseMatch(d matchDoc) (selectors, []error) {
	var errs []error
	// check validates each value; problem describes a bad one, with %q for it.
	check := func(key string, values []string, ok func(string) bool, problem string) []string {
		if values != nil && len(values) == 0 {
			errs = append(errs, fmt.Errorf("%s: an empty list matches nothing", key))
		}
		for _, v := range values {
			if !ok(v) {
				errs = append(errs, fmt.Errorf("%s: "+problem, key, v))
			}
		}
		return values
	}
	knownRuntime := func(v string) bool {
		for _, rts := range t.runtimes {
			if _, ok := rts[v]; ok {
				return true
			}
		}
		return false
	}
	m := selectors{
		integration:     check("integration", d.Integration, func(v string) bool { _, ok := t.integrations[v]; return ok }, "unknown integration %q"),
		runtime:         check("runtime", d.Runtime, knownRuntime, "unknown runtime %q"),
		representedUser: check("represented_user", d.RepresentedUser, func(v string) bool { _, ok := t.people[v]; return ok }, "unknown person %q"),
		connection:      check("connection", d.Connection, func(v string) bool { return v != "" }, "invalid connection %q"),
		action:          check("action", d.Action, actionPatRe.MatchString, "invalid pattern %q"),
	}
	for _, v := range check("permission", d.Permission, func(v string) bool { return Permission(v).known() }, "invalid Permission %q (read, write or destructive)") {
		m.permission = append(m.permission, Permission(v))
	}
	return m, errs
}

// parseLifetime reads a positive lifetime in whole seconds: a Go duration
// such as "90m", or a whole number of days such as "7d".
func parseLifetime(s string) (time.Duration, error) {
	const day = 24 * time.Hour
	var d time.Duration
	var err error
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n int64
		n, err = strconv.ParseInt(days, 10, 64)
		if n < 1 || n > math.MaxInt64/int64(day) {
			err = errors.New("days out of range") // checked before it could overflow
		}
		d = time.Duration(n) * day
	} else {
		d, err = time.ParseDuration(s)
	}
	if err != nil || d <= 0 || d%time.Second != 0 {
		return 0, fmt.Errorf("invalid lifetime %q (a positive duration in whole seconds, such as 15m, 4h or 7d)", s)
	}
	return d, nil
}

// formatLifetime writes a hard maximum as Policy authors would: whole days
// beyond one day, hours otherwise.
func formatLifetime(d time.Duration) string {
	const day = 24 * time.Hour
	if d > day && d%day == 0 {
		return fmt.Sprintf("%dd", d/day)
	}
	return fmt.Sprintf("%dh", d/time.Hour)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Len is the number of Tenants.
func (s *Set) Len() int { return len(s.tenants) }

// Tenant returns the Tenant with the slug.
func (s *Set) Tenant(slug string) (*Tenant, bool) {
	t, ok := s.tenants[slug]
	return t, ok
}

// People returns the handles of the Tenant's People, sorted.
func (t *Tenant) People() []string { return slices.Sorted(maps.Keys(t.people)) }

// RuntimeIDs returns the ids of the Tenant's Runtimes, sorted, each once.
func (t *Tenant) RuntimeIDs() []string {
	var ids []string
	for _, rts := range t.runtimes {
		for id := range rts {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
