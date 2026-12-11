// Package policy loads and evaluates each Tenant's Policy: the declarative
// document that defines its Persons, admins, Integrations and Runtimes, and
// which Scopes may be requested and who reviews them (ADR-0002, ADR-0003).
//
// The walking skeleton supports allow rules selected by action pattern, each
// with Review Requirements built from represented_user. Every matching rule
// applies; an Invocation that matches no rule is denied.
package policy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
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
	Slug         string
	people       map[string]Person
	admins       map[string]bool
	integrations map[string]*Integration
	runtimes     map[string]map[string]*Runtime
	rules        []rule
	floors       []floor
	hashes       map[string][]string // integration id -> token hashes
	version      Version
}

// Person is a human known to the Tenant, named in Policy by a handle.
type Person struct {
	Handle  string
	Issuer  string // the deployment's issuer unless Policy names another
	Subject string
}

// Integration is an authenticated service client of one Tenant.
type Integration struct {
	ID     string
	Tenant *Tenant
}

// Runtime is one agent backend identity within an Integration.
type Runtime struct {
	ID          string
	Integration string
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

// Requirement is one Review Requirement: a set of eligible Persons, of which
// any one may approve.
type Requirement []string

// RepresentedUser names the Represented User in a Review Requirement.
const RepresentedUser = "represented_user"

type rule struct {
	action       string // exact id, or "<service>.*"; empty matches any action
	requirements []Requirement
	limits       limits
}

// limits are the Grant settings one rule sets. A zero value, or a nil
// allowReusable, is a setting the rule leaves to other rules or the default.
type limits struct {
	maxShape                   Shape
	maxCeiling                 Permission
	allowReusable              *bool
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
	MaxCeiling       Permission
	AllowReusable    bool
	PendingLifetime  time.Duration
	OneTimeLifetime  time.Duration
	ReusableLifetime time.Duration
}

// Evaluation is the combined result of every rule matching an Invocation.
type Evaluation struct {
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

// Eligible reports whether the Person may review a request for the action
// raised on behalf of representedUser (empty when the Runtime acts for no
// one), under the current Policy.
func (t *Tenant) Eligible(action, representedUser, handle string) bool {
	ev, ok := t.Evaluate(action)
	if !ok {
		return false
	}
	for _, req := range ev.Requirements {
		if req.satisfiedBy(representedUser, handle) {
			return true
		}
	}
	return false
}

// Unmet counts the Review Requirements for the action that none of the
// Reviewers who approved meets under the current Policy, so an approval
// counts only while its Reviewer is still eligible. An action no rule matches has nothing left
// to meet and can't be approved: it reports -1.
func (t *Tenant) Unmet(action, representedUser string, approved []string) int {
	ev, ok := t.Evaluate(action)
	if !ok {
		return -1
	}
	unmet := 0
	for _, req := range ev.Requirements {
		if !slices.ContainsFunc(approved, func(h string) bool { return req.satisfiedBy(representedUser, h) }) {
			unmet++
		}
	}
	return unmet
}

// satisfiedBy reports whether the Person may meet the requirement for a
// request raised on behalf of representedUser.
func (r Requirement) satisfiedBy(representedUser, handle string) bool {
	for _, entry := range r {
		if entry == RepresentedUser && isRepresentedUser(representedUser, handle) {
			return true
		}
	}
	return false
}

// CanSee reports whether the Person may see a request: as its Represented
// User, as an eligible Reviewer, or as a Tenant admin.
func (t *Tenant) CanSee(action, representedUser, handle string) bool {
	return isRepresentedUser(representedUser, handle) ||
		t.Eligible(action, representedUser, handle) || t.IsAdmin(handle)
}

func isRepresentedUser(representedUser, handle string) bool {
	return representedUser != "" && representedUser == handle
}

// Runtime returns a Runtime registered to the given Integration.
func (t *Tenant) Runtime(integration, id string) (*Runtime, bool) {
	r, ok := t.runtimes[integration][id]
	return r, ok
}

// Evaluate combines every rule that matches the action. It reports false when
// no rule matches, which means the Invocation is denied. For each setting the
// most restrictive value any matching rule sets wins; a setting no matching
// rule sets is the widest shape and ceiling, reusable allowed, or the
// built-in default lifetime.
func (t *Tenant) Evaluate(action string) (Evaluation, bool) {
	var ev Evaluation
	b := Bound{AllowReusable: true}
	matched := false
	for _, r := range t.rules {
		if !actionMatches(r.action, action) {
			continue
		}
		matched = true
		ev.Requirements = append(ev.Requirements, r.requirements...)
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
		b.PendingLifetime = shortest(b.PendingLifetime, l.pending)
		b.OneTimeLifetime = shortest(b.OneTimeLifetime, l.oneTime)
		b.ReusableLifetime = shortest(b.ReusableLifetime, l.reusable)
	}
	b.MaxShape = cmp.Or(b.MaxShape, ShapeLease)
	b.MaxCeiling = cmp.Or(b.MaxCeiling, Destructive)
	b.PendingLifetime = cmp.Or(b.PendingLifetime, DefaultPendingLifetime)
	b.OneTimeLifetime = cmp.Or(b.OneTimeLifetime, DefaultOneTimeLifetime)
	b.ReusableLifetime = cmp.Or(b.ReusableLifetime, DefaultReusableLifetime)
	ev.Bound = b
	return ev, matched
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
type document struct {
	Tenant       string                           `yaml:"tenant"`
	People       map[string]personDoc             `yaml:"people"`
	Admins       []string                         `yaml:"admins"`
	Integrations map[string]integrationDoc        `yaml:"integrations"`
	Runtimes     map[string]map[string]runtimeDoc `yaml:"runtimes"`
	Floors       map[string]string                `yaml:"floors"`
	Rules        []ruleDoc                        `yaml:"rules"`
}

type personDoc struct {
	Issuer  string `yaml:"issuer"`
	Subject string `yaml:"subject"`
}

type integrationDoc struct {
	TokenSHA256 []string `yaml:"token_sha256"`
}

type runtimeDoc struct {
	Person  string `yaml:"person"`
	Enabled *bool  `yaml:"enabled"`
}

type ruleDoc struct {
	Match            matchDoc   `yaml:"match"`
	Requirements     [][]string `yaml:"requirements"`
	MaxShape         string     `yaml:"max_shape"`
	MaxCeiling       string     `yaml:"max_ceiling"`
	AllowReusable    *bool      `yaml:"allow_reusable"`
	PendingLifetime  string     `yaml:"pending_lifetime"`
	OneTimeLifetime  string     `yaml:"one_time_lifetime"`
	ReusableLifetime string     `yaml:"reusable_lifetime"`
}

type matchDoc struct {
	Action string `yaml:"action"`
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
	files, err := policyFiles(dir)
	if err != nil {
		return nil, err
	}
	var tenants []*Tenant
	var errs []error
	for _, f := range files {
		t, ferrs := loadFile(f)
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
	set := &Set{tenants: map[string]*Tenant{}, byHash: map[[sha256.Size]byte]*Integration{}, bySubject: map[subjectKey]personRef{}}
	integrationOwner := map[string]string{}
	rejected := map[string][]error{}
	for _, t := range tenants {
		name := filepath.Base(t.version.Source)
		var errs []error
		if _, dup := set.tenants[t.Slug]; dup {
			errs = append(errs, fmt.Errorf("%s: tenant %q is defined twice", name, t.Slug))
		}
		for _, id := range sortedKeys(t.integrations) {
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
		set.tenants[t.Slug] = t
		for id := range t.integrations {
			integrationOwner[id] = t.Slug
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
func loadFile(path string) (*Tenant, []error) {
	raw, err := os.ReadFile(path) //nolint:gosec // files come from the operator's Policy directory
	if err != nil {
		return nil, []error{fmt.Errorf("%s: %w", filepath.Base(path), err)}
	}
	return parse(path, raw)
}

// parse validates one Tenant's Policy document, read from path.
func parse(path string, raw []byte) (*Tenant, []error) {
	name := filepath.Base(path)
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%s: "+format, append([]any{name}, args...)...)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var doc document
	if err := dec.Decode(&doc); err != nil {
		return nil, []error{fail("%s", withoutValues(err))}
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, []error{fail("a Policy file must hold exactly one YAML document")}
	}

	var errs []error
	if !slugRe.MatchString(doc.Tenant) {
		errs = append(errs, fail("tenant must be a lowercase slug, got %q", doc.Tenant))
	}
	t := &Tenant{
		Slug:         doc.Tenant,
		people:       map[string]Person{},
		admins:       map[string]bool{},
		integrations: map[string]*Integration{},
		runtimes:     map[string]map[string]*Runtime{},
		hashes:       map[string][]string{},
		version:      Version{Hash: hashOf(raw), Source: path, Document: string(raw)},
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
	for _, h := range doc.Admins {
		if _, ok := t.people[h]; !ok {
			errs = append(errs, fail("admins: unknown handle %q", h))
		}
		t.admins[h] = true
	}

	for _, id := range sortedKeys(doc.Integrations) {
		integ := doc.Integrations[id]
		if !slugRe.MatchString(id) {
			errs = append(errs, fail("integrations: invalid id %q", id))
		}
		if n := len(integ.TokenSHA256); n < 1 || n > 2 {
			errs = append(errs, fail("integrations.%s: token_sha256 must list one or two hashes", id))
		}
		for _, h := range integ.TokenSHA256 {
			if !hashRe.MatchString(h) {
				errs = append(errs, fail("integrations.%s: token_sha256 entries must be 64 lowercase hex characters", id))
			}
		}
		t.integrations[id] = &Integration{ID: id, Tenant: t}
		t.hashes[id] = integ.TokenSHA256
	}

	for _, integ := range sortedKeys(doc.Runtimes) {
		if _, ok := t.integrations[integ]; !ok {
			errs = append(errs, fail("runtimes: unknown integration %q", integ))
			continue
		}
		t.runtimes[integ] = map[string]*Runtime{}
		for _, id := range sortedKeys(doc.Runtimes[integ]) {
			r := doc.Runtimes[integ][id]
			if !idRe.MatchString(id) {
				errs = append(errs, fail("runtimes.%s: invalid runtime id %q", integ, id))
			}
			if r.Person != "" {
				if _, ok := t.people[r.Person]; !ok {
					errs = append(errs, fail("runtimes.%s.%s: unknown person %q", integ, id, r.Person))
				}
			}
			enabled := r.Enabled == nil || *r.Enabled
			t.runtimes[integ][id] = &Runtime{ID: id, Integration: integ, Person: r.Person, Enabled: enabled}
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

	for i, r := range doc.Rules {
		if r.Match.Action != "" && !actionPatRe.MatchString(r.Match.Action) {
			errs = append(errs, fail("rules[%d].match.action: invalid pattern %q", i, r.Match.Action))
		}
		if len(r.Requirements) == 0 {
			errs = append(errs, fail("rules[%d]: requirements are required; every Grant needs a human Decision", i))
		}
		var reqs []Requirement
		for j, req := range r.Requirements {
			if len(req) == 0 {
				errs = append(errs, fail("rules[%d].requirements[%d]: must name at least one eligible Reviewer", i, j))
			}
			for _, entry := range req {
				if entry != RepresentedUser {
					errs = append(errs, fail("rules[%d].requirements[%d]: unsupported entry %q (supported: %s)", i, j, entry, RepresentedUser))
				}
			}
			reqs = append(reqs, Requirement(slices.Clone(req)))
		}
		l := limits{maxShape: Shape(r.MaxShape), maxCeiling: Permission(r.MaxCeiling), allowReusable: r.AllowReusable}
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
		t.rules = append(t.rules, rule{action: r.Match.Action, requirements: reqs, limits: l})
	}
	return t, errs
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
