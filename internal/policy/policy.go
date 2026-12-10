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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Set is every Tenant's Policy, as loaded together from one directory.
type Set struct {
	tenants map[string]*Tenant
	byHash  map[[sha256.Size]byte]*Integration
}

// Tenant is one Tenant's Policy.
type Tenant struct {
	Slug         string
	people       map[string]Person
	admins       []string
	integrations map[string]*Integration
	runtimes     map[string]map[string]*Runtime
	rules        []rule
	hashes       map[string][]string // integration id -> token hashes
}

// Person is a human known to the Tenant, named in Policy by a handle.
type Person struct {
	Handle  string
	Issuer  string // empty means the deployment's issuer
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

// Requirement is one Review Requirement: a set of eligible Persons, of which
// any one may approve.
type Requirement []string

// RepresentedUser names the Represented User in a Review Requirement.
const RepresentedUser = "represented_user"

type rule struct {
	action       string // exact id, or "<service>.*"; empty matches any action
	requirements []Requirement
}

// Evaluation is the combined result of every rule matching an Invocation.
type Evaluation struct {
	Requirements []Requirement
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

// Tenant returns a Tenant by slug.
func (s *Set) Tenant(slug string) (*Tenant, bool) {
	t, ok := s.tenants[slug]
	return t, ok
}

// Runtime returns a Runtime registered to the given Integration.
func (t *Tenant) Runtime(integration, id string) (*Runtime, bool) {
	r, ok := t.runtimes[integration][id]
	return r, ok
}

// Evaluate combines every rule that matches the action. It reports false when
// no rule matches, which means the Invocation is denied.
func (t *Tenant) Evaluate(action string) (Evaluation, bool) {
	var ev Evaluation
	matched := false
	for _, r := range t.rules {
		if !actionMatches(r.action, action) {
			continue
		}
		matched = true
		ev.Requirements = append(ev.Requirements, r.requirements...)
	}
	return ev, matched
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
	Match        matchDoc   `yaml:"match"`
	Requirements [][]string `yaml:"requirements"`
}

type matchDoc struct {
	Action string `yaml:"action"`
}

var (
	slugRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
	handleRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	idRe        = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._:-]{0,254})$`)
	hashRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	actionPatRe = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*(\.\*|(\.[A-Za-z0-9_-]+))$`)
)

// Load reads every *.yaml file in dir, one Tenant per file. The whole Set is
// rejected if any document is invalid; every problem is reported.
func Load(dir string) (*Set, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("policy: no *.yaml files in %s", dir)
	}
	set := &Set{tenants: map[string]*Tenant{}, byHash: map[[sha256.Size]byte]*Integration{}}
	integrationOwner := map[string]string{}
	var errs []error
	for _, f := range files {
		t, ferrs := loadFile(f)
		if len(ferrs) > 0 {
			errs = append(errs, ferrs...)
			continue
		}
		name := filepath.Base(f)
		if _, dup := set.tenants[t.Slug]; dup {
			errs = append(errs, fmt.Errorf("%s: tenant %q is defined twice", name, t.Slug))
			continue
		}
		set.tenants[t.Slug] = t
		for id := range t.integrations {
			if other, dup := integrationOwner[id]; dup {
				errs = append(errs, fmt.Errorf("%s: integration %q is already defined by tenant %q", name, id, other))
				continue
			}
			integrationOwner[id] = t.Slug
		}
		for id, hashes := range t.hashes {
			for _, h := range hashes {
				var key [sha256.Size]byte
				_, _ = hex.Decode(key[:], []byte(h))
				if prev, dup := set.byHash[key]; dup {
					errs = append(errs, fmt.Errorf("%s: integration %q reuses a token hash of integration %q", name, id, prev.ID))
					continue
				}
				set.byHash[key] = t.integrations[id]
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return set, nil
}

func loadFile(path string) (*Tenant, []error) {
	name := filepath.Base(path)
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%s: "+format, append([]any{name}, args...)...)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // files come from the operator's Policy directory
	if err != nil {
		return nil, []error{fail("%v", err)}
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var doc document
	if err := dec.Decode(&doc); err != nil {
		return nil, []error{fail("%v", err)}
	}

	var errs []error
	if !slugRe.MatchString(doc.Tenant) {
		errs = append(errs, fail("tenant must be a lowercase slug, got %q", doc.Tenant))
	}
	t := &Tenant{
		Slug:         doc.Tenant,
		people:       map[string]Person{},
		integrations: map[string]*Integration{},
		runtimes:     map[string]map[string]*Runtime{},
		hashes:       map[string][]string{},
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
	}
	t.admins = slices.Clone(doc.Admins)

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
		t.rules = append(t.rules, rule{action: r.Match.Action, requirements: reqs})
	}
	return t, errs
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
