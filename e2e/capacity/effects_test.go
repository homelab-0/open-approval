//go:build capacity

package capacity

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/callinput"
	"github.com/homelab-0/open-approval/internal/protected"
)

type record struct {
	ID, Tenant, Integration, Digest, Permission, Outcome, Source string

	Runtime    string     `json:"runtime_id"`
	Action     string     `json:"action_id"`
	Grant      string     `json:"grant_id"`
	Person     string     `json:"represented_user"`
	Consent    string     `json:"direct_consent_id"`
	Connection string     `json:"connection_id"`
	Account    string     `json:"account_id"`
	Key        string     `json:"operation_key_hash"`
	Rules      []string   `json:"policy_rule_ids"`
	Dispatched *time.Time `json:"dispatched_at"`
	Admitted   time.Time
}

type evidence struct {
	records  []record
	events   []audit.Event
	attempts []observation
}

type timing struct{ authorization, dispatch, complete time.Duration }

func (l *lab) evidence(t *testing.T) evidence {
	t.Helper()
	e := evidence{attempts: l.provider.snapshot()}
	// Read both schemas without altering the v0.3.1 source or its database.
	rows, err := l.db.Query(t.Context(), `SELECT to_jsonb(a),
 coalesce(g.connection_id,''),coalesce(g.account_id,''),coalesce(g.represented_user,'')
 FROM authorizations a LEFT JOIN grants g ON g.id=a.grant_id`)
	check(t, err)
	defer rows.Close()
	for rows.Next() {
		var r record
		var connection, account, person string
		check(t, rows.Scan(&r, &connection, &account, &person))
		if baseline {
			r.Source, r.Connection, r.Account, r.Person = "grant", connection, account, person
		}
		if v, ok := l.admitted.Load(r.ID); ok {
			r.Admitted = v.(time.Time)
		}
		e.records = append(e.records, r)
	}
	check(t, rows.Err())
	rows, err = l.db.Query(t.Context(), `SELECT event FROM audit_events WHERE type IN ('authorization.allowed','dispatch.claimed','outcome.reported')`)
	check(t, err)
	defer rows.Close()
	for rows.Next() {
		var ev audit.Event
		check(t, rows.Scan(&ev))
		e.events = append(e.events, ev)
	}
	check(t, rows.Err())
	return e
}

func (c call) digest() (string, error) {
	return callinput.Digest(gen.Invocation{
		RuntimeId:  c.actor,
		Connection: gen.Connection{Id: "crm", Label: "crm", Account: gen.Account{Id: "sample"}},
		Action:     gen.Action{Id: "crm." + c.tool},
	}, json.RawMessage(c.args()))
}

func (c call) matches(r record) bool {
	tenant, person := "example", ""
	if c.actor == "remote" {
		tenant = "second"
	}
	if c.actor == "sam" || c.actor == "pat" {
		person = c.actor
	}
	if r.Tenant != tenant || r.Integration != c.integration() || r.Runtime != c.actor || r.Person != person ||
		r.Action != "crm."+c.tool || r.Permission != levels[c.tool] || r.Connection != "crm" || r.Account != "sample" {
		return false
	}
	if (c.tool == "edit" && r.Outcome != "executed") || (c.tool != "edit" && r.Outcome != "") {
		return false
	}
	if !baseline && (r.Dispatched == nil || r.Key != protected.Hash(c.key)) {
		return false
	}
	if baseline || c.tool != "edit" && c.tool != "lookup" {
		return r.Source == "grant" && uuid.Validate(r.Grant) == nil && r.Consent == ""
	}
	return r.Source == "policy" && r.Grant == "" && len(r.Rules) == 1 && r.Rules[0] == c.actor+"-"+c.tool &&
		(person != "" && uuid.Validate(r.Consent) == nil || person == "" && r.Consent == "")
}

func (r record) matches(ev audit.Event) bool {
	grant := ""
	if ev.GrantID != nil {
		grant = ev.GrantID.String()
	}
	scope := audit.Scope{Connection: r.Connection, Account: r.Account, Action: r.Action, Permission: r.Permission}
	return ev.Tenant == r.Tenant && ev.Integration == r.Integration && ev.Requester == r.Runtime &&
		ev.RepresentedUser == r.Person && grant == r.Grant && ev.Scope != nil && *ev.Scope == scope &&
		ev.Digest != nil && ev.Digest.Version == 1 && ev.Digest.Value == r.Digest &&
		(baseline && ev.Data["source"] == "" || ev.Data["source"] == r.Source) &&
		(ev.Type != audit.OutcomeReported || ev.Data["outcome"] == "executed") &&
		(ev.Type != audit.AuthorizationAllowed || r.Source != "policy" || ev.Data["rule_ids"] == r.Rules[0] && ev.Data["direct_consent_id"] == r.Consent)
}

// Start with the submitted invocations. Only the independent provider knows
// which marker arrived. Neither counts nor a gate's HTTP 200 prove delivery.
func (e evidence) verify(samples []sample) (map[string]timing, error) {
	actual := map[string]observation{}
	for _, a := range e.attempts {
		if _, ok := actual[a.marker]; ok || !a.accepted {
			return nil, fmt.Errorf("duplicate or rejected provider attempt")
		}
		actual[a.marker] = a
	}
	byDigest := map[string]record{}
	seen := map[string]bool{}
	for _, r := range e.records {
		if _, ok := byDigest[r.Digest]; ok || seen[r.ID] {
			return nil, fmt.Errorf("duplicate authorization")
		}
		byDigest[r.Digest] = r
		seen[r.ID] = true
	}
	type key struct {
		id   string
		kind audit.EventType
	}
	events := map[key]audit.Event{}
	for _, ev := range e.events {
		if ev.AuthorizationID == nil {
			return nil, fmt.Errorf("event without authorization")
		}
		k := key{ev.AuthorizationID.String(), ev.Type}
		if _, ok := events[k]; ok {
			return nil, fmt.Errorf("duplicate %s", ev.Type)
		}
		events[k] = ev
	}
	times := map[string]timing{}
	for _, s := range samples {
		if s.result != "ok" {
			return nil, fmt.Errorf("call failed: %s", s.result)
		}
		digest, err := s.digest()
		if err != nil {
			return nil, err
		}
		r, ok := byDigest[digest]
		if !ok || !s.matches(r) {
			return nil, fmt.Errorf("missing or mismatched authorization (%s %s, present=%t)", s.actor, s.tool, ok)
		}
		delete(byDigest, digest)
		route := "/credential"
		if s.integration() == "tools" {
			route = "/protected"
		}
		a, ok := actual[s.marker]
		if !ok || a.route != route || a.tool != s.tool {
			return nil, fmt.Errorf("missing or mismatched provider effect")
		}
		delete(actual, s.marker)
		if r.Admitted.Before(s.start) || a.at.Before(r.Admitted) || s.end.Before(a.at) {
			return nil, fmt.Errorf("invalid dispatch timing")
		}
		times[s.marker] = timing{r.Admitted.Sub(s.start), a.at.Sub(s.start), s.end.Sub(s.start)}
		kinds := []audit.EventType{audit.AuthorizationAllowed}
		if !baseline {
			kinds = append(kinds, "dispatch.claimed")
		}
		if s.tool == "edit" {
			kinds = append(kinds, audit.OutcomeReported)
		}
		for _, kind := range kinds {
			k := key{r.ID, kind}
			ev, ok := events[k]
			if !ok || !r.matches(ev) {
				return nil, fmt.Errorf("missing or mismatched %s (%s %s)", kind, s.actor, s.tool)
			}
			delete(events, k)
		}
	}
	if len(actual)+len(byDigest)+len(events) != 0 {
		return nil, fmt.Errorf("unexplained provider, database or audit record")
	}
	return times, nil
}

// Only compare counts between quiescent steps. The audit chain is a
// separate witness for each column except the provider's attempt count.
type effects struct{ Requests, Decisions, Issued, Consumed, Policy, Grant, Attempts int }

func (l *lab) counts(t *testing.T) effects {
	t.Helper()
	var v, w effects
	check(t, l.owner.QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM approval_requests),(SELECT count(*) FROM decisions),
 (SELECT count(*) FROM grants),(SELECT count(*) FROM grants WHERE consumed_at IS NOT NULL),
 (SELECT count(*) FROM authorizations a WHERE to_jsonb(a)->>'source'='policy'),
 (SELECT count(*) FROM authorizations a WHERE coalesce(to_jsonb(a)->>'source','grant')='grant'),
 count(*) FILTER(WHERE type='approval_request.created'), count(*) FILTER(WHERE type='decision.recorded'),
 count(*) FILTER(WHERE type='grant.issued'), count(*) FILTER(WHERE type='grant.consumed'),
 count(*) FILTER(WHERE type='authorization.allowed' AND event->'data'->>'source'='policy'),
 count(*) FILTER(WHERE type='authorization.allowed' AND coalesce(event->'data'->>'source','grant')='grant')
 FROM audit_events`).Scan(&v.Requests, &v.Decisions, &v.Issued, &v.Consumed, &v.Policy, &v.Grant, &w.Requests, &w.Decisions, &w.Issued, &w.Consumed, &w.Policy, &w.Grant))
	if v != w {
		t.Fatalf("state %+v and audit %+v disagree", v, w)
	}
	v.Attempts = len(l.provider.snapshot())
	return v
}

func (v effects) delta(before effects) effects {
	return effects{v.Requests - before.Requests, v.Decisions - before.Decisions, v.Issued - before.Issued, v.Consumed - before.Consumed, v.Policy - before.Policy, v.Grant - before.Grant, v.Attempts - before.Attempts}
}
