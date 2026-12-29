package policy

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// WorkloadBinding is an administrative limit, independent of the Review
// Requirements. The Gate observes identities. It never assigns a Person.
type WorkloadBinding struct {
	Gateway      string              `yaml:"gateway_spiffe_id" json:",omitempty"`
	GatewayRoute string              `yaml:"gateway_route" json:",omitempty"`
	Interactive  *InteractiveBinding `yaml:"interactive" json:",omitempty"`
	Origin       string              `yaml:"spiffe_id"`
	ID           string              `yaml:"binding_id"`
	Revision     int64               `yaml:"assignment_revision"`
	Route        string              `yaml:"route"`
	Account      string              `yaml:"account"`
	Actions      []string            `yaml:"actions"`
	Resource     *string             `yaml:"resource"`
	Ceiling      Permission          `yaml:"ceiling"`
}

// InteractiveBinding pins the independently verified chat application
// identity of the enrolled Person. A Gate cannot supply or override it.
type InteractiveBinding struct {
	Authority string `yaml:"authority"`
	Issuer    string `yaml:"issuer"`
	ClientID  string `yaml:"client_id"`
	Subject   string `yaml:"subject"`
}

func (b InteractiveBinding) valid() bool {
	u, err := url.Parse(b.Issuer)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.TrimSpace(b.Subject) == "" || strings.TrimSpace(b.ClientID) == "" {
		return false
	}
	// A loopback issuer supports the disposable OIDC fixture.
	ip, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && ip.IsLoopback()
}

func exactID(s string) bool {
	id, err := spiffeid.FromString(s)
	return err == nil && id.String() == s && id.Path() != ""
}

func (b WorkloadBinding) valid(gate string) bool {
	if !exactID(b.Origin) || b.Origin == gate || !idRe.MatchString(b.ID) || b.Revision < 1 || !idRe.MatchString(b.Route) || b.Account == "" || !b.Ceiling.known() || len(b.Actions) == 0 {
		return false
	}
	if x := b.Interactive; x != nil && (!exactID(x.Authority) || x.Authority == gate || x.Authority == b.Origin || !x.valid()) {
		return false
	}
	if b.Gateway != "" || b.GatewayRoute != "" {
		if b.Interactive == nil || !exactID(b.Gateway) || b.Gateway == gate || b.Gateway == b.Origin || b.Gateway == b.Interactive.Authority || !idRe.MatchString(b.GatewayRoute) {
			return false
		}
	}
	for _, a := range b.Actions {
		if !strings.HasPrefix(a, b.Route+".") || !actionPatRe.MatchString(a) || strings.Contains(a, "*") {
			return false
		}
	}
	return true
}

func (b WorkloadBinding) Covers(route, account, action string, resource *string, perm Permission) bool {
	return b.Route == route && b.Account == account && slices.Contains(b.Actions, action) &&
		perm.known() && perm.Rank() <= b.Ceiling.Rank() &&
		(resource == nil && b.Resource == nil || resource != nil && b.Resource != nil && *resource == *b.Resource)
}

func (b WorkloadBinding) Hash() string {
	raw, _ := json.Marshal(b)
	return hashOf(raw)
}

// IntegrationByGate never uses a Tenant or Integration supplied in a request.
func (s *Set) IntegrationByGate(peer string) (*Integration, bool) {
	i, ok := s.byGate[peer]
	return i, ok
}

// Revisions in protected Tenants also fence changes to admission rules.
// Identity recovery separately verifies the replacement issuer and subject.
func (t *Tenant) registrationHash() (string, error) {
	raw, err := json.Marshal(t.runtimes)
	if err != nil {
		return "", err
	}
	return hashOf(append(raw, t.protectedRules...)), nil
}

func (t *Tenant) protectIntegrations(ctx context.Context, tx pgx.Tx) error {
	for _, id := range sortedKeys(t.integrations) {
		i := t.integrations[id]
		if i.GateID != "" {
			var fenced bool
			if err := tx.QueryRow(ctx, `SELECT row_security_active('runtime_sets') AND row_security_active('approval_requests')
 AND row_security_active('grants') AND row_security_active('authorizations') AND row_security_active('idempotency_keys')
 AND coalesce(current_setting('open_approval.api_version',true),'')='2'
 AND coalesce(current_setting('open_approval.delegations',true),'')='1'`).Scan(&fenced); err != nil {
				return err
			}
			if !fenced {
				return conflict("protected operations require row security and a separate, versioned service role")
			}

			if _, err := tx.Exec(ctx, `INSERT INTO protected_integrations(integration,gate_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, i.GateID); err != nil {
				return err
			}
		}
		var ok bool
		err := tx.QueryRow(ctx, `SELECT coalesce((SELECT gate_id FROM protected_integrations WHERE integration=$1),'')=$2`, id, i.GateID).Scan(&ok)
		if err != nil {
			return err
		}
		if !ok {
			return conflict("cannot downgrade or reassign a protected Integration or reuse its Gate")
		}
	}
	return nil
}

// Caller holds the Tenant revision lock. Retired origins and bindings remain
// reserved. Replacing an assignment permanently ends the old authority.
func saveWorkload(ctx context.Context, tx pgx.Tx, rt *Runtime) error {
	b := rt.Workload
	if b == nil {
		return nil
	}
	var reserved bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM replaced_workloads WHERE origin=$1 OR (integration=$2 AND binding_id=$3))`, b.Origin, rt.Integration, b.ID).Scan(&reserved); err != nil {
		return err
	}
	if reserved {
		return conflict("replaced workload IDs cannot be reused")
	}
	result, err := tx.Exec(ctx, `INSERT INTO workload_bindings(integration,runtime_id,origin,binding_id,assignment_revision,scope_hash)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(integration,runtime_id) DO UPDATE SET
 origin=excluded.origin,binding_id=excluded.binding_id,assignment_revision=excluded.assignment_revision,scope_hash=excluded.scope_hash
 WHERE workload_bindings.assignment_revision<=excluded.assignment_revision`, rt.Integration, rt.ID, b.Origin, b.ID, b.Revision, b.Hash())
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return conflict("cannot restore an older workload assignment")
	}
	if b.Interactive != nil {
		if _, err = tx.Exec(ctx, "INSERT INTO interactive_runtimes VALUES($1,$2) ON CONFLICT DO NOTHING", rt.Integration, rt.ID); err != nil {
			return err
		}
		if b.Gateway != "" {
			_, err = tx.Exec(ctx, "INSERT INTO shared_runtimes VALUES($1,$2) ON CONFLICT DO NOTHING", rt.Integration, rt.ID)
			return err
		}
		var shared bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM shared_runtimes WHERE integration=$1 AND runtime_id=$2)", rt.Integration, rt.ID).Scan(&shared); err != nil {
			return err
		}
		if shared {
			return conflict("a shared Runtime cannot be downgraded")
		}
		return nil
	}
	var interactive bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM interactive_runtimes WHERE integration=$1 AND runtime_id=$2)", rt.Integration, rt.ID).Scan(&interactive); err != nil {
		return err
	}
	if interactive {
		return conflict("an interactive Runtime cannot be downgraded")
	}
	return nil
}

// Check pinned chat identities alongside inbox enrollments without making
// those subjects inbox login aliases. One issuer/subject has one owner.
// Multiple Runtimes for the same Person and app must agree on that subject.
func (t *Tenant) subjectMappings(verified map[subjectKey]personRef) (map[subjectKey]personRef, bool) {
	links := make(map[subjectKey]personRef)
	for handle, p := range t.people {
		links[subjectKey{p.Issuer, p.Subject}] = personRef{t, handle}
	}
	type app struct{ handle, issuer, client string }
	subjects := map[app]string{}
	for _, runtimes := range t.runtimes {
		for _, rt := range runtimes {
			if rt.Workload == nil || rt.Workload.Interactive == nil {
				continue
			}
			b := rt.Workload.Interactive
			key := subjectKey{b.Issuer, b.Subject}
			ref := personRef{t, rt.Person}
			if prev, ok := links[key]; ok && prev != ref {
				return nil, false
			}
			application := app{rt.Person, b.Issuer, b.ClientID}
			if prev, ok := subjects[application]; ok && prev != b.Subject {
				return nil, false
			}
			links[key] = ref
			subjects[application] = b.Subject
		}
	}
	for key := range links {
		if _, taken := verified[key]; taken {
			return nil, false
		}
	}
	return links, true
}

// SharedRuntimes limits service readiness to the configured Session Authority.
// Each actual call additionally needs live session and workload verification.
func (t *Tenant) SharedRuntimes(integration, authority string) []string {
	var ids []string
	for id, r := range t.runtimes[integration] {
		if b := r.Workload; b != nil && b.Gateway != "" && b.Interactive.Authority == authority {
			ids = append(ids, id)
		}
	}
	return ids
}
