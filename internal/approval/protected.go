package approval

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// protectedAttempt can only be constructed inside the transaction that
// verified the authenticated Gate, the origin and the current assignment.
type protectedAttempt struct {
	*attempt
	tx                     pgx.Tx
	q                      *db.Queries
	call                   protected.Call
	authority              string
	invocation             string
	validUntil, proofUntil time.Time
}

func (s *Service) Protected(ctx context.Context, i *policy.Integration, op string, c protected.Call, verify func() bool) (protected.Reply, error) {
	// A wait holds no transaction or connection between observations. The
	// final poll repeats every check, including the actual Gate certificate.
	deadline := time.Now().Add(time.Duration(c.Wait) * time.Second)
	for {
		reply, err := s.observeOrAct(ctx, i, op, c, verify)
		if err != nil || op != "status" || reply.State != "pending" || !time.Now().Before(deadline) {
			return reply, err
		}
		select {
		case <-ctx.Done():
			return protected.Reply{}, ctx.Err()
		case <-time.After(min(pollInterval, time.Until(deadline))):
		}
	}
}

func (s *Service) observeOrAct(ctx context.Context, i *policy.Integration, op string, c protected.Call, verify func() bool) (protected.Reply, error) {
	var reply protected.Reply
	var validUntil, proofUntil time.Time
	fresh := func() bool {
		now := time.Now()
		return verify() && c.Evidence.Fresh(now) && (proofUntil.IsZero() || now.Before(proofUntil)) && (validUntil.IsZero() || s.clock.Now().Before(validUntil))
	}
	err := store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		p, err := s.verifyWorkload(ctx, tx, i, op, c)
		if err != nil {
			return err
		}
		if !verify() {
			return ErrNotPermitted
		}
		validUntil = p.validUntil
		reply, err = s.runProtected(ctx, p, op)
		if err != nil {
			return err
		}
		if err := p.flush(ctx, p.q); err != nil {
			return err
		}
		if err := s.liveSession(ctx, p, op); err != nil {
			return err
		}
		proofUntil = p.proofUntil
		if !fresh() {
			return ErrNotPermitted
		}
		return nil
	})
	if err != nil {
		return protected.Reply{}, s.finishSessionCheck(ctx, err, ErrNotPermitted)
	}
	// If a slow commit outlasts proof, recovery needs fresh evidence.
	if !fresh() {
		return protected.Reply{}, ErrNotPermitted
	}
	return reply, nil
}

func (s *Service) verifyWorkload(ctx context.Context, tx pgx.Tx, i *policy.Integration, op string, c protected.Call) (*protectedAttempt, error) {
	inv, err := workloadInvocation(i, op, c)
	if err != nil {
		return nil, err
	}
	// admit obtains the shared revision lock before the per-Runtime lock.
	// Protected admission defers all mutations until binding verification.
	a, err := s.admit(ctx, db.New(tx), i, inv)
	if err != nil {
		return nil, err
	}
	if a.refusal != nil {
		return nil, ErrNotPermitted
	}
	return s.bindProof(ctx, tx, a, c, op, false)
}

func workloadInvocation(i *policy.Integration, op string, c protected.Call) (Invocation, error) {
	x, e := c.Invocation, c.Evidence
	t := i.Tenant
	rt, ok := t.Runtime(i.ID, x.Runtime)
	if !ok || !rt.Enabled || (rt.Person != "") != (e.DelegationID != "") || rt.Workload == nil || i.GateID == "" {
		return Invocation{}, ErrNotPermitted
	}
	b := rt.Workload
	declared := Permission(x.Permission)
	effective := t.EffectivePermission(i.ID, x.Action, &declared)
	if !e.MatchesGateway(b.Gateway, b.GatewayRoute, op) || b.Origin != e.Origin || b.ID != e.Binding || b.Revision != e.Revision || !b.Covers(x.Connection, x.Account, x.Action, x.Resource, effective) {
		return Invocation{}, ErrNotPermitted
	}
	authority := protected.Hash([]string{t.Slug, i.ID, i.GateID, rt.ID, b.Hash()})
	return Invocation{
		RuntimeID: rt.ID, authority: authority,
		Connection: Connection{ID: x.Connection, Label: x.Connection, Account: ProviderAccount{ID: x.Account}},
		Action:     Action{ID: x.Action, Title: x.Action, DeclaredPermission: &declared},
		Resource:   x.Resource, Digest: Digest{Version: 1, Value: x.Digest},
	}, nil
}

func (s *Service) bindProof(ctx context.Context, tx pgx.Tx, a *attempt, c protected.Call, op string, enrolled bool) (*protectedAttempt, error) {
	i, rt, q := a.integ, a.rt, db.New(tx)
	t, b, e := i.Tenant, rt.Workload, c.Evidence
	authority := a.inv.authority
	signature := protected.Hash([]string{e.Digest, string(a.perm)})
	bound, err := boundWorkload(ctx, tx, i, rt, enrolled)
	if err != nil {
		return nil, err
	}
	if !bound || !e.Fresh(time.Now()) {
		return nil, ErrNotPermitted
	}
	var until time.Time
	if (b.Interactive != nil) != (e.Session != nil) {
		return nil, ErrNotPermitted
	}
	if rt.Person != "" {
		until, err = personalAuthority(ctx, tx, t, rt, e.DelegationID, c.Invocation.Action, a.perm, a.now)
		if err != nil {
			return nil, err
		}
		authority = protected.Hash([]string{authority, rt.Person, e.DelegationID})
		if e.Session != nil {
			if *e.Session == uuid.Nil {
				return nil, ErrNotPermitted
			}
			authority = protected.Hash([]string{authority, e.Session.String()})
			a.inv.session = e.Session
		}
		a.inv.authority, a.inv.delegationID = authority, e.DelegationID
	}
	p := &protectedAttempt{validUntil: until, attempt: a, tx: tx, q: q, call: c, authority: authority, invocation: signature}
	if err = s.liveSession(ctx, p, op); err != nil {
		return nil, err
	}
	if e.Session != nil {
		if err = p.lockSession(ctx); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *protectedAttempt) status(ctx context.Context, id uuid.UUID) (protected.Reply, error) {
	var state string
	var expires time.Time
	err := p.tx.QueryRow(ctx, `SELECT state,expires_at FROM approval_requests r JOIN protected_requests p ON p.request_id=r.id
 WHERE r.id=$1 AND r.integration=$2 AND r.runtime_id=$3 AND p.authority=$4 AND p.invocation=$5`, id, p.integ.ID, p.rt.ID, p.authority, p.invocation).Scan(&state, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return protected.Reply{}, ErrNotPermitted
	}
	if err != nil {
		return protected.Reply{}, err
	}
	if state == string(StatePending) && !p.now.Before(expires) {
		state = string(StateExpired)
	}
	return protected.Reply{RequestID: id, State: state}, nil
}

// ProtectedOutcome resolves the historical Gate from the dispatched
// Authorization. Retirement never grants access to request or result data.
func (s *Service) ProtectedOutcome(ctx context.Context, policies *policy.Set, gate string, report protected.Outcome, verify func() bool) error {
	return s.protectedOutcome(ctx, policies, gate, report, uuid.Nil, verify)
}

// ProtectedReport binds late evidence to both the historical Gate and
// the original claimant. A successful report grants no result access.
func (s *Service) ProtectedReport(ctx context.Context, policies *policy.Set, gate string, report protected.Report, verify func() bool) error {
	if report.ClaimantID == uuid.Nil {
		return ErrNotPermitted
	}
	return s.protectedOutcome(ctx, policies, gate, report.Outcome, report.ClaimantID, verify)
}

func (s *Service) protectedOutcome(ctx context.Context, policies *policy.Set, gate string, report protected.Outcome, claimant uuid.UUID, verify func() bool) error {
	outcome := Outcome(report.Outcome)
	if report.AuthorizationID == uuid.Nil || outcome != Executed && outcome != NotExecuted && outcome != Unknown {
		return ErrNotPermitted
	}
	return store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var integration, tenant string
		var recorded *string
		var err error
		if claimant != uuid.Nil {
			err = tx.QueryRow(ctx, `SELECT integration,tenant,coalesce(settled_outcome,outcome)
 FROM authorizations WHERE id=$1 AND gate_id=$2 AND claimant_hash=$3 AND dispatched_at IS NOT NULL
 AND outcome_due_by IS NOT NULL AND operation_key_hash IS NOT NULL FOR UPDATE`,
				report.AuthorizationID, gate, protected.Hash(claimant)).Scan(&integration, &tenant, &recorded)
		} else {
			err = tx.QueryRow(ctx, `SELECT a.integration,a.tenant,coalesce(a.settled_outcome,a.outcome)
 FROM authorizations a JOIN protected_operations o ON o.authorization_id=a.id AND o.integration=a.integration
 JOIN protected_integrations p ON p.integration=a.integration
 WHERE a.id=$1 AND p.gate_id=$2 AND o.dispatched_at IS NOT NULL AND a.outcome_due_by IS NOT NULL
 FOR UPDATE OF a`, report.AuthorizationID, gate).Scan(&integration, &tenant, &recorded)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotPermitted
		}
		if err != nil {
			return err
		}
		if !verify() {
			return ErrNotPermitted
		}
		if recorded != nil && *recorded == report.Outcome {
			return nil
		}
		t, ok := policies.Tenant(tenant)
		if !ok {
			return ErrNotPermitted
		}
		i := &policy.Integration{Tenant: t, ID: integration, GateID: gate}
		err = s.report(store.WithTx(ctx, tx), i, report.AuthorizationID, claimant, outcome)
		if !verify() {
			return ErrNotPermitted
		}
		if errors.Is(err, ErrOutcomeReported) {
			return ErrOperationConflict
		}
		return err
	})
}

func (s *Service) ProtectedOperationsEnabled() bool { return s.opts.ProtectedOperations }

// WorkloadReady is used for operator readiness and Gate preflight. A Gate
// can ask only about its own mapping. No workload evidence is minted here.
func (s *Service) WorkloadReady(ctx context.Context, i *policy.Integration, route *protected.Route) bool {
	_, ready := s.workloadRoute(ctx, i, route, false)
	return ready
}

// ProtectedGeneration is a non-authorizing preflight. The actual call
// checks the observed generation and all proofs again under lock.
func (s *Service) ProtectedGeneration(ctx context.Context, i *policy.Integration, route protected.Route) (int64, bool) {
	if !s.opts.ProtectedOperations {
		return 0, false
	}
	return s.workloadRoute(ctx, i, &route, true)
}

func (s *Service) workloadRoute(ctx context.Context, i *policy.Integration, route *protected.Route, enrolled bool) (int64, bool) {
	if i == nil || i.GateID == "" {
		return 0, false
	}
	var generation int64
	var ready bool
	err := store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t := i.Tenant
		current, err := t.CurrentRegistration(ctx, db.New(tx))
		if err != nil || !current {
			return err
		}
		if route == nil {
			var shared []string
			if s.opts.Sessions != nil {
				shared = t.SharedRuntimes(i.ID, s.opts.Sessions.id)
			}
			return tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM protected_integrations p JOIN workload_bindings w USING(integration)
 JOIN runtime_bindings r USING(integration,runtime_id)
 WHERE p.integration=$1 AND p.gate_id=$2 AND p.minimum_api=2 AND p.minimum_trust='workload'
 AND r.enabled AND NOT r.retired AND NOT r.suspended AND NOT w.disabled
 AND NOT EXISTS (SELECT FROM runtime_controls c WHERE c.integration=r.integration AND c.runtime_id=r.runtime_id
    AND (NOT $5::boolean OR c.paused OR c.disabled))
 AND (r.runtime_id=ANY($4::text[]) OR NOT EXISTS(SELECT FROM interactive_runtimes x WHERE (x.integration,x.runtime_id)=(r.integration,r.runtime_id)))
 AND (r.person='' OR EXISTS(SELECT FROM standing_delegations d JOIN people h USING(person_id)
  WHERE d.integration=r.integration AND d.runtime_id=r.runtime_id AND d.state='active' AND d.assignment_revision=w.assignment_revision
   AND h.handle=r.person AND h.member AND NOT h.suspended AND d.expires_at>$3 AND w.review_due>$3)))`, i.ID, i.GateID, s.clock.Now(), shared, s.opts.ProtectedOperations).Scan(&ready)
		}
		x := route
		rt, ok := t.Runtime(i.ID, x.Runtime)
		if !ok || rt.Workload == nil || !rt.Enabled || (rt.Person != "") != (x.DelegationID != "") {
			return nil
		}
		b := rt.Workload
		declared := Permission(x.Permission)
		perm := t.EffectivePermission(i.ID, x.Action, &declared)
		if x.Gateway != b.Gateway || x.GatewayRoute != b.GatewayRoute || b.Interactive != nil && (b.Gateway == "" || s.opts.Sessions == nil || s.opts.Sessions.id != b.Interactive.Authority) {
			return nil
		}
		if x.Origin != b.Origin || x.Binding != b.ID || x.Revision != b.Revision || !b.Covers(x.Connection, x.Account, x.Action, nil, perm) {
			return nil
		}
		if enrolled {
			rule := t.EvaluateCall(policy.Call{Integration: i.ID, Runtime: x.Runtime, Connection: x.Connection, Account: x.Account, Action: x.Action, Declared: declared, Source: policy.Operator})
			if rule.Admission != policy.Direct && rule.Admission != policy.Allowed {
				return nil
			}
			generation, err = db.New(tx).ActiveRuntimeGeneration(ctx, db.ActiveRuntimeGenerationParams{Integration: i.ID, RuntimeID: x.Runtime})
			if err != nil || generation < 1 {
				return err
			}
		} else if t.Evaluate(policy.Invocation{Integration: i.ID, Runtime: x.Runtime, RepresentedUser: rt.Person, Action: x.Action, Connection: x.Connection, Permission: perm}).Admission != policy.Allowed {
			return nil
		}
		if rt.Person != "" {
			if _, err := personalAuthority(ctx, tx, t, rt, x.DelegationID, x.Action, perm, s.clock.Now()); err != nil {
				return err
			}
		}
		ready, err = boundWorkload(ctx, tx, i, rt, enrolled)
		return err
	})
	return generation, err == nil && ready
}

func boundWorkload(ctx context.Context, tx pgx.Tx, i *policy.Integration, rt *policy.Runtime, enrolled bool) (bool, error) {
	b := rt.Workload
	var bound bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM protected_integrations p
 JOIN workload_bindings w USING(integration) JOIN runtime_bindings r USING(integration,runtime_id)
 JOIN integration_tenants t USING(integration)
 WHERE t.tenant=$1 AND p.integration=$2 AND p.gate_id=$3 AND p.minimum_api=2 AND p.minimum_trust='workload'
 AND r.runtime_id=$4 AND r.enabled AND NOT r.retired AND NOT r.suspended AND NOT w.disabled AND r.person=$9
 AND EXISTS (SELECT FROM runtime_controls c WHERE c.integration=r.integration AND c.runtime_id=r.runtime_id)=$10::boolean
 AND w.origin=$5 AND w.binding_id=$6 AND w.assignment_revision=$7 AND w.scope_hash=$8)`,
		i.Tenant.Slug, i.ID, i.GateID, rt.ID, b.Origin, b.ID, b.Revision, b.Hash(), rt.Person, enrolled).Scan(&bound)
	return bound, err
}

// The Gate supplies only a reference. The registered Person and the authority
// behind it are resolved here, under the registration lock.
func personalAuthority(ctx context.Context, tx pgx.Tx, t *policy.Tenant, rt *policy.Runtime, ref, action string, perm Permission, now time.Time) (time.Time, error) {
	person, active, err := t.CurrentPerson(ctx, db.New(tx), rt.Person)
	if err != nil {
		return time.Time{}, err
	}
	if !active {
		return time.Time{}, ErrNotPermitted
	}
	var until time.Time
	var ceiling policy.Permission
	err = tx.QueryRow(ctx, `SELECT least(d.expires_at,w.review_due),d.ceiling FROM standing_delegations d JOIN workload_bindings w USING(integration,runtime_id)
 WHERE d.id::text=$1 AND d.person_id=$2 AND d.tenant=$3 AND d.integration=$4 AND d.runtime_id=$5
 AND d.assignment_revision=w.assignment_revision AND d.binding_id=w.binding_id AND d.state='active' AND d.interactive=$8
 AND d.expires_at>$6 AND w.review_due>$6 AND NOT w.disabled AND $7=ANY(d.actions)`, ref, person, t.Slug, rt.Integration, rt.ID, now, action, rt.Workload.Interactive != nil).Scan(&until, &ceiling)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && perm.Rank() > ceiling.Rank() {
		return time.Time{}, ErrNotPermitted
	}
	return until, err
}

func (s *Service) currentConsent(ctx context.Context, q *db.Queries, t *policy.Tenant, row db.ApprovalRequest, now time.Time) (bool, error) {
	rt, ok := t.Runtime(row.Integration, row.RuntimeID)
	if !ok || rt.Workload == nil || rt.Person == "" {
		return ok, nil
	}
	ok, err := q.CurrentConsent(ctx, db.CurrentConsentParams{RequestID: row.ID, Now: now})
	if err != nil || !ok {
		return false, err
	}
	b := rt.Workload.Interactive
	if b == nil {
		return row.OriginatingSession == nil, nil
	}
	if row.OriginatingSession == nil {
		return false, nil
	}
	id := *row.OriginatingSession
	answer, err := s.opts.Sessions.lookup(ctx, b, id, uuid.Nil)
	if err != nil {
		return false, nil
	}
	if answer.State == "ended" {
		return false, &endedSession{t, rt, id}
	}
	return answer.State == "active", nil
}
