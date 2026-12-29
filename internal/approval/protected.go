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
	tx         pgx.Tx
	q          *db.Queries
	call       protected.Call
	authority  string
	invocation string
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
	err := store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		p, err := s.verifyWorkload(ctx, tx, i, c)
		if err != nil {
			return err
		}
		if !verify() {
			return ErrNotPermitted
		}
		reply, err = s.runProtected(ctx, p, op)
		if err != nil {
			return err
		}
		if err := p.flush(ctx, p.q); err != nil {
			return err
		}
		if !verify() || !c.Evidence.Fresh(time.Now()) {
			return ErrNotPermitted
		}
		return nil
	})
	if err != nil {
		return protected.Reply{}, err
	}
	// If a slow commit outlasts proof, recovery needs fresh evidence.
	if !verify() || !c.Evidence.Fresh(time.Now()) {
		return protected.Reply{}, ErrNotPermitted
	}
	return reply, nil
}

func (s *Service) verifyWorkload(ctx context.Context, tx pgx.Tx, i *policy.Integration, c protected.Call) (*protectedAttempt, error) {
	x, e := c.Invocation, c.Evidence
	t := i.Tenant
	rt, ok := t.Runtime(i.ID, x.Runtime)
	// Never treat a personal registration as automation. Delegation, interactive
	// sessions and independent gateway confirmations require separate verifiers.
	if !ok || !rt.Enabled || rt.Person != "" || rt.Workload == nil || i.GateID == "" {
		return nil, ErrNotPermitted
	}
	b := rt.Workload
	declared := Permission(x.Permission)
	effective := t.EffectivePermission(i.ID, x.Action, &declared)
	if b.Origin != e.Origin || b.ID != e.Binding || b.Revision != e.Revision || !b.Covers(x.Connection, x.Account, x.Action, x.Resource, effective) {
		return nil, ErrNotPermitted
	}
	q := db.New(tx)
	// admit obtains the shared revision lock before the per-Runtime lock.
	// Protected admission defers all mutations until binding verification.
	authority := protected.Hash([]string{t.Slug, i.ID, i.GateID, rt.ID, b.Hash()})
	signature := protected.Hash([]string{e.Digest, string(effective)})
	inv := Invocation{
		RuntimeID: rt.ID, authority: authority,
		Connection: Connection{ID: x.Connection, Label: x.Connection, Account: ProviderAccount{ID: x.Account}},
		Action:     Action{ID: x.Action, Title: x.Action, DeclaredPermission: &declared},
		Resource:   x.Resource, Digest: Digest{Version: 1, Value: x.Digest},
	}
	a, err := s.admit(ctx, q, i, inv)
	if err != nil {
		return nil, err
	}
	if a.refusal != nil {
		return nil, ErrNotPermitted
	}
	bound, err := boundWorkload(ctx, tx, i, rt)
	if err != nil {
		return nil, err
	}
	if !bound || !e.Fresh(time.Now()) {
		return nil, ErrNotPermitted
	}
	return &protectedAttempt{attempt: a, tx: tx, q: q, call: c, authority: authority, invocation: signature}, nil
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
	outcome := Outcome(report.Outcome)
	if report.AuthorizationID == uuid.Nil || outcome != Executed && outcome != NotExecuted && outcome != Unknown {
		return ErrNotPermitted
	}
	return store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var integration, tenant string
		var recorded *string
		err := tx.QueryRow(ctx, `SELECT a.integration,a.tenant,coalesce(a.settled_outcome,a.outcome)
 FROM authorizations a JOIN protected_operations o ON o.authorization_id=a.id AND o.integration=a.integration
 JOIN protected_integrations p ON p.integration=a.integration
 WHERE a.id=$1 AND p.gate_id=$2 AND o.dispatched_at IS NOT NULL AND a.outcome_due_by IS NOT NULL
 FOR UPDATE OF a`, report.AuthorizationID, gate).Scan(&integration, &tenant, &recorded)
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
		err = s.ReportOutcome(store.WithTx(ctx, tx), i, report.AuthorizationID, outcome)
		if errors.Is(err, ErrOutcomeReported) {
			return ErrOperationConflict
		}
		return err
	})
}

// WorkloadReady is used for operator readiness and Gate preflight. A Gate
// can ask only about its own mapping. No workload evidence is minted here.
func (s *Service) WorkloadReady(ctx context.Context, i *policy.Integration, route *protected.Route) bool {
	if i == nil || i.GateID == "" {
		return false
	}
	var ready bool
	err := store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t := i.Tenant
		current, err := t.CurrentRegistration(ctx, db.New(tx))
		if err != nil || !current {
			return err
		}
		if route == nil {
			return tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM protected_integrations p JOIN workload_bindings w USING(integration)
 JOIN runtime_bindings r USING(integration,runtime_id)
 WHERE p.integration=$1 AND p.gate_id=$2 AND p.minimum_api=2 AND p.minimum_trust='workload'
 AND r.enabled AND NOT r.retired AND NOT r.suspended AND r.person='')`, i.ID, i.GateID).Scan(&ready)
		}
		x := route
		rt, ok := t.Runtime(i.ID, x.Runtime)
		if !ok || rt.Workload == nil || !rt.Enabled || rt.Person != "" {
			return nil
		}
		b := rt.Workload
		declared := Permission(x.Permission)
		perm := t.EffectivePermission(i.ID, x.Action, &declared)
		if x.Origin != b.Origin || x.Binding != b.ID || x.Revision != b.Revision || !b.Covers(x.Connection, x.Account, x.Action, nil, perm) {
			return nil
		}
		if t.Evaluate(policy.Invocation{Integration: i.ID, Runtime: x.Runtime, Action: x.Action, Connection: x.Connection, Permission: perm}).Admission != policy.Allowed {
			return nil
		}
		ready, err = boundWorkload(ctx, tx, i, rt)
		return err
	})
	return err == nil && ready
}

func boundWorkload(ctx context.Context, tx pgx.Tx, i *policy.Integration, rt *policy.Runtime) (bool, error) {
	b := rt.Workload
	var bound bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM protected_integrations p
 JOIN workload_bindings w USING(integration) JOIN runtime_bindings r USING(integration,runtime_id)
 JOIN integration_tenants t USING(integration)
 WHERE t.tenant=$1 AND p.integration=$2 AND p.gate_id=$3 AND p.minimum_api=2 AND p.minimum_trust='workload'
 AND r.runtime_id=$4 AND r.enabled AND NOT r.retired AND NOT r.suspended AND r.person=''
 AND w.origin=$5 AND w.binding_id=$6 AND w.assignment_revision=$7 AND w.scope_hash=$8)`,
		i.Tenant.Slug, i.ID, i.GateID, rt.ID, b.Origin, b.ID, b.Revision, b.Hash()).Scan(&bound)
	return bound, err
}
