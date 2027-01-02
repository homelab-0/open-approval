package approval

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const dispatchWindow = 30 * time.Second

// Operation is constructed by an authenticated Gate adapter. Capture
// Generation at the start of the Attempt. The service chooses the authority.
type Operation struct {
	Key               string
	Generation        int64
	DeclarationSource policy.DeclarationSource
	Invocation        Invocation
	Workload          *WorkloadProof
}

// WorkloadProof carries the Gate's evidence. The authenticated listener
// supplies its own audience and peer revalidation function.
type WorkloadProof struct {
	Evidence protected.Evidence
	Audience string
	Verify   func() bool
}

// OperationResult either describes a review or identifies a durable
// Authorization. Neither is permission to send a provider call.
type OperationResult struct {
	Request         *Request
	AuthorizationID uuid.UUID
	Source          string
	GrantID         *uuid.UUID
	PolicyVersion   int64
	PolicyRuleIDs   []string
	Permission      Permission
	DispatchBy      time.Time
}

type execution struct {
	*attempt
	tx             pgx.Tx
	q              *db.Queries
	op             Operation
	result         policy.RuleResult
	key, signature string
	until          time.Time
	grant          *db.Grant
	consent        *uuid.UUID
	proof          *protectedAttempt
}

func (s *Service) AuthorizeOperation(ctx context.Context, i *policy.Integration, op Operation) (OperationResult, error) {
	r, err := s.perform(ctx, i, op, stage{name: stageAuthorize})
	return r.result, err
}

// A Claim is returned only to the transaction that acquired dispatch. A
// repeated claim, including one by the same claimant, cannot recover it.
type Claim struct {
	AuthorizationID uuid.UUID
	DispatchBy      time.Time
	OutcomeDueBy    *time.Time
}

var ErrResultUnavailable = errors.New("result_unavailable: the call may have run. Do not resubmit it")

// This is evidence for the authenticated Runtime's owner and admins only.
// The Gate still receives the ordinary permission refusal.
var errDirectConsentRequired = errors.New("current personal consent required for this direct action")

func (s *Service) ClaimDispatch(ctx context.Context, i *policy.Integration, op Operation, id, claimant uuid.UUID) (Claim, error) {
	r, err := s.perform(ctx, i, op, stage{name: stageDispatch, id: id, claimant: claimant})
	return r.claim, err
}

func (s *Service) CheckResult(ctx context.Context, i *policy.Integration, op Operation, id, claimant uuid.UUID) error {
	_, err := s.perform(ctx, i, op, stage{name: stageResult, id: id, claimant: claimant})
	if err != nil {
		return errors.Join(ErrResultUnavailable, err)
	}
	return nil
}

// Stage names are also the operation names in protected evidence.
const (
	stageAuthorize = "authorizations"
	stageDispatch  = "dispatch"
	stageResult    = "result"
	stageStatus    = "status"
)

type stage struct {
	name         string
	id, claimant uuid.UUID
}

type operationReply struct {
	result OperationResult
	claim  Claim
}

// Own the outermost transaction. A released savepoint would not be a
// durable dispatch acknowledgement.
func (s *Service) perform(ctx context.Context, i *policy.Integration, op Operation, step stage) (operationReply, error) {
	var reply operationReply
	var x *execution
	var refusal *Refusal
	var committingClaim bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		x, err = s.startOperation(ctx, tx, i, op, step)
		if err != nil {
			return err
		}
		reply, err = s.advance(ctx, x, step)
		if errors.As(err, &refusal) {
			x.refusal = refusal
			err = x.recordRefusal(ctx, x.q, audit.AuthorizationDenied)
		}
		if err != nil {
			return err
		}
		if err := x.flush(ctx, x.q); err != nil {
			return err
		}
		if x.proof != nil {
			if err := s.liveSession(ctx, x.proof, step.name); err != nil {
				return err
			}
		}
		if !x.fresh(s.clock.Now()) {
			return ErrNotPermitted
		}
		committingClaim = reply.claim.AuthorizationID != uuid.Nil
		return nil
	})
	// The database may have accepted a claim even if commit confirmation
	// was lost or proof expired while it was in flight. Return no permit.
	if committingClaim && (err != nil || !x.fresh(s.clock.Now())) {
		return operationReply{}, errors.Join(ErrResultUnavailable, err)
	}
	if errors.Is(err, errDirectConsentRequired) {
		return operationReply{}, s.recordConsentRefusal(ctx, x)
	}
	if err != nil {
		return operationReply{}, s.finishSessionCheck(ctx, err, ErrNotPermitted)
	}
	if !committingClaim && !x.fresh(s.clock.Now()) {
		return operationReply{}, ErrNotPermitted
	}
	if refusal != nil {
		return operationReply{}, refusal
	}
	return reply, nil
}

// A missing agreement rolls back all tentative work, including the shared
// confirmation and session registration. Record only the authenticated
// refusal, without flushing any events from that rolled-back transaction.
func (s *Service) recordConsentRefusal(ctx context.Context, x *execution) error {
	ev := x.event(audit.AuthorizationDenied)
	ev.Code, ev.Reason = "direct_consent_required", "This direct action requires current personal consent."
	if ev.Data == nil {
		ev.Data = map[string]string{"trust": "credential"}
	}
	ev.Data["rule_ids"] = strings.Join(x.result.RuleIDs, ",")
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return audit.Append(ctx, db.New(tx), ev)
	})
	if err != nil {
		return err
	}
	return ErrNotPermitted
}

func (s *Service) advance(ctx context.Context, x *execution, step stage) (operationReply, error) {
	var reply operationReply
	saved, err := x.q.AuthorizationOperation(ctx, db.AuthorizationOperationParams{Tenant: x.integ.Tenant.Slug, Integration: x.integ.ID, OperationKeyHash: x.key})
	if errors.Is(err, pgx.ErrNoRows) {
		r, err := x.previousRequest(ctx, step)
		if err != nil || r != nil {
			reply.result.Request = r
			return reply, err
		}
		if step.name != stageAuthorize {
			return reply, ErrNotPermitted
		}
		reply.result, err = s.admitOperation(ctx, x)
		return reply, err
	}
	if err != nil {
		return reply, err
	}
	if saved.AuthorityHash != x.signature || saved.RuntimeID != x.rt.ID || saved.Digest != x.inv.Digest.Value {
		return reply, ErrOperationConflict
	}
	if step.name != stageAuthorize && (saved.AuthorizationID != step.id || step.claimant == uuid.Nil) {
		return reply, ErrNotPermitted
	}
	row, err := x.q.LockOperation(ctx, db.LockOperationParams{Tenant: saved.Tenant, ID: saved.AuthorizationID})
	if errors.Is(err, pgx.ErrNoRows) {
		return reply, ErrOperationConflict
	}
	if err != nil {
		return reply, err
	}
	if err := x.validateAuthority(ctx, row); err != nil {
		return reply, err
	}
	if step.name == stageResult {
		if row.ClaimantHash == nil || *row.ClaimantHash != protected.Hash(step.claimant) ||
			(row.Permission != "read" && deref(row.Outcome) != string(Executed) && deref(row.SettledOutcome) != string(Executed)) {
			return reply, ErrNotPermitted
		}
		return reply, nil
	}
	if row.DispatchedAt != nil {
		return reply, errors.Join(ErrResultUnavailable, ErrOperationConflict)
	}
	x.limit(*row.DispatchBy)
	if !s.clock.Now().Before(x.until) {
		return reply, ErrNotPermitted
	}
	if step.name == stageAuthorize {
		reply.result = OperationResult{AuthorizationID: row.ID, Source: row.Source, GrantID: row.GrantID, DispatchBy: x.until,
			PolicyVersion: *row.PolicyVersion, PolicyRuleIDs: row.PolicyRuleIds, Permission: Permission(row.Permission)}
		return reply, nil
	}
	reply.claim, err = s.claim(ctx, x, row, step.claimant)
	return reply, err
}

// Only a new key can open review or spend authority. A status lookup,
// recovery and dispatch never take this branch.
func (s *Service) admitOperation(ctx context.Context, x *execution) (OperationResult, error) {
	if err := x.denyIfReviewed(ctx); err != nil {
		return OperationResult{}, err
	}
	if err := s.settleStale(ctx, x.q, x.attempt); err != nil {
		return OperationResult{}, err
	}
	closed, err := x.q.CloseUnclaimed(ctx, db.CloseUnclaimedParams{Now: x.now, Integration: x.integ.ID, RuntimeID: x.rt.ID, Digest: x.inv.Digest.Value})
	if err != nil {
		return OperationResult{}, err
	}
	for _, a := range closed {
		ev, err := unclaimedEvent(ctx, x.q, a, x.now)
		if err != nil {
			return OperationResult{}, err
		}
		x.deferred = append(x.deferred, ev)
	}
	open, err := x.q.OpenWrite(ctx, db.OpenWriteParams{Integration: x.integ.ID, RuntimeID: x.rt.ID, Digest: x.inv.Digest.Value})
	if err != nil {
		return OperationResult{}, err
	}
	if open {
		return OperationResult{}, &Refusal{Code: CodeOutcomeUnsettled, Detail: "An identical write is in flight or its Outcome is unknown. Do not retry."}
	}
	switch x.result.Admission {
	case policy.Allowed:
		return s.reviewOrIssue(ctx, x)
	case policy.Direct:
		if err := x.checkConsent(ctx, nil); errors.Is(err, ErrNotPermitted) {
			return OperationResult{}, errDirectConsentRequired
		} else if err != nil {
			return OperationResult{}, err
		}
		return x.issue(ctx)
	case policy.DeniedByRule:
		return OperationResult{}, &Refusal{Code: CodeDeniedByRule, Detail: reasonDenied}
	case policy.NoEligibleReviewer:
		return OperationResult{}, &Refusal{Code: CodeNoEligibleReviewer, Detail: reasonNoReviewer}
	case policy.NoMatchingRule:
		return OperationResult{}, &Refusal{Code: CodeNoMatchingRule, Detail: reasonNoRule}
	default:
		return OperationResult{}, ErrNotPermitted
	}
}

// Keep the original source for recovery, dispatch and result release.
func (x *execution) validateAuthority(ctx context.Context, row db.Authorization) error {
	if row.ReplayBlocked || row.Permission != string(x.perm) {
		return ErrNotPermitted
	}
	if err := x.denyIfReviewed(ctx); err != nil {
		return err
	}
	switch {
	case row.GrantID != nil && x.result.Admission == policy.Allowed:
		g, err := x.q.GetGrant(ctx, *row.GrantID)
		if err != nil {
			return err
		}
		valid, err := x.reviewed(ctx, g, true)
		if err != nil {
			return err
		}
		if !valid {
			return ErrNotPermitted
		}
	case row.Source == "policy" && x.result.Admission == policy.Direct:
		if err := x.checkConsent(ctx, row.DirectConsentID); err != nil {
			return err
		}
	default:
		return ErrNotPermitted
	}

	return nil
}

func (s *Service) claim(ctx context.Context, x *execution, row db.Authorization, claimant uuid.UUID) (Claim, error) {
	now := s.clock.Now().UTC().Truncate(time.Microsecond)
	c := Claim{AuthorizationID: row.ID, DispatchBy: x.until}
	if row.Permission != "read" {
		window := s.opts.ClaimWindow
		if window <= 0 {
			window = 5 * time.Minute
		}
		c.OutcomeDueBy = new(now.Add(window))
	}
	tag, err := x.tx.Exec(ctx, `UPDATE authorizations SET dispatched_at=$2,claimant_hash=$3,outcome_due_by=$4
 WHERE id=$1 AND dispatched_at IS NULL AND dispatch_by>$2 AND NOT replay_blocked AND outcome IS NULL`,
		row.ID, now, protected.Hash(claimant), c.OutcomeDueBy)
	if err != nil {
		return Claim{}, err
	}
	if tag.RowsAffected() != 1 {
		return Claim{}, ErrOperationConflict
	}
	ev := x.event(audit.DispatchClaimed)
	ev.OccurredAt, ev.AuthorizationID, ev.GrantID = now, &row.ID, row.GrantID
	if ev.Data == nil {
		ev.Data = map[string]string{}
	}
	ev.Data["source"] = row.Source
	return c, x.append(ctx, x.q, ev)
}

func (s *Service) startOperation(ctx context.Context, tx pgx.Tx, i *policy.Integration, op Operation, step stage) (*execution, error) {
	inv := op.Invocation
	if i == nil || i.Tenant == nil {
		return nil, ErrNotPermitted
	}
	t := i.Tenant
	rt, ok := t.Runtime(i.ID, inv.RuntimeID)
	if len(inv.Digest.Value) != 64 {
		return nil, ErrNotPermitted
	}
	_, digestErr := hex.DecodeString(inv.Digest.Value)
	var declared Permission
	if inv.Action.DeclaredPermission != nil {
		declared = *inv.Action.DeclaredPermission
		if declared != Read && declared != Write && declared != Destructive || op.DeclarationSource != policy.Operator && op.DeclarationSource != policy.Provider {
			return nil, ErrNotPermitted
		}
	} else if op.DeclarationSource != policy.Unclassified || rt != nil && rt.Workload != nil {
		return nil, ErrNotPermitted
	}
	if !ok || !rt.Enabled || op.Generation < 1 || op.Key == "" || len(op.Key) > 255 || inv.Digest.Version != 1 ||
		!utf8.ValidString(op.Key) || digestErr != nil || strings.ToLower(inv.Digest.Value) != inv.Digest.Value ||
		inv.Connection.Account.ID == "" || inv.Connection.Label == "" {
		return nil, ErrNotPermitted
	}
	q := db.New(tx)
	current, err := t.CurrentRegistration(ctx, q)
	if err != nil {
		return nil, err
	}
	if !current {
		return nil, ErrNotPermitted
	}
	if err := q.LockRuntime(ctx, db.LockRuntimeParams{Integration: i.ID, RuntimeID: rt.ID}); err != nil {
		return nil, err
	}
	// Serialize one Integration's key even across substitutions of Runtime.
	key := protected.Hash(op.Key)
	if err = lockOperationKey(ctx, tx, i.ID, key, true); err != nil {
		return nil, err
	}
	generation, err := q.ActiveRuntimeGeneration(ctx, db.ActiveRuntimeGenerationParams{Integration: i.ID, RuntimeID: rt.ID})
	if err != nil {
		return nil, err
	}
	if generation != op.Generation {
		return nil, ErrNotPermitted
	}
	if active, err := t.RuntimeAvailable(ctx, q, i.ID, rt.ID); err != nil {
		return nil, err
	} else if !active {
		return nil, ErrNotPermitted
	}
	rule := t.EvaluateCall(policy.Call{Integration: i.ID, Runtime: rt.ID, Connection: inv.Connection.ID, Account: inv.Connection.Account.ID,
		Resource: inv.Resource, Action: inv.Action.ID, Declared: declared, Source: op.DeclarationSource})
	a := &attempt{integ: i, inv: inv, rt: rt, perm: rule.Permission, requirements: len(rule.Requirements), bound: rule.Bound, now: s.clock.Now().UTC().Truncate(time.Microsecond)}
	x := &execution{attempt: a, tx: tx, q: q, op: op, result: rule, key: key, until: a.now.Add(dispatchWindow)}
	a.declaration = new(string(op.DeclarationSource))
	if rt.Workload != nil {
		if err := s.verifyOperation(ctx, x, step); err != nil {
			return nil, err
		}
	} else if op.Workload != nil {
		return nil, ErrNotPermitted
	} else if expires, err := credentialExpiry(ctx, tx, i, rt.ID, inv.CredentialID, a.now); err != nil {
		return nil, err
	} else if expires != nil {
		x.limit(*expires)
	}
	inv = x.inv
	// The verified authority includes the binding, Delegation and session.
	// A fresh shared challenge proves a new Attempt for the same operation.
	x.signature = protected.Hash([]any{t.Slug, i.ID, rt.ID, rt.Person, op.Generation, inv.CredentialID, inv.authority, inv.Connection, inv.Action.ID, inv.Resource,
		inv.Digest, inv.Action.DeclaredPermission, op.DeclarationSource})
	return x, nil
}

// CredentialGeneration pins the Attempt before discovery or a wait. It
// grants nothing. Every subsequent operation checks this generation again.
func (s *Service) CredentialGeneration(ctx context.Context, i *policy.Integration, runtime, id string) (int64, error) {
	rt, ok := i.Tenant.Runtime(i.ID, runtime)
	if !ok || !rt.Enabled || rt.Workload != nil {
		return 0, ErrNotPermitted
	}
	var generation int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		current, err := i.Tenant.CurrentRegistration(ctx, q)
		if err != nil {
			return err
		}
		if !current {
			return ErrNotPermitted
		}
		generation, err = q.ActiveRuntimeGeneration(ctx, db.ActiveRuntimeGenerationParams{Integration: i.ID, RuntimeID: runtime})
		if err != nil {
			return err
		}
		if generation == 0 {
			return ErrNotPermitted
		}
		active, err := i.Tenant.RuntimeAvailable(ctx, q, i.ID, runtime)
		if err != nil {
			return err
		}
		if !active {
			return ErrNotPermitted
		}
		_, err = credentialExpiry(ctx, tx, i, runtime, id, s.clock.Now())
		return err
	})
	if err != nil {
		return 0, err
	}
	return generation, nil
}

func credentialExpiry(ctx context.Context, tx pgx.Tx, i *policy.Integration, runtime, id string, now time.Time) (*time.Time, error) {
	if i.GateID != "" || id == "" {
		return nil, ErrNotPermitted
	}
	var expires *time.Time
	err := tx.QueryRow(ctx, `SELECT expires_at FROM runtime_credentials WHERE integration=$1 AND runtime_id=$2 AND credential_id=$3
 AND NOT retired AND NOT compromised AND (expires_at IS NULL OR expires_at>$4) FOR SHARE`, i.ID, runtime, id, now).Scan(&expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotPermitted
	}
	return expires, err
}

func (x *execution) limit(end time.Time) {
	if end.Before(x.until) {
		x.until = end
	}
}

// Reuse must still be covered by the very same consent. A replacement
// cannot validate an earlier attempt or release its result.
func (x *execution) checkConsent(ctx context.Context, original *uuid.UUID) error {
	if x.rt.Person == "" {
		return nil
	}
	var id uuid.UUID
	var end time.Time
	err := x.tx.QueryRow(ctx, `SELECT d.id,d.expires_at FROM direct_consents d JOIN people p USING(tenant,person_id)
 WHERE d.tenant=$1 AND d.integration=$2 AND d.runtime_id=$3 AND p.handle=$4 AND p.member AND NOT p.suspended
 AND d.connection_id=$5 AND d.account_id=$6 AND d.resource IS NOT DISTINCT FROM $7
 AND d.action_id=$8 AND d.permission=$9 AND d.delegation_id IS NOT DISTINCT FROM NULLIF($10,'')::uuid
 AND d.withdrawn_at IS NULL AND d.accepted_at<=$11 AND d.expires_at>$11 AND ($12::uuid IS NULL OR d.id=$12)
 ORDER BY d.expires_at DESC,d.id LIMIT 1 FOR SHARE OF d`, x.integ.Tenant.Slug, x.integ.ID, x.rt.ID, x.rt.Person,
		x.inv.Connection.ID, x.inv.Connection.Account.ID, x.inv.Resource, x.inv.Action.ID, x.perm, x.inv.delegationID, x.now, original).Scan(&id, &end)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotPermitted
	}
	if err != nil {
		return err
	}
	x.consent = &id
	x.limit(end)
	return nil
}

func (x *execution) issue(ctx context.Context) (OperationResult, error) {
	row := db.InsertAuthorizationParams{ID: uuid.Must(uuid.NewV7()), Tenant: x.integ.Tenant.Slug, Integration: x.integ.ID, RuntimeID: x.rt.ID,
		ActionID: x.inv.Action.ID, Permission: string(x.perm), DigestVersion: 1, Digest: x.inv.Digest.Value, AuthorizedAt: x.now, Source: "policy",
		DispatchBy: &x.until, RuntimeGeneration: &x.op.Generation, OperationKeyHash: &x.key}
	x.snapshot(&row)
	row.PermissionSource = string(x.op.DeclarationSource)
	row.MatchedRuleIds = append([]string{}, x.result.RuleIDs...)
	if x.grant != nil {
		row.Source, row.GrantID = "grant", &x.grant.ID
	} else {
		row.PolicyRuleIds = row.MatchedRuleIds
		row.DirectConsentID = x.consent
	}
	row.AuthorityHash = &x.signature
	if err := x.q.InsertAuthorization(ctx, row); err != nil {
		return OperationResult{}, err
	}
	ev := x.event(audit.AuthorizationAllowed)
	if x.grant != nil {
		ev.GrantID, ev.ApprovalRequestID = row.GrantID, &x.grant.ApprovalRequestID
	}
	ev.AuthorizationID = &row.ID
	if ev.Data == nil {
		ev.Data = map[string]string{"trust": "credential"}
	}
	ev.Data["source"], ev.Data["rule_ids"] = row.Source, strings.Join(row.MatchedRuleIds, ",")
	if x.consent != nil {
		ev.Data["direct_consent_id"] = x.consent.String()
	}
	if x.grant != nil && x.grant.OneTime {
		consumed := ev
		consumed.Type = audit.GrantConsumed
		x.deferred = append(x.deferred, consumed)
	}
	if err := x.append(ctx, x.q, ev); err != nil {
		return OperationResult{}, err
	}
	return OperationResult{AuthorizationID: row.ID, Source: row.Source, GrantID: row.GrantID, DispatchBy: x.until,
		PolicyVersion: row.PolicyVersion, PolicyRuleIDs: row.PolicyRuleIds, Permission: Permission(row.Permission)}, nil
}

func (x *execution) fresh(now time.Time) bool {
	if !now.Before(x.until) {
		return false
	}
	if x.proof == nil {
		return true
	}
	wall := time.Now()
	return x.op.Workload.Verify() && x.proof.call.Evidence.Fresh(wall) && (x.proof.proofUntil.IsZero() || wall.Before(x.proof.proofUntil))
}

func (s *Service) verifyOperation(ctx context.Context, x *execution, step stage) error {
	w, inv := x.op.Workload, x.inv
	if w == nil || w.Audience == "" || w.Verify == nil || !w.Verify() || inv.CredentialID != "" || x.op.DeclarationSource != policy.Operator {
		return ErrNotPermitted
	}
	c := protected.Call{Key: x.op.Key, Evidence: w.Evidence, Invocation: protected.Invocation{Runtime: inv.RuntimeID, Connection: inv.Connection.ID,
		Account: inv.Connection.Account.ID, Action: inv.Action.ID, Resource: inv.Resource, Permission: string(*inv.Action.DeclaredPermission), Digest: inv.Digest.Value}}
	if step.name == stageStatus {
		c.RequestID = step.id
	} else {
		c.AuthorizationID = step.id
	}
	if !c.Valid(w.Audience, step.name) {
		return ErrNotPermitted
	}
	canonical, err := workloadInvocation(x.integ, step.name, c)
	if err != nil {
		return err
	}
	x.inv = canonical
	p, err := s.bindProof(ctx, x.tx, x.attempt, c, step.name, true)
	if err != nil {
		return err
	}
	x.proof = p
	if !p.validUntil.IsZero() {
		x.limit(p.validUntil)
	}
	// Workload evidence and session proofs use wall time, independent of
	// the Policy clock used to persist the dispatch deadline.
	x.limit(x.now.Add(time.Until(c.Evidence.Expires)))
	if !p.proofUntil.IsZero() {
		x.limit(x.now.Add(time.Until(p.proofUntil)))
	}
	return p.recordAttempt(ctx, step.name)
}
