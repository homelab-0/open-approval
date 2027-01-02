package approval

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store"
)

// ErrOperationConflict intentionally reveals neither the prior operation
// nor the owner of a dispatch.
var ErrOperationConflict = errors.New("protected operation conflict")

type operation struct {
	key           string
	request       *uuid.UUID
	authorization *uuid.UUID
	dispatched    *time.Time
}

// Enrollment changes the writer, never the namespace of an operation
// key. Serialize both contracts, including calls for different Runtimes.
// Keep the older ledger authoritative even after its history is pruned.
func lockOperationKey(ctx context.Context, tx pgx.Tx, integration, key string, enrolled bool) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,1))`, integration+"|"+key); err != nil {
		return err
	}
	var used bool
	var err error
	if enrolled {
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM protected_operations WHERE integration=$1 AND key_hash=$2)`, integration, key).Scan(&used)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM authorization_operations WHERE integration=$1 AND operation_key_hash=$2)
 OR EXISTS(SELECT FROM review_operations WHERE integration=$1 AND operation_key_hash=$2)`, integration, key).Scan(&used)
	}
	if err != nil {
		return err
	}
	if used {
		return ErrOperationConflict
	}
	return nil
}

// claim runs under both the registration and Runtime locks. The unique key
// also serializes substitutions from a different Runtime on another replica.
func (p *protectedAttempt) claim(ctx context.Context, op string) (operation, error) {
	c := p.call
	key := protected.Hash(c.Key)
	if err := lockOperationKey(ctx, p.tx, p.integ.ID, key, false); err != nil {
		return operation{}, err
	}
	if err := p.recordAttempt(ctx, op); err != nil {
		return operation{}, err
	}
	// A dispatch or result check must present the original authorization key.
	action := op
	if op == "dispatch" || op == "result" {
		action = "authorizations"
	}
	signature := protected.Hash([]string{action, p.authority, p.invocation, c.RequestID.String()})
	if action == op {
		_, err := p.tx.Exec(ctx, `INSERT INTO protected_operations(integration,key_hash,signature) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, p.integ.ID, key, signature)
		if err != nil {
			return operation{}, err
		}
	}
	var saved string
	o := operation{key: key}
	err := p.tx.QueryRow(ctx, `SELECT signature,request_id,authorization_id,dispatched_at FROM protected_operations
 WHERE integration=$1 AND key_hash=$2 FOR UPDATE`, p.integ.ID, key).Scan(&saved, &o.request, &o.authorization, &o.dispatched)
	if errors.Is(err, pgx.ErrNoRows) {
		return operation{}, ErrNotPermitted
	}
	if err != nil {
		return operation{}, err
	}
	if saved != signature {
		return operation{}, ErrOperationConflict
	}
	if action != op && (o.authorization == nil || *o.authorization != c.AuthorizationID) {
		return operation{}, ErrNotPermitted
	}
	return o, nil
}

func (s *Service) runProtected(ctx context.Context, p *protectedAttempt, op string) (protected.Reply, error) {
	o, err := p.claim(ctx, op)
	if err != nil {
		return protected.Reply{}, err
	}
	switch op {
	case "status", "cancel":
		reply, err := p.status(ctx, p.call.RequestID)
		if err != nil || op == "status" {
			return reply, err
		}
		row, err := s.CancelAsIntegration(store.WithTx(ctx, p.tx), p.integ, p.call.RequestID)
		var settled *NotPendingError
		if errors.As(err, &settled) {
			return protected.Reply{}, ErrNotPermitted
		}
		reply.State = string(row.State)
		return reply, err
	case "approval-requests", "authorizations", "dispatch", "result":
		if o.authorization != nil {
			return p.recover(ctx, o, op)
		}
		if o.request != nil {
			return p.status(ctx, *o.request)
		}
	default:
		return protected.Reply{}, ErrNotPermitted
	}

	// Only a new admission can settle stale requests. Status, cancellation,
	// recovery and dispatch never open work or change an unrelated request.
	if err := s.settleStale(ctx, p.q, p.attempt); err != nil {
		return protected.Reply{}, err
	}
	if op == "authorizations" {
		auth, ok, err := s.useGrant(ctx, p.q, p.attempt)
		if err != nil {
			return protected.Reply{}, err
		}
		if ok {
			_, err = p.tx.Exec(ctx, `UPDATE protected_operations SET authorization_id=$3 WHERE integration=$1 AND key_hash=$2`, p.integ.ID, o.key, auth.ID)
			return protected.Reply{AuthorizationID: auth.ID, OutcomeDueBy: auth.OutcomeDueBy}, err
		}
	}
	if err := s.open(ctx, p.q, p.attempt); err != nil {
		return protected.Reply{}, err
	}
	if p.refusal != nil {
		return protected.Reply{}, ErrNotPermitted
	}
	if err := p.saveRequest(ctx); err != nil {
		return protected.Reply{}, err
	}
	_, err = p.tx.Exec(ctx, `UPDATE protected_operations SET request_id=$3 WHERE integration=$1 AND key_hash=$2`, p.integ.ID, o.key, p.req.ID)
	if err != nil {
		return protected.Reply{}, err
	}
	return p.status(ctx, p.req.ID)
}

func (p *protectedAttempt) saveRequest(ctx context.Context) error {
	if !p.created {
		return nil
	}
	b := p.rt.Workload
	_, err := p.tx.Exec(ctx, `INSERT INTO protected_requests
 (request_id,authority,invocation,delegation_id,runtime_name,origin,gate_id,binding_id,assignment_revision,gateway,gateway_route)
 VALUES($1,$2,$3,NULLIF($4,'')::uuid,$5,$6,$7,$8,$9,NULLIF($10,''),NULLIF($11,''))`,
		p.req.ID, p.authority, p.invocation, p.inv.delegationID, p.rt.Name, b.Origin, p.integ.GateID, b.ID, b.Revision, b.Gateway, b.GatewayRoute)
	return err
}

// Recovery never returns a dispatch permit. It must still be the original
// authority and eligible Grant, even when that Grant was consumed by this
// Authorization. A write whose outcome is uncertain cannot be retried.
func (p *protectedAttempt) recover(ctx context.Context, o operation, op string) (protected.Reply, error) {
	var grant uuid.UUID
	var due *time.Time
	var reported bool
	err := p.tx.QueryRow(ctx, `SELECT a.grant_id,a.outcome_due_by,a.outcome IS NOT NULL
 FROM authorizations a JOIN grants g ON g.id=a.grant_id JOIN protected_requests r ON r.request_id=g.approval_request_id
 WHERE a.id=$1 AND a.integration=$2 AND a.runtime_id=$3 AND NOT a.replay_blocked AND r.authority=$4 AND a.digest=$5`,
		*o.authorization, p.integ.ID, p.rt.ID, p.authority, p.inv.Digest.Value).Scan(&grant, &due, &reported)
	if errors.Is(err, pgx.ErrNoRows) {
		return protected.Reply{}, ErrNotPermitted
	}
	if err != nil {
		return protected.Reply{}, err
	}
	g, err := p.q.GetGrant(ctx, grant)
	if err != nil {
		return protected.Reply{}, err
	}
	if g.OneTime && g.State == string(GrantConsumed) {
		g.State = string(GrantActive)
	}
	if !matches(g, p.inv) || p.invalidation(g) != "" || due != nil && !p.now.Before(*due) {
		return protected.Reply{}, ErrNotPermitted
	}
	if err := p.currentReview(ctx, p.q, g); err != nil {
		return protected.Reply{}, err
	}
	switch op {
	case "dispatch":
		if o.dispatched != nil || reported {
			return protected.Reply{}, ErrOperationConflict
		}
		tag, err := p.tx.Exec(ctx, `UPDATE protected_operations SET dispatched_at=$2 WHERE authorization_id=$1 AND dispatched_at IS NULL`, *o.authorization, p.now)
		if err != nil {
			return protected.Reply{}, err
		}
		if tag.RowsAffected() != 1 {
			return protected.Reply{}, ErrOperationConflict
		}
	case "result":
		if o.dispatched == nil {
			return protected.Reply{}, ErrNotPermitted
		}
	}
	return protected.Reply{AuthorizationID: *o.authorization, OutcomeDueBy: due}, nil
}

// For shared calls, claim the single confirmation once across replicas.
// Dispatch and result must present the same evidence, key and Invocation.
// The normal operation lookup still requires the original Authorization.
func (p *protectedAttempt) recordAttempt(ctx context.Context, op string) error {
	c := p.call
	shared := c.Evidence.Gateway != ""
	stage := shared && op != "authorizations"
	if stage {
		op = "authorizations"
		c.AuthorizationID = uuid.Nil
	}
	code := protected.Hash([]string{op, protected.Hash(c)})
	if !stage {
		tag, err := p.tx.Exec(ctx, `INSERT INTO protected_attempts VALUES($1,$2,$3,$4)
 ON CONFLICT (integration,attempt_id) DO NOTHING`, p.integ.ID, c.Evidence.Attempt, code, c.Evidence.Expires)
		if err != nil || tag.RowsAffected() == 1 {
			return err
		}
		if shared {
			return ErrOperationConflict
		}
	}
	var same bool
	err := p.tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM protected_attempts WHERE integration=$1 AND attempt_id=$2 AND signature=$3)`, p.integ.ID, c.Evidence.Attempt, code).Scan(&same)
	if err != nil {
		return err
	}
	if !same {
		return ErrOperationConflict
	}
	return nil
}
