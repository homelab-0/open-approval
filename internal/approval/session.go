package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/workload"
	sa "github.com/homelab-0/open-approval/sessionauthority"
)

// Keep transport failures distinct from an explicit refusal. The protected
// API maps this error to 503 without exposing the peer or its response.
var errSessionUnavailable = errors.New("session authority unavailable")

// SessionAuthority is an outbound-only peer. Its SVID is never accepted on
// the Gate listener. A fresh nonce binds every answer to a direct lookup.
type SessionAuthority struct {
	id, endpoint string
	verifier     workload.Verifier
	transport    *http.Transport
}

func NewSessionAuthority(v workload.Verifier, id, origin string) (*SessionAuthority, error) {
	cfg, err := v.ClientTLS(id)
	if err != nil {
		return nil, err
	}
	return &SessionAuthority{id: id, endpoint: origin + protected.SessionPath, verifier: v, transport: &http.Transport{
		DialContext: workload.PeerDialer(nil), TLSClientConfig: cfg, DisableCompression: true, IdleConnTimeout: 30 * time.Second,
	}}, nil
}

func (s *SessionAuthority) Close() { s.transport.CloseIdleConnections() }

func (s *SessionAuthority) lookup(ctx context.Context, b *policy.InteractiveBinding, session, attempt uuid.UUID) (protected.SessionAnswer, error) {
	var a protected.SessionAnswer
	if s == nil || b == nil || s.id != b.Authority || !s.verifier.Ready() {
		return a, ErrNotPermitted
	}
	q := protected.SessionQuery{Session: session, Attempt: attempt, Nonce: uuid.New()}
	raw, err := json.Marshal(q)
	if err != nil {
		return a, ErrNotPermitted
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", s.endpoint, bytes.NewReader(raw))
	if err != nil {
		return a, ErrNotPermitted
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.transport.RoundTrip(req)
	if err != nil {
		return a, errSessionUnavailable
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 8193))
	if err != nil || res.StatusCode >= http.StatusInternalServerError {
		return a, errSessionUnavailable
	}
	now := time.Now()
	if len(body) > 8192 || res.StatusCode != http.StatusOK || !s.verifier.VerifyServer(res.TLS, s.id) ||
		protected.Decode(body, &a) != nil || a.SessionQuery != q || a.Issuer != b.Issuer || a.Subject != b.Subject || a.ClientID != b.ClientID ||
		a.Verified.After(now) || !now.Before(a.Expires) || a.Expires.Sub(a.Verified) > protected.ProofLifetime {
		return protected.SessionAnswer{}, ErrNotPermitted
	}
	return a, nil
}

func (s *Service) liveSession(ctx context.Context, p *protectedAttempt, op string) error {
	e := p.call.Evidence
	if e.Session == nil {
		return nil
	}
	answer, err := s.opts.Sessions.lookup(ctx, p.rt.Workload.Interactive, *e.Session, e.Attempt)
	if err != nil {
		return err
	}
	if answer.State == "ended" {
		return &endedSession{p.integ.Tenant, p.rt, *e.Session}
	}
	if answer.State != "active" {
		return ErrNotPermitted
	}
	expected := sa.Intent{Tenant: p.integ.Tenant.Slug, Integration: p.integ.ID, Gate: p.integ.GateID, Audience: e.Audience,
		Origin: e.Origin, Binding: e.Binding, Revision: e.Revision, Delegation: e.DelegationID, Operation: op, Key: p.call.Key,
		RequestID: p.call.RequestID, AuthorizationID: p.call.AuthorizationID, Invocation: p.call.Invocation, EffectivePermission: string(p.perm)}
	if e.Gateway != "" {
		// One confirmation spans the initial authorization and its guarded
		// dispatch and result checks. claim also checks the exact Authorization.
		expected.Gateway, expected.GatewayRoute, expected.Reference = e.Gateway, e.GatewayRoute, e.Reference
		expected.Operation = "authorizations"
		expected.AuthorizationID = uuid.Nil
	}
	p.proofUntil = answer.Expires
	if answer.Binding != protected.Hash(expected) {
		return ErrNotPermitted
	}
	return nil
}

// A session ID cannot move between authorities, subjects or people. Serialize
// admission and Grant use with confirmed termination across all replicas.
func (p *protectedAttempt) lockSession(ctx context.Context) error {
	t, b := p.integ.Tenant, p.rt.Workload.Interactive
	person, active, err := t.CurrentPerson(ctx, p.q, p.rt.Person)
	if err != nil {
		return err
	}
	if !active {
		return ErrNotPermitted
	}
	id := *p.inv.session
	binding := protected.Hash(b)
	_, err = p.tx.Exec(ctx, `INSERT INTO originating_sessions(id,tenant,authority,person_id,binding)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, id, t.Slug, b.Authority, person, binding)
	if err != nil {
		return err
	}
	var ok bool
	err = p.tx.QueryRow(ctx, `SELECT ended_at IS NULL AND tenant=$2 AND authority=$3 AND person_id=$4 AND binding=$5
 FROM originating_sessions WHERE id=$1 FOR UPDATE`, id, t.Slug, b.Authority, person, binding).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotPermitted
	}
	return nil
}

// Return the authenticated observation through the transaction boundary.
// Never commit a tentative dispatch, authorization or disclosure to record
// a logout. The tombstone and its effects commit together after rollback.
type endedSession struct {
	tenant *policy.Tenant
	rt     *policy.Runtime
	id     uuid.UUID
}

func (*endedSession) Error() string { return "originating session ended" }

func (s *Service) finishSessionCheck(ctx context.Context, err, refusal error) error {
	var ended *endedSession
	if !errors.As(err, &ended) {
		return err
	}
	// Complete a confirmed logout even when the caller abandons the wait.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.endSession(ctx, ended); err != nil {
		return err
	}
	return refusal
}

func (s *Service) endSession(ctx context.Context, ended *endedSession) error {
	t, id, rt := ended.tenant, ended.id, ended.rt
	b := rt.Workload.Interactive
	return store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if current, err := t.CurrentRegistration(ctx, q); err != nil || !current {
			return err
		}
		person, active, err := t.CurrentPerson(ctx, q, rt.Person)
		if err != nil || !active {
			return err
		}
		now := s.clock.Now()
		tag, err := tx.Exec(ctx, `INSERT INTO originating_sessions AS s (id,tenant,authority,person_id,binding,ended_at)
 VALUES ($1,$2,$3,$4,$5,$6)
 ON CONFLICT(id) DO UPDATE SET ended_at=excluded.ended_at
 WHERE s.ended_at IS NULL AND s.tenant=excluded.tenant AND s.binding=excluded.binding
 AND s.person_id=excluded.person_id`, id, t.Slug, b.Authority, person, protected.Hash(b), now)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		requests, err := q.CancelSessionRequests(ctx, db.CancelSessionRequestsParams{SessionID: id, Now: now})
		if err != nil {
			return err
		}
		grants, err := q.RevokeSessionGrants(ctx, db.RevokeSessionGrantsParams{SessionID: id, Now: now})
		if err != nil {
			return err
		}
		closed, err := q.BlockSessionReplay(ctx, db.BlockSessionReplayParams{SessionID: id, Now: now})
		if err != nil {
			return err
		}
		actor := audit.Actor{Kind: audit.ActorSystem, ID: "session-authority"}
		for _, ev := range audit.CancelledDispatches(closed, audit.Event{Actor: actor, OccurredAt: now, Reason: "Originating Session ended"}) {
			if err := audit.Append(ctx, q, ev); err != nil {
				return err
			}
		}
		record := func(ev audit.Event) error {
			ev.Reason = "Originating Session ended"
			ev.Data = map[string]string{"session_ref": protected.Hash(id)}
			return audit.Append(ctx, q, ev)
		}
		if err := record(audit.Event{Type: audit.OriginatingSessionEnded, Actor: actor, Tenant: t.Slug, OccurredAt: now, RepresentedUser: rt.Person, PolicyVersion: policyVersion(t)}); err != nil {
			return err
		}
		for _, r := range requests {
			if err := record(requestEvent(r, audit.ApprovalRequestCancelled, now, actor, t)); err != nil {
				return err
			}
		}
		for _, g := range grants {
			if err := record(grantEvent(g, audit.GrantRevoked, now, actor, t)); err != nil {
				return err
			}
		}
		return nil
	})
}

// Check idle sessions as well as interactive operations. No transaction or
// database connection is held while waiting for this background lookup.
// Failure to reach the authority never substitutes for confirmed logout.
func (s *Service) sweepSessions(ctx context.Context, policies *policy.Set, now time.Time) error {
	if s.opts.Sessions == nil {
		return nil
	}
	sessions, err := db.New(s.pool).SessionsToCheck(ctx, now)
	if err != nil {
		return err
	}
	var workers sync.WaitGroup
	limit := make(chan struct{}, 8)
	errs := make([]error, len(sessions))
	var last uuid.UUID
	for i, item := range sessions {
		if item.ID == last {
			continue
		}
		t, ok := policies.Tenant(item.Tenant)
		if !ok {
			continue
		}
		rt, ok := t.Runtime(item.Integration, item.RuntimeID)
		if !ok || rt.Workload == nil || rt.Workload.Interactive == nil || protected.Hash(rt.Workload.Interactive) != item.Binding {
			continue
		}
		last = item.ID
		select {
		case <-ctx.Done():
			workers.Wait()
			return ctx.Err()
		case limit <- struct{}{}:
		}
		workers.Go(func() {
			defer func() { <-limit }()
			answer, err := s.opts.Sessions.lookup(ctx, rt.Workload.Interactive, item.ID, uuid.Nil)
			if err == nil && answer.State == "ended" {
				errs[i] = s.endSession(ctx, &endedSession{t, rt, item.ID})
			}
		})
	}
	workers.Wait()
	return errors.Join(errs...)
}

// A recorded Decision remains history. To use or recover interactive
// authority the actual approvers must still meet today's requirements
// for this Invocation, including the current IdP Reviewer roles.
func (a *attempt) currentReview(ctx context.Context, q *db.Queries, g db.Grant) error {
	if a.inv.session == nil {
		return nil
	}
	decisions, err := q.ListDecisions(ctx, g.ApprovalRequestID)
	if err != nil {
		return err
	}
	t, err := a.integ.Tenant.LockRoles(ctx, q)
	if err != nil {
		return err
	}
	review, ok := t.Review(policy.Invocation{
		Integration: a.integ.ID, Runtime: a.rt.ID, RepresentedUser: a.rt.Person,
		Connection: a.inv.Connection.ID, Action: a.inv.Action.ID, Permission: a.perm,
	}, approvedBy(decisions))
	if !ok || review.Unmet() != 0 {
		return ErrNotPermitted
	}
	return nil
}
