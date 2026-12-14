// Package audit writes and verifies open-approval's audit trail (ADR-0004).
//
// Every event is appended in the transaction of the change it records, so a
// change never lacks its event and a rolled-back change leaves none. Each
// Tenant's events form a hash chain:
//
//	hash = SHA-256(prev_hash || JCS(event))
//
// with appends serialized per Tenant. Verify recomputes the chain and reports
// the first broken link. Events never hold an Invocation's input or preview,
// tokens, cookies or anything a gateway marked redacted: only its digest.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// SchemaVersion is the version of the event envelope.
const SchemaVersion = 1

// EventType is an event's type from the spec's closed list.
type EventType string

// Event types recorded so far. Later work adds its own through Append.
const (
	ApprovalRequestCreated   EventType = "approval_request.created"
	ApprovalRequestRefused   EventType = "approval_request.refused"
	ApprovalRequestExpired   EventType = "approval_request.expired"
	AuthorizationDenied      EventType = "authorization.denied"
	AuthorizationAllowed     EventType = "authorization.allowed"
	ApprovalRequestApproved  EventType = "approval_request.approved"
	ApprovalRequestDenied    EventType = "approval_request.denied"
	ApprovalRequestCancelled EventType = "approval_request.cancelled"
	DecisionRecorded         EventType = "decision.recorded"
	DecisionRefused          EventType = "decision.refused"
	GrantIssued              EventType = "grant.issued"
	GrantConsumed            EventType = "grant.consumed"
	GrantExpired             EventType = "grant.expired"
	GrantRevoked             EventType = "grant.revoked"
	RuntimeKillSwitch        EventType = "runtime.kill_switch"
	OutcomeReported          EventType = "outcome.reported"
	OutcomeTimedOut          EventType = "outcome.timed_out"
	OutcomeSettled           EventType = "outcome.settled"
	SessionLogin             EventType = "session.login"
	SessionLoginRefused      EventType = "session.login_refused"
	SessionLogout            EventType = "session.logout"
	PolicyLoaded             EventType = "policy.loaded"
	PolicyRejected           EventType = "policy.rejected"
)

// DeploymentChain is the chain for events that belong to no Tenant, such as
// a refused sign-in by someone no Policy names. It cannot collide with a
// Tenant slug, which never starts with an underscore.
const DeploymentChain = "_deployment"

// ActorKind is what kind of party caused an event.
type ActorKind string

// Actor kinds.
const (
	ActorPerson        ActorKind = "person"
	ActorIntegration   ActorKind = "integration"
	ActorRuntime       ActorKind = "runtime"
	ActorLinkedAccount ActorKind = "linked_account"
	// ActorSystem is open-approval itself, for example expiring a request.
	ActorSystem ActorKind = "system"
	// ActorOIDCSubject is someone the deployment's issuer vouched for but no
	// Policy names; the id is their subject.
	ActorOIDCSubject ActorKind = "oidc_subject"
)

// Event is the one envelope every audit event uses. Requester, Represented
// User and Reviewer are always separate fields.
type Event struct {
	ID            uuid.UUID `json:"id"`
	Tenant        string    `json:"tenant"`
	Seq           int64     `json:"seq"`
	Type          EventType `json:"type"`
	OccurredAt    time.Time `json:"occurred_at"`
	SchemaVersion int       `json:"schema_version"`

	Actor Actor `json:"actor"`
	// Requester is the Runtime that raised the Approval Request.
	Requester string `json:"requester,omitempty"`
	// RepresentedUser and Reviewer are Policy handles.
	RepresentedUser string `json:"represented_user,omitempty"`
	Reviewer        string `json:"reviewer,omitempty"`
	Integration     string `json:"integration,omitempty"`

	ApprovalRequestID *uuid.UUID `json:"approval_request_id,omitempty"`
	GrantID           *uuid.UUID `json:"grant_id,omitempty"`
	AuthorizationID   *uuid.UUID `json:"authorization_id,omitempty"`
	PolicyVersion     *int64     `json:"policy_version,omitempty"`

	Scope  *Scope  `json:"scope,omitempty"`
	Digest *Digest `json:"digest,omitempty"`
	Code   string  `json:"code,omitempty"`
	Reason string  `json:"reason,omitempty"`

	Provenance *Provenance `json:"provenance,omitempty"`
	// Data holds what is particular to the event's type, such as a
	// Decision's verdict or a reported Outcome.
	Data map[string]string `json:"data,omitempty"`
}

// Actor is who caused the event.
type Actor struct {
	Kind ActorKind `json:"kind"`
	ID   string    `json:"id"`
}

// Scope is what the event concerns. Connection and Account are the provider
// connection and the account behind it.
type Scope struct {
	Connection string `json:"connection,omitempty"`
	Account    string `json:"account,omitempty"`
	Action     string `json:"action,omitempty"`
	Resource   string `json:"resource,omitempty"`
	Permission string `json:"permission,omitempty"`
}

// Digest identifies an Invocation without revealing its input.
type Digest struct {
	Version int    `json:"version"`
	Value   string `json:"value"`
}

// Provenance records where a Decision was made.
type Provenance struct {
	Via             string `json:"via"`
	PlatformUserID  string `json:"platform_user_id,omitempty"`
	InteractionID   string `json:"interaction_id,omitempty"`
	ConversationID  string `json:"conversation_id,omitempty"`
	LinkedAccountID string `json:"linked_account_id,omitempty"`
}

var genesis = make([]byte, sha256.Size)

// Append adds ev to its Tenant's chain using q, which must belong to the
// transaction of the change ev records. It sets the event's id, position and
// schema version. Callers set OccurredAt from the service's Clock.
func Append(ctx context.Context, q *db.Queries, ev Event) error {
	if ev.Tenant == "" || ev.Type == "" || ev.OccurredAt.IsZero() {
		return errors.New("audit: an event needs a tenant, a type and a time")
	}
	if err := q.LockAuditChain(ctx, ev.Tenant); err != nil {
		return fmt.Errorf("audit: lock chain: %w", err)
	}
	prev, seq := genesis, int64(1)
	head, err := q.AuditChainHead(ctx, ev.Tenant)
	switch {
	case err == nil:
		prev, seq = head.Hash, head.Seq+1
	case !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("audit: read chain head: %w", err)
	}
	ev.ID = uuid.Must(uuid.NewV7())
	ev.Seq = seq
	ev.SchemaVersion = SchemaVersion
	// Postgres keeps microseconds; the event must match its column exactly.
	ev.OccurredAt = ev.OccurredAt.UTC().Truncate(time.Microsecond)

	raw, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("audit: encode: %w", err)
	}
	hash, err := chainHash(prev, raw)
	if err != nil {
		return err
	}
	if err := q.InsertAuditEvent(ctx, db.InsertAuditEventParams{
		ID: ev.ID, Tenant: ev.Tenant, Seq: ev.Seq, Type: string(ev.Type), OccurredAt: ev.OccurredAt,
		ApprovalRequestID: ev.ApprovalRequestID, Event: raw, PrevHash: prev, Hash: hash,
	}); err != nil {
		return fmt.Errorf("audit: append: %w", err)
	}
	return nil
}

// chainHash is SHA-256(prev || JCS(event)).
func chainHash(prev, event []byte) ([]byte, error) {
	canonical, err := jcs.Transform(event)
	if err != nil {
		return nil, fmt.Errorf("audit: canonicalize: %w", err)
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(canonical)
	return h.Sum(nil), nil
}

// Report summarizes a verified trail.
type Report struct {
	Tenants int
	Events  int64
}

// BrokenLinkError is the first place a Tenant's chain fails to verify.
type BrokenLinkError struct {
	Tenant string
	Seq    int64
	Reason string
}

func (e *BrokenLinkError) Error() string {
	return fmt.Sprintf("tenant %q: chain broken at seq %d: %s", e.Tenant, e.Seq, e.Reason)
}

const verifyBatch = 1000

// Verify walks every Tenant's chain from its start, recomputing each hash. It
// returns a *BrokenLinkError for the first link that does not verify.
//
// The chain alone cannot show that its newest events, or a whole Tenant's,
// were deleted: what remains is still a valid chain. Comparing against chain
// heads anchored outside the table (ADR-0004's hourly anchor) closes that gap.
func Verify(ctx context.Context, q *db.Queries) (Report, error) {
	tenants, err := q.AuditTenants(ctx)
	if err != nil {
		return Report{}, err
	}
	var rep Report
	for _, tenant := range tenants {
		rep.Tenants++
		prev, want := genesis, int64(1)
		for {
			rows, err := q.AuditEventsAfter(ctx, db.AuditEventsAfterParams{Tenant: tenant, After: want - 1, Max: verifyBatch})
			if err != nil {
				return rep, err
			}
			for _, row := range rows {
				broken := func(reason string) error {
					return &BrokenLinkError{Tenant: tenant, Seq: want, Reason: reason}
				}
				if row.Seq != want {
					return rep, broken(fmt.Sprintf("event missing (next stored event is seq %d)", row.Seq))
				}
				if !bytes.Equal(row.PrevHash, prev) {
					return rep, broken("prev_hash does not match the previous event's hash")
				}
				if !matchesColumns(row) {
					return rep, broken("the event does not match its stored columns")
				}
				hash, err := chainHash(prev, row.Event)
				if err != nil {
					return rep, broken(err.Error())
				}
				if !bytes.Equal(hash, row.Hash) {
					return rep, broken("the event's content does not match its hash")
				}
				prev, want = row.Hash, want+1
				rep.Events++
			}
			if len(rows) < verifyBatch {
				break
			}
		}
	}
	return rep, nil
}

// matchesColumns reports whether the columns stored beside an event, which
// the hash does not cover, agree with the event it does.
func matchesColumns(row db.AuditEvent) bool {
	var ev Event
	if err := json.Unmarshal(row.Event, &ev); err != nil {
		return false
	}
	sameRequest := (ev.ApprovalRequestID == nil) == (row.ApprovalRequestID == nil) &&
		(ev.ApprovalRequestID == nil || *ev.ApprovalRequestID == *row.ApprovalRequestID)
	return ev.ID == row.ID && ev.Tenant == row.Tenant && ev.Seq == row.Seq &&
		string(ev.Type) == row.Type && ev.OccurredAt.Equal(row.OccurredAt) && sameRequest
}
