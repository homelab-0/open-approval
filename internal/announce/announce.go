// Package announce keeps Reviewers told, through their Linked Accounts, of
// the Approval Requests they may review, and Represented Users of unknown
// Outcomes. It reads each Tenant's Audit Trail,
// which records every change in the change's own transaction, and queues a
// direct message per request and account in Postgres. Any replica sends
// what is due, rendering each message from the request's state at the time,
// and retries with backoff while the Channel fails. A Channel's trouble
// never changes a request.
package announce

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const (
	// eventBatch is how many of a Tenant's events one pass reads at most.
	eventBatch = 200
	// sendBatch is how many messages one pass sends at most.
	sendBatch = 50
	// sendTimeout bounds sending or editing one message.
	sendTimeout = 10 * time.Second
	// firstRetry and lastRetry bound the wait before trying a message again:
	// it doubles from the first to the last.
	firstRetry = 5 * time.Second
	lastRetry  = 5 * time.Minute
	// finalAttempts is how often a message about something settled is
	// tried. Editing it is best-effort: what a press may do is checked
	// when it is pressed.
	finalAttempts = 5
)

// rendered is what a message says now, and whether what it is about is
// settled, so that it will say nothing new.
type rendered struct {
	msg   channel.Message
	final bool
}

// Announcer queues and sends the Channels' messages.
type Announcer struct {
	pool      *pgxpool.Pool
	clock     clock.Clock
	policies  *policy.Live
	approvals *approval.Service
	channels  map[string]channel.Channel
	names     []string
	publicURL *url.URL
	log       *slog.Logger
}

// Deps are what an Announcer needs.
type Deps struct {
	Pool      *pgxpool.Pool
	Clock     clock.Clock
	Policies  *policy.Live
	Approvals *approval.Service
	Channels  []channel.Channel
	PublicURL *url.URL
	Log       *slog.Logger
}

// New returns an Announcer for the Channels.
func New(d Deps) *Announcer {
	a := &Announcer{
		pool: d.Pool, clock: d.Clock, policies: d.Policies, approvals: d.Approvals,
		channels: map[string]channel.Channel{}, publicURL: d.PublicURL, log: d.Log,
	}
	for _, ch := range d.Channels {
		a.channels[ch.Name()] = ch
		a.names = append(a.names, ch.Name())
	}
	return a
}

// Run queues and sends messages every poll until ctx ends.
func (a *Announcer) Run(ctx context.Context, poll time.Duration) {
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		if err := a.queue(ctx); err != nil && ctx.Err() == nil {
			a.log.Error("queueing channel messages failed", "error", err.Error())
		}
		if err := a.sendDue(ctx); err != nil && ctx.Err() == nil {
			a.log.Error("sending channel messages failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// queue reads each Tenant's events not yet read, queueing the messages
// they call for.
func (a *Announcer) queue(ctx context.Context) error {
	tenants, err := db.New(a.pool).AuditTenants(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, tenant := range tenants {
		if tenant == audit.DeploymentChain {
			continue
		}
		errs = append(errs, a.queueTenant(ctx, tenant))
	}
	return errors.Join(errs...)
}

func (a *Announcer) queueTenant(ctx context.Context, slug string) error {
	if err := db.New(a.pool).EnsureChannelCursor(ctx, slug); err != nil {
		return err
	}
	return store.BeginFunc(ctx, a.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		after, err := q.LockChannelCursor(ctx, slug)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // another replica is reading it
		}
		if err != nil {
			return err
		}
		rows, err := q.EventsAfter(ctx, db.EventsAfterParams{Tenant: slug, After: after, Max: eventBatch})
		if err != nil || len(rows) == 0 {
			return err
		}
		tenant, ok := a.policies.Current().Tenant(slug)
		for _, row := range rows {
			if !ok {
				break // a Tenant no Policy names has no one to tell
			}
			var ev audit.Event
			if err := json.Unmarshal(row.Event, &ev); err != nil {
				return fmt.Errorf("event %d of %s: %w", row.Seq, slug, err)
			}
			if err := a.handle(ctx, q, tenant, ev); err != nil {
				return err
			}
		}
		return q.AdvanceChannelCursor(ctx, db.AdvanceChannelCursorParams{Tenant: slug, Seq: rows[len(rows)-1].Seq})
	})
}

// handle queues what one event calls for.
func (a *Announcer) handle(ctx context.Context, q *db.Queries, tenant *policy.Tenant, ev audit.Event) error {
	switch ev.Type {
	case audit.ApprovalRequestCreated, audit.ApprovalRequestApproved, audit.ApprovalRequestDenied,
		audit.ApprovalRequestExpired, audit.ApprovalRequestCancelled, audit.DecisionRecorded:
		if ev.ApprovalRequestID != nil {
			return a.reconcile(ctx, q, tenant, *ev.ApprovalRequestID)
		}
	case audit.OutcomeReported, audit.OutcomeTimedOut:
		if ev.AuthorizationID != nil && (ev.Type == audit.OutcomeTimedOut || ev.Data["outcome"] == string(approval.Unknown)) {
			return a.queueOutcome(ctx, q, tenant, ev)
		}
	case audit.OutcomeSettled:
		if ev.AuthorizationID != nil {
			return q.RefreshOutcomeMessages(ctx, db.RefreshOutcomeMessagesParams{AuthorizationID: ev.AuthorizationID, Now: a.clock.Now()})
		}
	case audit.PolicyLoaded, audit.LinkedAccountLinked, audit.LinkedAccountUnlinked:
		// Who may review, and who can be told, may have changed for every
		// pending request.
		pending, err := q.ListTenantPending(ctx, db.ListTenantPendingParams{Tenant: tenant.Slug, Now: a.clock.Now()})
		if err != nil {
			return err
		}
		for _, p := range pending {
			if err := a.reconcile(ctx, q, tenant, p.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// reconcile asks for every message about a request to be rendered again,
// and, while it is pending, queues one for each account of its eligible
// Reviewers that has none.
func (a *Announcer) reconcile(ctx context.Context, q *db.Queries, tenant *policy.Tenant, id uuid.UUID) error {
	now := a.clock.Now()
	if err := q.RefreshRequestMessages(ctx, db.RefreshRequestMessagesParams{ApprovalRequestID: &id, Now: now}); err != nil {
		return err
	}
	ann, err := a.approvals.Announcement(ctx, tenant, id)
	if errors.Is(err, approval.ErrNotFound) {
		return nil
	}
	if err != nil || ann.State != approval.StatePending {
		return err
	}
	for _, reviewer := range ann.Reviewers {
		accounts, err := q.ActiveLinkedAccountsOf(ctx, db.ActiveLinkedAccountsOfParams{Tenant: tenant.Slug, Person: reviewer, Channels: a.names})
		if err != nil {
			return err
		}
		for _, la := range accounts {
			if err := q.QueueRequestMessage(ctx, db.QueueRequestMessageParams{
				ID: uuid.New(), Tenant: tenant.Slug, ApprovalRequestID: &id, LinkedAccountID: la.ID, Now: now,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// queueOutcome queues a message about the event's unknown Outcome to each
// account of its Represented User, if it has one.
func (a *Announcer) queueOutcome(ctx context.Context, q *db.Queries, tenant *policy.Tenant, ev audit.Event) error {
	accounts, err := q.ActiveLinkedAccountsOf(ctx, db.ActiveLinkedAccountsOfParams{Tenant: tenant.Slug, Person: ev.RepresentedUser, Channels: a.names})
	if err != nil {
		return err
	}
	now := a.clock.Now()
	for _, la := range accounts {
		if err := q.QueueOutcomeMessage(ctx, db.QueueOutcomeMessageParams{
			ID: uuid.New(), Tenant: tenant.Slug, AuthorizationID: ev.AuthorizationID, LinkedAccountID: la.ID, Now: now,
		}); err != nil {
			return err
		}
	}
	return nil
}

// sendDue sends the messages due, oldest first.
func (a *Announcer) sendDue(ctx context.Context) error {
	for range sendBatch {
		sent, err := a.sendOne(ctx)
		if err != nil || !sent {
			return err
		}
	}
	return nil
}

// sendOne sends the message due longest, if any, and says whether there was
// one.
func (a *Announcer) sendOne(ctx context.Context) (found bool, err error) {
	err = store.BeginFunc(ctx, a.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		now := a.clock.Now()
		row, err := q.ClaimDueMessage(ctx, db.ClaimDueMessageParams{Now: now, Channels: a.names})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		m, la := row.ChannelMessage, row.LinkedAccount
		r, ok, err := a.render(ctx, q, m, la)
		switch {
		case err != nil:
			return err
		case !ok:
			return q.AbandonMessage(ctx, db.AbandonMessageParams{ID: m.ID, Version: m.Version})
		}
		sctx, cancel := context.WithTimeout(ctx, sendTimeout)
		defer cancel()
		ch := a.channels[la.Channel]
		ref := channel.MessageRef{ConversationID: deref(m.ConversationID), MessageID: deref(m.MessageID)}
		if m.MessageID == nil {
			ref, err = ch.DirectMessage(sctx, la.PlatformUserID, r.msg)
		} else {
			err = ch.UpdateMessage(sctx, ref, r.msg)
		}
		if err != nil {
			a.log.Warn("channel message failed", "channel", la.Channel, "attempt", m.Attempts+1, "error", err.Error())
			if errors.Is(err, channel.ErrUndeliverable) {
				if err := q.MarkAccountUndeliverable(ctx, db.MarkAccountUndeliverableParams{ID: la.ID, Now: now}); err != nil {
					return err
				}
			}
			if r.final && m.Attempts+1 >= finalAttempts {
				return q.AbandonMessage(ctx, db.AbandonMessageParams{ID: m.ID, Version: m.Version})
			}
			return q.RetryMessage(ctx, db.RetryMessageParams{ID: m.ID, NextAttemptAt: now.Add(backoff(m.Attempts))})
		}
		if la.UndeliverableSince != nil {
			if err := q.MarkAccountReachable(ctx, la.ID); err != nil {
				return err
			}
		}
		return q.MarkMessageSent(ctx, db.MarkMessageSentParams{
			ID: m.ID, Version: m.Version, ConversationID: &ref.ConversationID, MessageID: &ref.MessageID,
		})
	})
	return found, err
}

// render is what a message says now. ok is false when nothing is worth
// sending: what it is about is gone from the Policy or the database, or was
// settled before its first message went out.
func (a *Announcer) render(ctx context.Context, q *db.Queries, m db.ChannelMessage, la db.LinkedAccount) (rendered, bool, error) {
	tenant, found := a.policies.Current().Tenant(m.Tenant)
	switch {
	case !found:
		return rendered{}, false, nil
	case m.AuthorizationID != nil:
		return a.renderOutcome(ctx, tenant, m, la)
	case m.ApprovalRequestID != nil:
		return a.renderRequest(ctx, q, tenant, m, la)
	}
	return rendered{}, false, nil
}

// renderOutcome is what a message about an unknown Outcome says now.
func (a *Announcer) renderOutcome(ctx context.Context, tenant *policy.Tenant, m db.ChannelMessage, la db.LinkedAccount) (rendered, bool, error) {
	o, err := a.approvals.Outcome(ctx, tenant, la.Person, *m.AuthorizationID)
	if errors.Is(err, approval.ErrNotFound) {
		return rendered{}, false, nil
	}
	if err != nil {
		return rendered{}, false, err
	}
	if m.MessageID == nil && (!o.Unsettled || la.RevokedAt != nil) {
		return rendered{}, false, nil
	}
	return rendered{msg: outcomeMessage(o, a.publicURL), final: !o.Unsettled}, true, nil
}

// renderRequest is what a message about a request says now.
func (a *Announcer) renderRequest(ctx context.Context, q *db.Queries, tenant *policy.Tenant, m db.ChannelMessage, la db.LinkedAccount) (rendered, bool, error) {
	ann, err := a.approvals.Announcement(ctx, tenant, *m.ApprovalRequestID)
	if errors.Is(err, approval.ErrNotFound) {
		return rendered{}, false, nil
	}
	if err != nil {
		return rendered{}, false, err
	}
	if m.MessageID == nil && (ann.State != approval.StatePending || la.RevokedAt != nil) {
		return rendered{}, false, nil
	}
	var verdicts map[approval.Verdict]string
	if ann.ChannelDecisions && la.RevokedAt == nil && ann.MayDecide(la.Person) {
		if verdicts, err = a.handles(ctx, q, m.Tenant, ann); err != nil {
			return rendered{}, false, err
		}
	}
	return rendered{msg: requestMessage(ann, la.Person, verdicts, a.publicURL), final: ann.State != approval.StatePending}, true, nil
}

// handles issues the Approve and Deny buttons' handles for a request, as
// it is now.
func (a *Announcer) handles(ctx context.Context, q *db.Queries, tenant string, ann approval.Announcement) (map[approval.Verdict]string, error) {
	out := map[approval.Verdict]string{}
	for _, v := range []approval.Verdict{approval.Approve, approval.Deny} {
		h := randomHandle()
		if err := q.InsertChannelHandle(ctx, db.InsertChannelHandleParams{
			Handle: h, Tenant: tenant, ApprovalRequestID: ann.ID, Verdict: string(v),
			DigestVersion: int32(ann.Digest.Version), Digest: ann.Digest.Value, //nolint:gosec // digest versions are small
			PolicyVersion: ann.PolicyVersion, CreatedAt: a.clock.Now(),
		}); err != nil {
			return nil, err
		}
		out[v] = h
	}
	return out, nil
}

// randomHandle is an opaque, unguessable button handle.
func randomHandle() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// backoff is how long to wait after a message's attempts failed.
func backoff(attempts int32) time.Duration {
	d := firstRetry
	for range attempts {
		d *= 2
		if d >= lastRetry {
			return lastRetry
		}
	}
	return d
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
