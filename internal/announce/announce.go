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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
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
	// tried, for about an hour. Editing it is best-effort: what a press may
	// do is checked when it is pressed.
	finalAttempts = 16
)

// Kinds of message, as channel_messages records them.
const (
	kindRequest        = "request"
	kindOutcomeUnknown = "outcome_unknown"
	kindDecision       = "decision"
)

// rendered is what a message says now, and whether what it is about is
// settled, so that it will say nothing new.
type rendered struct {
	msg   channel.Message
	final bool
	// buttons are the handles of its Approve and Deny buttons, by verdict,
	// kept once it is sent with the digest and Policy version shown.
	buttons       map[approval.Verdict]string
	digest        approval.Digest
	policyVersion int64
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

// queueTenant reads the Tenant's events after its cursor, unless another
// replica is, and brings its messages in line with a Policy version they
// weren't rendered under.
func (a *Announcer) queueTenant(ctx context.Context, slug string) error {
	if err := db.New(a.pool).EnsureChannelCursor(ctx, slug); err != nil {
		return err
	}
	return store.BeginFunc(ctx, a.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		cursor, err := q.LockChannelCursor(ctx, slug)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // another replica is reading it
		}
		if err != nil {
			return err
		}
		tenant, ok := a.policies.Current().Tenant(slug)
		if !ok {
			return nil // a Tenant no Policy names has no one to tell
		}
		tenant, err = tenant.ResolveRoles(ctx, q)
		if err != nil {
			return err
		}
		next := db.AdvanceChannelCursorParams{Tenant: slug, Seq: cursor.Seq, PolicyVersion: tenant.Version().Number}
		next.Reviewers = []string{}
		if tenant.OIDCRoles {
			for _, h := range tenant.People() {
				if tenant.HasReviewerRole(h) {
					next.Reviewers = append(next.Reviewers, h)
				}
			}
		}
		reviewersChanged := !slices.Equal(next.Reviewers, cursor.Reviewers)
		if next.PolicyVersion != cursor.PolicyVersion || reviewersChanged {
			// Who may review, and how, may have changed for every pending
			// request.
			if err := a.reconcilePending(ctx, q, tenant); err != nil {
				return err
			}
		}
		rows, err := q.EventsAfter(ctx, db.EventsAfterParams{Tenant: slug, After: cursor.Seq, Max: eventBatch})
		if err != nil {
			return err
		}
		for _, row := range rows {
			var ev audit.Event
			if err := json.Unmarshal(row.Event, &ev); err != nil {
				return fmt.Errorf("event %d of %s: %w", row.Seq, slug, err)
			}
			if err := a.handle(ctx, q, tenant, ev); err != nil {
				return err
			}
			next.Seq = row.Seq
		}
		if !reviewersChanged && next.Seq == cursor.Seq && next.PolicyVersion == cursor.PolicyVersion {
			return nil
		}
		return q.AdvanceChannelCursor(ctx, next)
	})
}

// handle queues what one event calls for.
func (a *Announcer) handle(ctx context.Context, q *db.Queries, tenant *policy.Tenant, ev audit.Event) error {
	switch ev.Type {
	case audit.ApprovalRequestCreated:
		// Another reconciliation may already have seen this request
		// while the cursor still pointed to an earlier batch.
		if ev.ApprovalRequestID == nil {
			return nil
		}
		return a.queueMissing(ctx, q, tenant, *ev.ApprovalRequestID)
	case audit.ApprovalRequestApproved, audit.ApprovalRequestDenied,
		audit.ApprovalRequestExpired, audit.ApprovalRequestCancelled, audit.DecisionRecorded:
		if ev.ApprovalRequestID == nil {
			return nil
		}
		if ev.Type == audit.DecisionRecorded && ev.Provenance != nil && ev.Provenance.LinkedAccountID != "" {
			if err := q.QueueDecisionMessage(ctx, db.QueueDecisionMessageParams{
				ID: uuid.New(), Tenant: tenant.Slug, ApprovalRequestID: *ev.ApprovalRequestID, Reviewer: ev.Reviewer,
				ButtonKey: newButtonKey(), Now: a.clock.Now(),
			}); err != nil {
				return err
			}
		}
		return a.reconcile(ctx, q, tenant, *ev.ApprovalRequestID)
	case audit.OutcomeReported, audit.OutcomeTimedOut:
		if ev.AuthorizationID != nil && (ev.Type == audit.OutcomeTimedOut || ev.Data["outcome"] == string(approval.Unknown)) {
			return a.queueOutcome(ctx, q, tenant, ev)
		}
	case audit.OutcomeSettled:
		if ev.AuthorizationID != nil {
			return q.RefreshOutcomeMessages(ctx, ev.AuthorizationID)
		}
	case audit.LinkedAccountLinked, audit.LinkedAccountUnlinked:
		// Who can be told, and act, may have changed for every pending
		// request. Policy changes are seen by the cursor's version.
		return a.reconcilePending(ctx, q, tenant)
	}
	return nil
}

// reconcilePending reconciles every pending request of the Tenant.
func (a *Announcer) reconcilePending(ctx context.Context, q *db.Queries, tenant *policy.Tenant) error {
	pending, err := q.ListTenantPending(ctx, db.ListTenantPendingParams{Tenant: tenant.Slug, Now: a.clock.Now()})
	if err != nil {
		return err
	}
	for _, p := range pending {
		if err := a.reconcile(ctx, q, tenant, p.ID); err != nil {
			return err
		}
	}
	return nil
}

// reconcile asks for every message about a request to be rendered again,
// and, while it is pending, queues one for each account of its eligible
// Reviewers that has none.
func (a *Announcer) reconcile(ctx context.Context, q *db.Queries, tenant *policy.Tenant, id uuid.UUID) error {
	if err := q.RefreshRequestMessages(ctx, &id); err != nil {
		return err
	}
	return a.queueMissing(ctx, q, tenant, id)
}

func (a *Announcer) queueMissing(ctx context.Context, q *db.Queries, tenant *policy.Tenant, id uuid.UUID) error {
	now := a.clock.Now()
	ann, err := a.approvals.Announcement(ctx, q, tenant, id)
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
				ID: uuid.New(), Tenant: tenant.Slug, ApprovalRequestID: &id, LinkedAccountID: la.ID, ButtonKey: newButtonKey(), Now: now,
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
			ID: uuid.New(), Tenant: tenant.Slug, AuthorizationID: *ev.AuthorizationID, LinkedAccountID: la.ID, ButtonKey: newButtonKey(), Now: now,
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
			// Should the record of this send be lost, the retry returns the
			// message sent rather than sending a second.
			r.msg.Nonce = base64.RawURLEncoding.EncodeToString(m.ID[:])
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
		if err := q.MarkAccountReachable(ctx, la.ID); err != nil {
			return err
		}
		if m.ApprovalRequestID != nil {
			if err := a.keepButtons(ctx, q, m, la, r); err != nil {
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
	if found && m.Kind == kindRequest {
		var err error
		tenant, err = tenant.ResolveRoles(ctx, q)
		if err != nil {
			return rendered{}, false, err
		}
	}
	switch {
	case !found:
		return rendered{}, false, nil
	case m.Kind == kindOutcomeUnknown:
		return a.renderOutcome(ctx, q, tenant, m, la)
	case m.Kind == kindRequest:
		return a.renderRequest(ctx, q, tenant, m, la)
	case m.Kind == kindDecision:
		return a.renderDecision(ctx, q, tenant, m, la)
	}
	return rendered{}, false, fmt.Errorf("channel message %s: unknown kind %q", m.ID, m.Kind)
}

// renderOutcome is what a message about an unknown Outcome says now.
func (a *Announcer) renderOutcome(ctx context.Context, q *db.Queries, tenant *policy.Tenant, m db.ChannelMessage, la db.LinkedAccount) (rendered, bool, error) {
	o, err := a.approvals.OutcomeIn(ctx, q, tenant, la.Person, *m.AuthorizationID)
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

// renderDecision is the confirmation of a Decision recorded from the
// account, sent once while it is linked.
func (a *Announcer) renderDecision(ctx context.Context, q *db.Queries, tenant *policy.Tenant, m db.ChannelMessage, la db.LinkedAccount) (rendered, bool, error) {
	if la.RevokedAt != nil {
		return rendered{}, false, nil
	}
	d, err := q.GetDecision(ctx, db.GetDecisionParams{ID: *m.DecisionID, Tenant: tenant.Slug})
	if errors.Is(err, pgx.ErrNoRows) {
		return rendered{}, false, nil
	}
	if err != nil {
		return rendered{}, false, err
	}
	ann, err := a.approvals.Announcement(ctx, q, tenant, d.ApprovalRequestID)
	if errors.Is(err, approval.ErrNotFound) {
		return rendered{}, false, nil
	}
	if err != nil {
		return rendered{}, false, err
	}
	return rendered{msg: decisionMessage(ann, approval.Verdict(d.Verdict), a.publicURL), final: true}, true, nil
}

// renderRequest is what a message about a request says now.
func (a *Announcer) renderRequest(ctx context.Context, q *db.Queries, tenant *policy.Tenant, m db.ChannelMessage, la db.LinkedAccount) (rendered, bool, error) {
	ann, err := a.approvals.Announcement(ctx, q, tenant, *m.ApprovalRequestID)
	if errors.Is(err, approval.ErrNotFound) {
		return rendered{}, false, nil
	}
	if err != nil {
		return rendered{}, false, err
	}
	// A first message goes only to a Reviewer of a pending request; one
	// already sent is kept in step with it.
	if m.MessageID == nil && (!ann.Reviews(la.Person) || la.RevokedAt != nil) {
		return rendered{}, false, nil
	}
	r := rendered{final: ann.State != approval.StatePending, digest: ann.Digest, policyVersion: ann.PolicyVersion}
	if ann.ChannelDecisions && la.RevokedAt == nil && ann.MayDecide(la.Person) {
		r.buttons = map[approval.Verdict]string{}
		for _, v := range []approval.Verdict{approval.Approve, approval.Deny} {
			r.buttons[v] = buttonHandle(m, v)
		}
	}
	r.msg = requestMessage(ann, la.Person, r.buttons, a.publicURL)
	return r, true, nil
}

// keepButtons makes the buttons just sent to the account the only ones of
// its that work for the request.
func (a *Announcer) keepButtons(ctx context.Context, q *db.Queries, m db.ChannelMessage, la db.LinkedAccount, r rendered) error {
	if err := q.RetireChannelHandles(ctx, db.RetireChannelHandlesParams{ApprovalRequestID: *m.ApprovalRequestID, LinkedAccountID: la.ID}); err != nil {
		return err
	}
	for verdict, h := range r.buttons {
		if err := q.InsertChannelHandle(ctx, db.InsertChannelHandleParams{
			Handle: h, Tenant: m.Tenant, ApprovalRequestID: *m.ApprovalRequestID, LinkedAccountID: la.ID, Verdict: string(verdict),
			DigestVersion: int32(r.digest.Version), Digest: r.digest.Value, //nolint:gosec // digest versions are small
			PolicyVersion: r.policyVersion, CreatedAt: a.clock.Now(),
		}); err != nil {
			return err
		}
	}
	return nil
}

// newButtonKey is a message's secret for the handles of its buttons.
func newButtonKey() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

// buttonHandle is the opaque, unguessable handle of the message's button
// for the verdict, at its version: the same each time that version is
// rendered.
func buttonHandle(m db.ChannelMessage, v approval.Verdict) string {
	mac := hmac.New(sha256.New, m.ButtonKey)
	fmt.Fprintf(mac, "%d:%s", m.Version, v)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:24])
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

// deref is the string p points to, or "" for nil.
func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
