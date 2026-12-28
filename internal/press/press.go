// Package press turns presses of a Channel's Approve and Deny buttons into
// Channel Decisions. A press is acknowledged at once, resolved through its
// button's opaque handle to the request, verdict, digest and Policy version
// shown, authorized from the pressing account to its Person, recorded with
// its provenance, and answered privately with what really happened.
package press

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const (
	// handleTimeout bounds handling one press.
	handleTimeout = 30 * time.Second
	// pressMemory is how long a press is remembered as handled, to drop a
	// second delivery of it.
	pressMemory = 24 * time.Hour
)

// Handler handles presses.
type Handler struct {
	pool      *pgxpool.Pool
	clock     clock.Clock
	policies  *policy.Live
	approvals *approval.Service
	channels  map[string]channel.Channel
	publicURL *url.URL
	log       *slog.Logger
}

// Deps are what a Handler needs.
type Deps struct {
	Pool      *pgxpool.Pool
	Clock     clock.Clock
	Policies  *policy.Live
	Approvals *approval.Service
	Channels  []channel.Channel
	PublicURL *url.URL
	Log       *slog.Logger
}

// New returns a Handler for the Channels' presses.
func New(d Deps) *Handler {
	h := &Handler{
		pool: d.Pool, clock: d.Clock, policies: d.Policies, approvals: d.Approvals,
		channels: map[string]channel.Channel{}, publicURL: d.PublicURL, log: d.Log,
	}
	for _, ch := range d.Channels {
		h.channels[ch.Name()] = ch
	}
	return h
}

// Handle handles one press, as a Channel's Run passes it, once however
// often it is delivered.
func (h *Handler) Handle(ctx context.Context, p channel.Press) {
	ch, ok := h.channels[p.Channel]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), handleTimeout)
	defer cancel()
	switch first, err := h.claim(ctx, p); {
	case err != nil:
		h.log.Error("recording a press failed", "channel", p.Channel, "error", err.Error())
		return
	case !first:
		return
	}
	// A press the platform has already given up on isn't decided: the
	// presser has been told it failed, and may press again.
	if err := ch.Acknowledge(ctx, p); err != nil {
		h.log.Warn("acknowledging a press failed; nothing was recorded", "channel", p.Channel, "error", err.Error())
		return
	}
	reply := h.decide(ctx, p)
	if err := ch.Reply(ctx, p, channel.Message{Text: reply}); err != nil {
		h.log.Warn("replying to a press failed", "channel", p.Channel, "error", err.Error())
	}
}

// claim records the press as handled, and reports whether it is the first
// delivery of it.
func (h *Handler) claim(ctx context.Context, p channel.Press) (bool, error) {
	q := db.New(h.pool)
	now := h.clock.Now()
	if err := q.ForgetPresses(ctx, now.Add(-pressMemory)); err != nil {
		return false, err
	}
	n, err := q.ClaimPress(ctx, db.ClaimPressParams{Channel: p.Channel, EventID: p.EventID, Now: now})
	return n == 1, err
}

// decide records the Decision a press stands for, if it may, and says what
// happened.
func (h *Handler) decide(ctx context.Context, p channel.Press) string {
	row, err := db.New(h.pool).GetChannelHandle(ctx, p.Handle)
	if errors.Is(err, pgx.ErrNoRows) {
		return "This button is out of date: the request changed since. Open it in the inbox to decide it."
	}
	if err != nil {
		return h.failed(err)
	}
	btn, la := row.ChannelHandle, row.LinkedAccount
	open := h.publicURL.JoinPath("requests", btn.ApprovalRequestID.String()).String() //nolint:gosec // a UUID has no path separators
	tenant, ok := h.policies.Current().Tenant(btn.Tenant)
	if !ok {
		return "You can't decide this request now."
	}
	tenant, err = h.policies.ResolveRoles(ctx, db.New(h.pool), tenant)
	if err != nil {
		return h.failed(err)
	}
	verdict := approval.Verdict(btn.Verdict)
	err = h.approvals.DecideInChannel(ctx, tenant, approval.ChannelDecision{
		Reviewer: la.Person, RequestID: btn.ApprovalRequestID, Verdict: verdict,
		Digest: approval.Digest{Version: int(btn.DigestVersion), Value: btn.Digest}, PolicyVersion: btn.PolicyVersion,
		LinkedAccountID: la.ID,
		Provenance: audit.Provenance{
			Via: p.Channel, PlatformUserID: p.PlatformUserID, InteractionID: p.EventID, ConversationID: p.ConversationID,
		},
	})
	var notPending *approval.NotPendingError
	switch {
	case err == nil:
		return h.recorded(ctx, tenant, btn, verdict)
	case errors.As(err, &notPending):
		return fmt.Sprintf("Nothing was recorded: the request is no longer pending. It was %s.", notPending.State)
	case errors.Is(err, approval.ErrNotLinked):
		return "This account isn't the linked account this button was sent to, so it can't decide the request."
	case errors.Is(err, approval.ErrAlreadyDecided):
		return "You have already decided this request."
	case errors.Is(err, approval.ErrChanged):
		return "Nothing was recorded: the request or the Policy changed since this message was sent. Open it in the inbox: " + open
	case errors.Is(err, approval.ErrNotAllowed):
		return "Nothing was recorded: the Policy no longer lets this request be decided in a Channel. Open it in the inbox: " + open
	case errors.Is(err, approval.ErrNotEligible), errors.Is(err, approval.ErrNotFound):
		return "Nothing was recorded: you can't decide this request under the current Policy."
	}
	return h.failed(err)
}

// recorded says what a recorded Decision did.
func (h *Handler) recorded(ctx context.Context, tenant *policy.Tenant, btn db.ChannelHandle, verdict approval.Verdict) string {
	if verdict == approval.Deny {
		return "Denied."
	}
	ann, err := h.approvals.Announcement(ctx, db.New(h.pool), tenant, btn.ApprovalRequestID)
	switch {
	case err != nil:
		h.log.Warn("reading a request after a Channel Decision failed", "error", err.Error())
		return "Your approval is recorded: just this call."
	case ann.State == approval.StateApproved:
		return "Approved: just this call."
	case ann.State != approval.StatePending:
		// Settled another way since, as by another Reviewer's denial.
		return fmt.Sprintf("Your approval is recorded: just this call. The request has since been %s.", ann.State)
	}
	return "Your approval is recorded: just this call. The request still waits on: " + strings.Join(ann.Waiting, "; ") + "."
}

// failed logs an error handling a press and says so.
func (h *Handler) failed(err error) string {
	h.log.Error("handling a press failed", "error", err.Error())
	return "Something went wrong, and nothing may have been recorded. Open the request in the inbox to check."
}
