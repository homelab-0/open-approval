package approval

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Card is one choice on the decision panel: a Grant shape, one-time or
// reusable.
type Card string

// The decision panel's cards, from narrowest to widest.
const (
	// CardExact is "Just this call": an Exact-Action Grant.
	CardExact Card = "exact"
	// CardNamedOnce is "This action, once".
	CardNamedOnce Card = "named-once"
	// CardNamedReusable is "This action, repeatedly".
	CardNamedReusable Card = "named-reusable"
	// CardLease is "A time-boxed lease" of the action's service.
	CardLease Card = "lease"
)

// Choice is the Grant a Reviewer chose on the decision panel.
type Choice struct {
	Card Card
	// Lifetime is how long the Grant lasts from the Decision: one of the
	// card's lifetimes, or zero for the Policy's. Any other is refused.
	Lifetime time.Duration
	// Ceiling is a lease's Permission ceiling; zero takes the Invocation's
	// effective Permission.
	Ceiling Permission
}

// UnreadableLifetime stands for a duration the decision panel sent that
// couldn't be read; Decide refuses it like any Grant the Policy disallows.
const UnreadableLifetime time.Duration = -1

// ErrNotAllowed means the Choice is wider than the Policy allows, or doesn't
// cover the request's Invocation. The refusal is recorded; the request stays
// pending.
var ErrNotAllowed = errors.New("not a Grant the Policy allows")

// Offer is one card as the decision panel shows it.
type Offer struct {
	Card     Card
	Shape    Shape
	Reusable bool
	// Reason says why the Policy disallows the card; empty when it allows it.
	Reason string
	// Suggested marks the shape the Requester suggested.
	Suggested bool
	// Lifetimes are the lifetimes on offer, shortest first; the last is the
	// Policy's, and the default.
	Lifetimes []time.Duration
	// Ceilings are a lease's Permission ceilings, from the Invocation's
	// effective Permission up to the Policy's cap; the first is the default.
	Ceilings []Permission
}

// DefaultLifetime is the lifetime the card selects at first: the Policy's,
// the longest on offer.
func (o Offer) DefaultLifetime() time.Duration { return o.Lifetimes[len(o.Lifetimes)-1] }

// lifetimeSteps are the shorter lifetimes a Reviewer may pick.
var lifetimeSteps = []time.Duration{
	5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 4 * time.Hour, 8 * time.Hour,
	24 * time.Hour, 72 * time.Hour,
}

// cards are the decision panel's cards, narrowest first: each one's shape,
// and whether its Grant is reusable.
var cards = []Offer{
	{Card: CardExact, Shape: ShapeExact},
	{Card: CardNamedOnce, Shape: ShapeNamed},
	{Card: CardNamedReusable, Shape: ShapeNamed, Reusable: true},
	{Card: CardLease, Shape: ShapeLease, Reusable: true},
}

// cardOf is the card that issues a Grant of the shape, reusable or not.
func cardOf(shape Shape, reusable bool) Card {
	i := slices.IndexFunc(cards, func(o Offer) bool { return o.Shape == shape && o.Reusable == reusable })
	if i < 0 {
		return ""
	}
	return cards[i].Card
}

// offersFor lays out the decision panel's cards for a request under the
// Tenant's current Policy, which allows the request whenever someone may
// decide it.
func offersFor(tenant *policy.Tenant, row db.ApprovalRequest) []Offer {
	ev := tenant.Evaluate(policyInvocation(row))
	return offers(ev.Bound, Permission(row.EffectivePermission), Shape(deref(row.SuggestedShape)))
}

// offers lays out the decision panel's cards for an Invocation whose
// effective Permission is perm, under the Policy's bound.
func offers(b policy.Bound, perm Permission, suggested Shape) []Offer {
	out := slices.Clone(cards)
	for i := range out {
		o := &out[i]
		o.Suggested = o.Shape == suggested
		max := b.OneTimeLifetime
		if o.Reusable {
			max = b.ReusableLifetime
		}
		for _, d := range lifetimeSteps {
			if d < max {
				o.Lifetimes = append(o.Lifetimes, d)
			}
		}
		o.Lifetimes = append(o.Lifetimes, max)
		if o.Shape == ShapeLease {
			for _, p := range []Permission{Read, Write, Destructive} {
				if p.Rank() >= perm.Rank() && p.Rank() <= b.MaxCeiling.Rank() {
					o.Ceilings = append(o.Ceilings, p)
				}
			}
		}
		// The Invocation's Permission is the lowest possible lease ceiling.
		if b.AllowsGrant(o.Shape, o.Reusable, perm) {
			continue
		}
		switch {
		case o.Shape.Rank() > b.MaxShape.Rank() && b.MaxShape == ShapeExact:
			o.Reason = "The Policy allows only this exact call."
		case o.Shape.Rank() > b.MaxShape.Rank():
			o.Reason = "The Policy allows at most this action, not a lease."
		case o.Reusable && !b.AllowReusable:
			o.Reason = "The Policy allows only one-time Grants."
		default:
			o.Reason = "The Policy caps a lease at " + string(b.MaxCeiling) + ", below this call's " + string(perm) + "."
		}
	}
	return out
}

// chosenGrant is a Reviewer's Choice once checked against the cards on
// offer: the card, and the lifetime and ceiling it fixes.
type chosenGrant struct {
	Offer
	Lifetime time.Duration
	Ceiling  Permission
}

// choose checks the Reviewer's Choice against the cards on offer for an
// Invocation whose effective Permission is perm. A Choice the Policy doesn't
// allow, or that wouldn't cover the Invocation, is ErrNotAllowed.
func choose(on []Offer, c Choice, perm Permission) (chosenGrant, error) {
	i := slices.IndexFunc(on, func(o Offer) bool { return o.Card == c.Card })
	if i < 0 || on[i].Reason != "" {
		return chosenGrant{}, ErrNotAllowed
	}
	g := chosenGrant{Offer: on[i], Lifetime: cmp.Or(c.Lifetime, on[i].DefaultLifetime()), Ceiling: perm}
	if !slices.Contains(g.Lifetimes, g.Lifetime) {
		return chosenGrant{}, ErrNotAllowed
	}
	if g.Shape == ShapeLease {
		g.Ceiling = cmp.Or(c.Ceiling, perm)
		if !slices.Contains(g.Ceilings, g.Ceiling) {
			return chosenGrant{}, ErrNotAllowed
		}
	}
	return g, nil
}

// data describes the chosen Grant for the audit trail.
func (g chosenGrant) data() map[string]string {
	return map[string]string{
		"shape": string(g.Shape), "one_time": strconv.FormatBool(!g.Reusable),
		"lifetime": g.Lifetime.String(), "ceiling": string(g.Ceiling),
	}
}

// ServiceOf is the service an action id belongs to: its first segment, as in
// a lease's "<service>.*".
func ServiceOf(action string) string {
	service, _, _ := strings.Cut(action, ".")
	return service
}

// grantFor is the Grant the chosen card issues for the request's Invocation,
// from now under the given Policy version. An exact Grant is bound to the
// Invocation's digest; a named one to its action; a lease to every action of
// the action's service. Each keeps the request's resource.
func grantFor(row db.ApprovalRequest, g chosenGrant, now time.Time, policyVersion *int64) db.InsertGrantParams {
	p := db.InsertGrantParams{
		ID: uuid.Must(uuid.NewV7()), Tenant: row.Tenant, Integration: row.Integration,
		RuntimeID: row.RuntimeID, RepresentedUser: row.RepresentedUser, ApprovalRequestID: row.ID,
		Shape: string(g.Shape), ConnectionID: row.ConnectionID, ConnectionLabel: row.ConnectionLabel,
		AccountID: row.AccountID, AccountVerified: row.AccountVerified,
		ActionPattern: row.ActionID, Resource: row.Resource, Ceiling: string(g.Ceiling),
		OneTime: !g.Reusable, IssuedAt: now, ExpiresAt: now.Add(g.Lifetime), PolicyVersion: policyVersion,
	}
	switch g.Shape {
	case ShapeExact:
		version := row.DigestVersion
		p.DigestVersion, p.Digest = &version, &row.Digest
	case ShapeLease:
		p.ActionPattern = ServiceOf(row.ActionID) + ".*"
	}
	return p
}
