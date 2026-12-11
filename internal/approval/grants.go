package approval

import (
	"errors"
	"slices"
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
	// Lifetime is how long the Grant lasts from the Decision; zero takes the
	// Policy's lifetime.
	Lifetime time.Duration
	// Ceiling is a lease's Permission ceiling; zero takes the call's own.
	Ceiling Permission
}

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
	// Ceilings are a lease's Permission ceilings, from the call's own up to
	// the Policy's cap; the first is the default.
	Ceilings []Permission
}

// DefaultLifetime is the lifetime the card offers first: the Policy's.
func (o Offer) DefaultLifetime() time.Duration { return o.Lifetimes[len(o.Lifetimes)-1] }

// lifetimeSteps are the shorter lifetimes a Reviewer may pick.
var lifetimeSteps = []time.Duration{
	5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 4 * time.Hour, 8 * time.Hour,
	24 * time.Hour, 72 * time.Hour,
}

// offers lays out the decision panel's cards for an Invocation whose
// effective Permission is perm, under the Policy's bound.
func offers(b policy.Bound, perm Permission, suggested Shape) []Offer {
	out := []Offer{
		{Card: CardExact, Shape: ShapeExact},
		{Card: CardNamedOnce, Shape: ShapeNamed},
		{Card: CardNamedReusable, Shape: ShapeNamed, Reusable: true},
		{Card: CardLease, Shape: ShapeLease, Reusable: true},
	}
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
		switch {
		case o.Shape.Rank() > b.MaxShape.Rank() && b.MaxShape == ShapeExact:
			o.Reason = "The Policy allows only this exact call."
		case o.Shape.Rank() > b.MaxShape.Rank():
			o.Reason = "The Policy allows at most this action, not a lease."
		case o.Reusable && !b.AllowReusable:
			o.Reason = "The Policy allows only one-time Grants."
		case o.Shape == ShapeLease && len(o.Ceilings) == 0:
			o.Reason = "The Policy caps a lease at " + string(b.MaxCeiling) + ", below this call's " + string(perm) + "."
		}
	}
	return out
}

// choose checks the Reviewer's Choice against the cards on offer, giving the
// card and the lifetime and ceiling it fixes. A Choice the Policy doesn't
// allow, or that wouldn't cover the call, is ErrNotAllowed.
func choose(on []Offer, c Choice, perm Permission) (Offer, time.Duration, Permission, error) {
	i := slices.IndexFunc(on, func(o Offer) bool { return o.Card == c.Card })
	if i < 0 || on[i].Reason != "" {
		return Offer{}, 0, "", ErrNotAllowed
	}
	o := on[i]
	max := o.DefaultLifetime()
	lifetime := c.Lifetime
	if lifetime == 0 {
		lifetime = max
	}
	if lifetime < 0 || lifetime > max {
		return Offer{}, 0, "", ErrNotAllowed
	}
	ceiling := perm
	if o.Shape == ShapeLease {
		if c.Ceiling != "" {
			ceiling = c.Ceiling
		}
		if !slices.Contains(o.Ceilings, ceiling) {
			return Offer{}, 0, "", ErrNotAllowed
		}
	}
	return o, lifetime, ceiling, nil
}

// grantFor is the Grant the chosen card issues for the request's Invocation,
// from now under the given Policy version. An exact Grant is bound to the
// Invocation's digest; a named one to its action; a lease to every action of
// the action's service. Each keeps the request's resource.
func grantFor(row db.ApprovalRequest, o Offer, lifetime time.Duration, ceiling Permission, now time.Time, policyVersion *int64) db.InsertGrantParams {
	g := db.InsertGrantParams{
		ID: uuid.Must(uuid.NewV7()), Tenant: row.Tenant, Integration: row.Integration,
		RuntimeID: row.RuntimeID, RepresentedUser: row.RepresentedUser, ApprovalRequestID: row.ID,
		Shape: string(o.Shape), ConnectionID: row.ConnectionID, AccountID: row.AccountID,
		ActionPattern: row.ActionID, Resource: row.Resource, Ceiling: string(ceiling),
		OneTime: !o.Reusable, IssuedAt: now, ExpiresAt: now.Add(lifetime), PolicyVersion: policyVersion,
	}
	switch o.Shape {
	case ShapeExact:
		version := row.DigestVersion
		g.DigestVersion, g.Digest = &version, &row.Digest
	case ShapeLease:
		service, _, _ := strings.Cut(row.ActionID, ".")
		g.ActionPattern = service + ".*"
	}
	return g
}
