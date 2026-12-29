package policy

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const day = 24 * time.Hour

type delegationDoc struct {
	StandingDays          *int `yaml:"standing_days"`
	MaxStandingDays       *int `yaml:"max_standing_days"`
	ReviewDays            *int `yaml:"review_days"`
	SeparateAdministrator bool `yaml:"separate_administrator"`
}

type DelegationLimits struct {
	StandingDays, MaxStandingDays, ReviewDays int
	SeparateAdministrator                     bool
}

func (t *Tenant) configureDelegation(d *delegationDoc) bool {
	l := DelegationLimits{StandingDays: 30, MaxStandingDays: 90, ReviewDays: 90}
	if d != nil {
		l.SeparateAdministrator = d.SeparateAdministrator
		if d.MaxStandingDays != nil {
			l.MaxStandingDays = *d.MaxStandingDays
		}
		l.StandingDays = min(30, l.MaxStandingDays)
		if d.StandingDays != nil {
			l.StandingDays = *d.StandingDays
		}
		if d.ReviewDays != nil {
			l.ReviewDays = *d.ReviewDays
		}
	}
	t.Delegation = l
	return l.StandingDays > 0 && l.StandingDays <= l.MaxStandingDays && l.MaxStandingDays <= 90 && l.ReviewDays > 0 && l.ReviewDays <= 90
}

var ErrAssignment = errors.New("assignment unavailable or changed")

// Serialize lifecycle changes with registration, admission, Decisions and
// recovery. Resolve IdP roles inside that lock, never from a hidden form field.
func (t *Tenant) assignmentActor(ctx context.Context, tx pgx.Tx, actor string, write bool) (*Tenant, uuid.UUID, error) {
	q := db.New(tx)
	var current bool
	var err error
	if write {
		err = tx.QueryRow(ctx, "SELECT revision=$2 FROM runtime_sets WHERE tenant=$1 FOR UPDATE", t.Slug, t.RuntimeRevision).Scan(&current)
	} else {
		current, err = t.CurrentRegistration(ctx, q)
	}
	if err != nil {
		return nil, uuid.Nil, err
	}
	if !current {
		return nil, uuid.Nil, ErrAssignment
	}
	id, active, err := t.CurrentPerson(ctx, q, actor)
	if err != nil {
		return nil, uuid.Nil, err
	}
	if !active {
		return nil, uuid.Nil, ErrAssignment
	}
	resolved, err := t.LockRoles(ctx, q)
	return resolved, id, err
}

// AssignmentChange never carries a Person, role, identity or registration
// chosen by the browser. Generation also guards first proposals and re-enable.
type AssignmentChange struct {
	// Filled by the authenticated inbox handler, independently of the form.
	SessionHash                       []byte
	IdleTimeout                       time.Duration
	Integration, RuntimeID, Operation string
	Revision, Generation              int64
	Reference                         uuid.UUID
	Actions                           []string
	Ceiling                           Permission
	Days                              int
}

func (t *Tenant) ChangeAssignment(ctx context.Context, pool *pgxpool.Pool, clk clock.Clock, actor string, ch AssignmentChange) error {
	rt, ok := t.Runtime(ch.Integration, ch.RuntimeID)
	if !ok || rt.Workload == nil || rt.Workload.Revision != ch.Revision {
		return ErrAssignment
	}
	if err := t.ExpireDelegations(ctx, pool, clk.Now()); err != nil {
		return err
	}
	return store.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		viewer, person, err := t.assignmentActor(ctx, tx, actor, true)
		if err != nil {
			return err
		}
		rows, err := viewer.assignments(ctx, tx, actor, rt.Integration, rt.ID, clk.Now(), false)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return ErrAssignment
		}
		a := rows[0]
		now := clk.Now()
		// The request could have waited behind a registration change. Keep
		// logout, recovery and role revocation ordered with the signed-in act.
		var session bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM sessions WHERE token_hash=$1 AND person_id=$2
 AND role_epoch=$3 AND expires_at>$4 AND last_seen_at>$5 FOR SHARE)`,
			ch.SessionHash, person, t.RoleEpoch, now, now.Add(-ch.IdleTimeout)).Scan(&session); err != nil {
			return err
		}
		if !session {
			return ErrAssignment
		}
		if a.Generation != ch.Generation || !a.Enabled || a.Suspended || a.Disabled != (ch.Operation == "enable") ||
			(a.Active != nil && (!now.Before(*a.Active.ExpiresAt) || !now.Before(a.ReviewDue))) {
			return ErrAssignment
		}
		base := audit.Event{Tenant: t.Slug, Integration: rt.Integration, Requester: rt.ID, RepresentedUser: rt.Person, Actor: audit.Actor{Kind: audit.ActorPerson, ID: actor}, OccurredAt: now, PolicyVersion: &t.version.Number}
		if err := viewer.applyAssignment(ctx, tx, a, ch, person, base); err != nil {
			return err
		}
		if ch.Operation == "disable" {
			return nil
		} // endAccess already invalidated stale forms.
		_, err = tx.Exec(ctx, "UPDATE workload_bindings SET generation=generation+1 WHERE integration=$1 AND runtime_id=$2", rt.Integration, rt.ID)
		return err
	})
}

func validScope(actions, limit []string, ceiling, maximum Permission) bool {
	if len(actions) == 0 || !ceiling.known() || ceiling.Rank() > maximum.Rank() {
		return false
	}
	for i, action := range actions {
		if !slices.Contains(limit, action) || slices.Contains(actions[:i], action) {
			return false
		}
	}
	return true
}

func (t *Tenant) applyAssignment(ctx context.Context, tx pgx.Tx, a Agent, ch AssignmentChange, actor uuid.UUID, base audit.Event) error {
	now := base.OccurredAt
	d := a.Proposal
	var err error
	switch ch.Operation {
	case "disable", "enable":
		if ch.Operation == "enable" && !a.Admin {
			return ErrAssignment
		}
		base.Type = audit.RuntimeChanged
		base.Reason = "Runtime enabled."
		if ch.Operation == "disable" {
			base.Reason = "Runtime disabled."
			changes, err := endAccess(ctx, tx, t.Slug, a.Integration, a.ID, base.Actor, base.Reason, now, base.PolicyVersion)
			if err != nil {
				return err
			}
			if err = appendLifecycle(ctx, tx, changes); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "UPDATE workload_bindings SET disabled=$3 WHERE integration=$1 AND runtime_id=$2", a.Integration, a.ID, ch.Operation == "disable")
		d = nil
	case "review":
		if !a.Admin {
			return ErrAssignment
		}
		base.Type = audit.AssignmentReviewed
		d = a.Active
	case "propose":
		if !a.Admin || a.Person == "" || d != nil || (a.Owner && t.Delegation.SeparateAdministrator) ||
			ch.Days < 1 || ch.Days > 90 || ch.Days > t.Delegation.MaxStandingDays || !validScope(ch.Actions, a.Workload.Actions, ch.Ceiling, a.Workload.Ceiling) {
			return ErrAssignment
		}
		owner, active, checkErr := t.CurrentPerson(ctx, db.New(tx), a.Person)
		if checkErr != nil {
			return checkErr
		}
		if !active {
			return ErrAssignment
		}
		d = &db.StandingDelegation{ID: uuid.New(), Tenant: t.Slug, Integration: a.Integration, RuntimeID: a.ID, PersonID: owner, Administrator: actor, Interactive: a.Workload.Interactive != nil,
			AssignmentRevision: a.Workload.Revision, BindingID: a.Workload.ID, Actions: ch.Actions, Ceiling: string(ch.Ceiling), Days: int32(ch.Days), ProposedAt: now, State: "proposed"}
		base.Type = audit.AssignmentAuthorized
		_, err = tx.Exec(ctx, `INSERT INTO standing_delegations(id,tenant,integration,runtime_id,assignment_revision,binding_id,
   person_id,administrator,actions,ceiling,days,proposed_at,state,interactive) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'proposed',$13)`,
			d.ID, t.Slug, a.Integration, a.ID, d.AssignmentRevision, d.BindingID, owner, actor, d.Actions, d.Ceiling, d.Days, now, d.Interactive)
	case "accept", "decline", "withdraw":
		if d == nil || d.ID != ch.Reference || d.AssignmentRevision != a.Workload.Revision || d.BindingID != a.Workload.ID {
			return ErrAssignment
		}
		if ch.Operation == "withdraw" {
			if !a.Admin {
				return ErrAssignment
			}
			return closeDelegation(ctx, tx, base, d, "revoked")
		}
		if !a.Owner || actor != d.PersonID {
			return ErrAssignment
		}
		if ch.Operation == "decline" {
			return closeDelegation(ctx, tx, base, d, "declined")
		}
		if !now.Before(a.ReviewDue) || int(d.Days) > t.Delegation.MaxStandingDays ||
			t.Delegation.SeparateAdministrator && actor == d.Administrator ||
			!validScope(d.Actions, a.Workload.Actions, Permission(d.Ceiling), a.Workload.Ceiling) {
			return ErrAssignment
		}
		if a.Active != nil {
			replaced := base
			replaced.Reason = "Replaced by new consent."
			if err := closeDelegation(ctx, tx, replaced, a.Active, "revoked"); err != nil {
				return err
			}
		}
		expires := now.Add(time.Duration(d.Days) * day)
		d.ExpiresAt = &expires
		base.Type = audit.DelegationAccepted
		_, err = tx.Exec(ctx, "UPDATE standing_delegations SET state='active',accepted_at=$2,expires_at=$3 WHERE id=$1", d.ID, now, expires)
	case "revoke", "narrow":
		if a.Active == nil || ch.Reference != a.Active.ID {
			return ErrAssignment
		}
		if d != nil {
			if err := closeDelegation(ctx, tx, base, d, "revoked"); err != nil {
				return err
			}
		}
		d = a.Active
		if ch.Operation == "revoke" {
			return closeDelegation(ctx, tx, base, d, "revoked")
		}
		if !validScope(ch.Actions, d.Actions, ch.Ceiling, Permission(d.Ceiling)) ||
			(string(ch.Ceiling) == d.Ceiling && len(ch.Actions) == len(d.Actions)) {
			return ErrAssignment
		}
		d.Actions, d.Ceiling = ch.Actions, string(ch.Ceiling)
		base.Reason = delegationName(d) + " narrowed."
		base.Type = audit.DelegationNarrowed
		changes, err := endWork(ctx, tx, base, false, d)
		if err != nil {
			return err
		}
		if err = appendLifecycle(ctx, tx, changes); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "UPDATE standing_delegations SET actions=$2,ceiling=$3 WHERE id=$1", d.ID, d.Actions, d.Ceiling); err != nil {
			return err
		}
	default:
		return ErrAssignment
	}
	if err != nil {
		return err
	}
	if ch.Operation == "review" || ch.Operation == "propose" {
		a.ReviewDue = now.Add(time.Duration(t.Delegation.ReviewDays) * day)
		if _, err = tx.Exec(ctx, "UPDATE workload_bindings SET reviewed_at=$3,review_due=$4 WHERE integration=$1 AND runtime_id=$2", a.Integration, a.ID, now, a.ReviewDue); err != nil {
			return err
		}
	}
	base.Data = map[string]string{"source": t.version.Source, "binding_id": a.Workload.ID, "assignment_revision": strconv.FormatInt(a.Workload.Revision, 10),
		"origin": a.Workload.Origin, "review_due": a.ReviewDue.UTC().Format(time.RFC3339), "route": a.Workload.Route, "account": a.Workload.Account}
	if a.Workload.Resource != nil {
		base.Data["resource"] = *a.Workload.Resource
	}
	if d != nil {
		describeDelegation(&base, d)
	}
	return audit.Append(ctx, db.New(tx), base)
}

func delegationName(d *db.StandingDelegation) string {
	if d.Interactive {
		return "Interactive Delegation"
	}
	return "Standing Delegation"
}

func describeDelegation(e *audit.Event, d *db.StandingDelegation) {
	if e.Data == nil {
		e.Data = map[string]string{}
	}
	e.Data["delegation_id"] = d.ID.String()
	e.Data["mode"] = "standing"
	if d.Interactive {
		e.Data["mode"] = "interactive"
	}
	e.Data["binding_id"] = d.BindingID
	e.Data["assignment_revision"] = strconv.FormatInt(d.AssignmentRevision, 10)
	e.Data["person_id"] = d.PersonID.String()
	e.Data["actions"] = strings.Join(d.Actions, ",")
	e.Data["ceiling"] = d.Ceiling
	e.Data["days"] = strconv.Itoa(int(d.Days))
	if d.ExpiresAt != nil {
		e.Data["expires_at"] = d.ExpiresAt.UTC().Format(time.RFC3339)
	}
}

func closeDelegation(ctx context.Context, tx pgx.Tx, base audit.Event, d *db.StandingDelegation, state string) error {
	if _, err := tx.Exec(ctx, "UPDATE standing_delegations SET state=$2 WHERE id=$1", d.ID, state); err != nil {
		return err
	}
	switch state {
	case "declined":
		base.Type = audit.DelegationDeclined
	case "expired":
		base.Type = audit.DelegationExpired
	default:
		base.Type = audit.DelegationRevoked
	}
	describeDelegation(&base, d)
	if base.Reason == "" {
		base.Reason = delegationName(d) + " " + state + "."
	}
	if d.State == "active" {
		changes, err := endWork(ctx, tx, base, state == "expired", nil)
		if err != nil {
			return err
		}
		if err = appendLifecycle(ctx, tx, changes); err != nil {
			return err
		}
	}
	return audit.Append(ctx, db.New(tx), base)
}
