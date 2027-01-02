package policy

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// RecentAuthentication is the maximum age of the issuer authentication
// used to link an account or to grant unattended access.
const RecentAuthentication = 15 * time.Minute

// RuntimeControl is available even with zero Grants. It describes one
// explicitly enrolled Runtime. Operator suspension is independent of pause.
type RuntimeControl struct {
	*Runtime
	Owner, Admin, Paused, Disabled, Suspended    bool
	RuntimeRevision, Generation, ConsentRevision int64
	Trust                                        string
	Request                                      *db.StandingDelegation
	ReviewDue                                    time.Time
	Options                                      []DirectPermission
	Direct                                       []db.DirectConsent
}

// ControlChange carries the inbox session and the version of the terms
// displayed to its owner. Resolve the Person, trust and roles on the server.
type ControlChange struct {
	SessionHash                       []byte
	Integration, RuntimeID, Operation string
	Revision, Generation              int64
	ConsentRevision, PolicyVersion    int64
	Reference                         uuid.UUID
	Terms                             []DirectPermission
	Account                           string
	Days                              int
}

func (t *Tenant) checkSession(ctx context.Context, tx pgx.Tx, person uuid.UUID, hash []byte, now time.Time, idle time.Duration, fresh bool) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM sessions WHERE token_hash=$1 AND person_id=$2
 AND role_epoch=$3 AND expires_at>$4 AND last_seen_at>$5
 AND (NOT $6::boolean OR auth_time BETWEEN $7 AND $4) FOR SHARE)`,
		hash, person, t.RoleEpoch, now, now.Add(-idle), fresh, now.Add(-RecentAuthentication)).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return ErrAssignment
	}
	return nil
}

func (t *Tenant) Control(ctx context.Context, pool *pgxpool.Pool, clk clock.Clock, actor, integration, id string) (RuntimeControl, error) {
	var c RuntimeControl
	err := store.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		viewer, _, err := t.assignmentActor(ctx, tx, actor, false)
		if err != nil {
			return err
		}
		c, err = viewer.control(ctx, tx, actor, integration, id, clk.Now())
		return err
	})
	return c, err
}

func (t *Tenant) control(ctx context.Context, tx pgx.Tx, actor, integration, id string, now time.Time) (RuntimeControl, error) {
	var c RuntimeControl
	rt, ok := t.Runtime(integration, id)
	if !ok || actor == "" || rt.Person != actor && !t.IsAdmin(actor) {
		return c, ErrAssignment
	}
	c.Runtime, c.Owner, c.Admin = rt, rt.Person == actor, t.IsAdmin(actor)
	err := tx.QueryRow(ctx, `SELECT c.generation,c.consent_revision,c.paused,c.disabled OR coalesce(w.disabled,false),r.suspended
 FROM runtime_controls c JOIN runtime_bindings r USING(integration,runtime_id)
 LEFT JOIN workload_bindings w USING(integration,runtime_id)
 WHERE c.integration=$1 AND c.runtime_id=$2 AND r.person=$3 AND NOT r.retired`,
		integration, id, rt.Person).Scan(&c.Generation, &c.ConsentRevision, &c.Paused, &c.Disabled, &c.Suspended)
	if errors.Is(err, pgx.ErrNoRows) {
		return RuntimeControl{}, ErrAssignment
	}
	if err != nil {
		return RuntimeControl{}, err
	}
	if err := t.consentTerms(ctx, tx, actor, &c, now); err != nil {
		return RuntimeControl{}, err
	}
	return c, nil
}

func (t *Tenant) controlEvent(rt *Runtime, actor string, now time.Time) audit.Event {
	return audit.Event{Tenant: t.Slug, Type: audit.RuntimeChanged, Integration: rt.Integration, Requester: rt.ID,
		RepresentedUser: rt.Person, Actor: audit.Actor{Kind: audit.ActorPerson, ID: actor}, OccurredAt: now, PolicyVersion: &t.version.Number}
}

// PauseIfEnrolled runs under the Kill Switch's exclusive registration lock
// with the current Person and roles locked. An absent row selects the
// original Grant-only Kill Switch. Pause leaves Delegation intact.
func (t *Tenant) PauseIfEnrolled(ctx context.Context, tx pgx.Tx, actor, integration, id string, now time.Time) (bool, error) {
	rt, ok := t.Runtime(integration, id)
	if !ok || actor == "" || rt.Person != actor && !t.IsAdmin(actor) {
		return false, ErrAssignment
	}
	var generation int64
	err := tx.QueryRow(ctx, `UPDATE runtime_controls SET paused=true,generation=generation+1
 WHERE integration=$1 AND runtime_id=$2 RETURNING generation`, integration, id).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	base := t.controlEvent(rt, actor, now)
	base.Type = audit.RuntimeKillSwitch
	base.Reason = "Runtime paused."
	events, err := endWork(ctx, tx, base, false, nil)
	if err != nil {
		return true, err
	}
	base.Data = map[string]string{"generation": strconv.FormatInt(generation, 10)}
	return true, appendLifecycle(ctx, tx, append(events, base))
}

func (t *Tenant) ChangeControl(ctx context.Context, pool *pgxpool.Pool, clk clock.Clock, actor string, ch ControlChange) error {
	if ch.Revision != t.RuntimeRevision {
		return ErrAssignment
	}
	return store.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		viewer, person, err := t.assignmentActor(ctx, tx, actor, true)
		if err != nil {
			return err
		}
		c, err := viewer.control(ctx, tx, actor, ch.Integration, ch.RuntimeID, clk.Now())
		if err != nil {
			return err
		}
		if ch.Generation != c.Generation {
			return ErrAssignment
		}
		now := clk.Now()
		if err = viewer.checkSession(ctx, tx, person, ch.SessionHash, now, viewer.roles.idle, ch.Operation == "consent"); err != nil {
			return err
		}
		base := viewer.controlEvent(c.Runtime, actor, now)
		if ch.Operation == "pause" {
			_, err := viewer.PauseIfEnrolled(ctx, tx, actor, c.Integration, c.ID, now)
			return err
		}
		if ch.Operation == "consent" || ch.Operation == "withdraw" {
			return viewer.changeDirect(ctx, tx, c, ch, person, base)
		}
		if c.Suspended || !c.Enabled {
			return ErrAssignment
		}
		// Workload enable/disable continues to require the specific binding
		// revision and proposal generation checked by ChangeAssignment.
		switch {
		case ch.Operation == "resume" && c.Admin && c.Paused && !c.Disabled:
			c.Paused = false
			base.Reason = "Runtime resumed."
		case ch.Operation == "enable" && c.Admin && c.Workload == nil && c.Disabled:
			c.Disabled = false
			base.Reason = "Runtime enabled."
		case ch.Operation == "disable" && c.Workload == nil && !c.Disabled:
			c.Disabled = true
			base.Reason = "Runtime disabled."
			if err := withdrawOutside(ctx, tx, base, nil); err != nil {
				return err
			}
			events, err := endWork(ctx, tx, base, false, nil)
			if err != nil {
				return err
			}
			if err := appendLifecycle(ctx, tx, events); err != nil {
				return err
			}
		default:
			return ErrAssignment
		}
		_, err = tx.Exec(ctx, `UPDATE runtime_controls SET paused=$3,disabled=$4,generation=generation+1
 WHERE integration=$1 AND runtime_id=$2`, c.Integration, c.ID, c.Paused, c.Disabled)
		if err != nil {
			return err
		}
		base.Data = map[string]string{"generation": strconv.FormatInt(c.Generation+1, 10)}
		return audit.Append(ctx, db.New(tx), base)
	})
}
