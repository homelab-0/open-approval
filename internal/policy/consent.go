package policy

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// DirectPermission is an exact choice. A write selection cannot be
// interpreted as a ceiling for other levels or sibling actions.
type DirectPermission struct {
	Connection, Action string
	Permission         Permission
}

// Separate the permission to request, the current administrative offers,
// and personal agreements. An agreement is never itself an authorization.
func (t *Tenant) consentTerms(ctx context.Context, tx pgx.Tx, actor string, c *RuntimeControl, now time.Time) error {
	if c.Workload != nil {
		agents, err := t.assignments(ctx, tx, actor, c.Integration, c.ID, now, false)
		if err != nil {
			return err
		}
		if len(agents) != 1 {
			return ErrAssignment
		}
		c.setRequest(agents[0], now)
	}
	t.setOptions(c)
	if c.Person == "" {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT d.* FROM direct_consents d JOIN people p USING(person_id,tenant)
 WHERE d.tenant=$1 AND d.integration=$2 AND d.runtime_id=$3 AND p.handle=$4
 AND d.withdrawn_at IS NULL AND d.expires_at>$5 ORDER BY d.connection_id,d.account_id,d.action_id,d.permission`,
		t.Slug, c.Integration, c.ID, c.Person, now)
	if err != nil {
		return err
	}
	c.Direct, err = pgx.CollectRows(rows, pgx.RowToStructByName[db.DirectConsent])
	return err
}

func (c *RuntimeControl) setRequest(a Agent, now time.Time) {
	c.ReviewDue = a.ReviewDue
	if d := a.Active; d != nil && now.Before(*d.ExpiresAt) && now.Before(a.ReviewDue) {
		c.Request = d
	}
}

func (t *Tenant) setOptions(c *RuntimeControl) {
	c.RuntimeRevision = t.RuntimeRevision
	c.Trust = "credential"
	if c.Workload != nil {
		c.Trust = "workload"
	}
	if c.Enabled && !c.Disabled && !c.Suspended && !c.Paused && (c.Workload == nil || c.Person == "" || c.Request != nil) {
		c.Options = t.directOptions(c)
	}
}

// Re-evaluate literal candidates against all rules, including overlapping
// reviews, denials, floors and the current personal request scope.
func (t *Tenant) directOptions(c *RuntimeControl) []DirectPermission {
	var options []DirectPermission
	p := Preview{tenant: t}
	for _, r := range t.exactRules {
		m := r.match
		if r.approval != noReview || m.integration[0] != c.Integration || m.runtime[0] != c.ID {
			continue
		}
		for _, action := range m.action {
			term := DirectPermission{Connection: m.connection[0], Action: action, Permission: m.permission[0]}
			if d := c.Request; d != nil && (!slices.Contains(d.Actions, action) || term.Permission.Rank() > Permission(d.Ceiling).Rank()) {
				continue
			}
			call := Call{Integration: c.Integration, Runtime: c.ID, Connection: term.Connection, Action: action, Declared: term.Permission, Source: Operator}
			if b := c.Workload; b != nil {
				call.Account, call.Resource = b.Account, b.Resource
			}
			if result := p.Evaluate(call); result.Admission == Direct && result.Permission == term.Permission && !slices.Contains(options, term) {
				options = append(options, term)
			}
		}
	}
	return options
}

func (c *RuntimeControl) hasConsent(account string, term DirectPermission) bool {
	return slices.ContainsFunc(c.Direct, func(d db.DirectConsent) bool {
		return d.AccountID == account && d.ConnectionID == term.Connection && d.ActionID == term.Action && d.Permission == string(term.Permission)
	})
}

// Offers excludes terms already accepted for the fixed workload account.
// Credential owners supply the exact account when submitting the form.
func (c *RuntimeControl) Offers() []DirectPermission {
	if !c.Owner {
		return nil
	}
	if c.Workload == nil {
		return c.Options
	}
	return slices.DeleteFunc(slices.Clone(c.Options), func(term DirectPermission) bool {
		return c.hasConsent(c.Workload.Account, term)
	})
}

func (t *Tenant) changeDirect(ctx context.Context, tx pgx.Tx, c RuntimeControl, ch ControlChange, person uuid.UUID, base audit.Event) error {
	if !c.Owner || c.ConsentRevision != ch.ConsentRevision {
		return ErrAssignment
	}
	if ch.Operation == "withdraw" {
		idx := slices.IndexFunc(c.Direct, func(d db.DirectConsent) bool { return d.ID == ch.Reference && d.PersonID == person })
		if idx < 0 {
			return ErrAssignment
		}
		d := c.Direct[idx]
		base.Reason = "Personal consent withdrawn."
		if err := withdrawDirect(ctx, tx, base, d); err != nil {
			return err
		}
		events, err := blockWork(ctx, tx, base, []string{}, []string{}, &d.ID)
		if err != nil {
			return err
		}
		if err := appendLifecycle(ctx, tx, events); err != nil {
			return err
		}
	} else if err := t.acceptDirect(ctx, tx, c, ch, person, base); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE runtime_controls SET consent_revision=consent_revision+1
 WHERE integration=$1 AND runtime_id=$2`, c.Integration, c.ID)
	return err
}

func (t *Tenant) acceptDirect(ctx context.Context, tx pgx.Tx, c RuntimeControl, ch ControlChange, person uuid.UUID, base audit.Event) error {
	if ch.PolicyVersion != t.version.Number || ch.Days < 1 || ch.Days > t.Delegation.MaxStandingDays ||
		len(ch.Terms) == 0 || len(ch.Terms) > len(c.Options) || strings.TrimSpace(ch.Account) == "" || utf8.RuneCountInString(ch.Account) > 256 {
		return ErrAssignment
	}
	now := base.OccurredAt
	d := db.DirectConsent{Tenant: t.Slug, Integration: c.Integration, RuntimeID: c.ID, RuntimeRevision: t.RuntimeRevision,
		PolicyVersion: t.version.Number, PersonID: person, AccountID: ch.Account, AcceptedAt: now, ExpiresAt: now.Add(time.Duration(ch.Days) * day)}
	if b := c.Workload; b != nil {
		request := c.Request
		if request == nil || request.ID != ch.Reference || request.PersonID != person || request.Interactive != (b.Interactive != nil) || ch.Account != b.Account {
			return ErrAssignment
		}
		d.DelegationID, d.Resource = &request.ID, b.Resource
		if x := b.Interactive; x != nil {
			d.SessionAuthority, d.SessionBinding = &x.Authority, new(protected.Hash(x))
		}
		if request.ExpiresAt.Before(d.ExpiresAt) {
			d.ExpiresAt = *request.ExpiresAt
		}
		if c.ReviewDue.Before(d.ExpiresAt) {
			d.ExpiresAt = c.ReviewDue
		}
		if !now.Before(d.ExpiresAt) {
			return ErrAssignment
		}
	} else if ch.Reference != uuid.Nil {
		return ErrAssignment
	}
	for i, term := range ch.Terms {
		if !slices.Contains(c.Options, term) || slices.Contains(ch.Terms[:i], term) || c.hasConsent(d.AccountID, term) {
			return ErrAssignment
		}
		d.ID, d.ConnectionID, d.ActionID, d.Permission = uuid.New(), term.Connection, term.Action, string(term.Permission)
		_, err := tx.Exec(ctx, `INSERT INTO direct_consents(id,tenant,integration,runtime_id,runtime_revision,policy_version,
 person_id,delegation_id,connection_id,account_id,resource,action_id,permission,accepted_at,expires_at,session_authority,session_binding)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
			d.ID, d.Tenant, d.Integration, d.RuntimeID, d.RuntimeRevision, d.PolicyVersion, d.PersonID, d.DelegationID, d.ConnectionID, d.AccountID, d.Resource, d.ActionID, d.Permission, d.AcceptedAt, d.ExpiresAt, d.SessionAuthority, d.SessionBinding)
		if err != nil {
			return err
		}
		if err := recordDirect(ctx, tx, base, d, audit.DirectConsentAccepted); err != nil {
			return err
		}
	}
	return nil
}

func withdrawDirect(ctx context.Context, tx pgx.Tx, base audit.Event, d db.DirectConsent) error {
	if _, err := tx.Exec(ctx, "UPDATE direct_consents SET withdrawn_at=$2 WHERE id=$1 AND withdrawn_at IS NULL", d.ID, base.OccurredAt); err != nil {
		return err
	}
	return recordDirect(ctx, tx, base, d, audit.DirectConsentWithdrawn)
}

func recordDirect(ctx context.Context, tx pgx.Tx, ev audit.Event, d db.DirectConsent, kind audit.EventType) error {
	ev.Type = kind
	ev.Scope = &audit.Scope{Connection: d.ConnectionID, Account: d.AccountID, Action: d.ActionID, Permission: d.Permission}
	if d.Resource != nil {
		ev.Scope.Resource = *d.Resource
	}
	ev.Data = map[string]string{"direct_consent_id": d.ID.String(), "person_id": d.PersonID.String(),
		"runtime_revision": strconv.FormatInt(d.RuntimeRevision, 10), "expires_at": d.ExpiresAt.UTC().Format(time.RFC3339), "trust": "credential"}
	if d.DelegationID != nil {
		ev.Data["delegation_id"] = d.DelegationID.String()
		ev.Data["trust"] = "workload"
	}
	return audit.Append(ctx, db.New(tx), ev)
}

// Invalidate outstanding forms when authority ends, including if no
// personal agreement has been recorded yet. Narrowing must leave work on
// other actions alone, so use the separate consent revision in that case.
func endDirectScope(ctx context.Context, tx pgx.Tx, base audit.Event, keep *db.StandingDelegation) error {
	change := `UPDATE runtime_controls SET generation=generation+1 WHERE integration=$1 AND runtime_id=$2`
	if keep != nil {
		change = `UPDATE runtime_controls SET consent_revision=consent_revision+1 WHERE integration=$1 AND runtime_id=$2`
	}
	tag, err := tx.Exec(ctx, change, base.Integration, base.Requester)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return withdrawOutside(ctx, tx, base, keep)
}

func withdrawOutside(ctx context.Context, tx pgx.Tx, base audit.Event, keep *db.StandingDelegation) error {
	rows, err := tx.Query(ctx, `SELECT d.*,p.handle FROM direct_consents d JOIN people p USING(person_id,tenant)
 WHERE d.integration=$1 AND d.runtime_id=$2 AND d.withdrawn_at IS NULL AND d.expires_at>$3 ORDER BY d.id`,
		base.Integration, base.Requester, base.OccurredAt)
	if err != nil {
		return err
	}
	type entry struct {
		db.DirectConsent
		Handle string
	}
	entries, err := pgx.CollectRows(rows, pgx.RowToStructByName[entry])
	if err != nil {
		return err
	}
	for _, d := range entries {
		if keep != nil && d.DelegationID != nil && *d.DelegationID == keep.ID && slices.Contains(keep.Actions, d.ActionID) && Permission(d.Permission).Rank() <= Permission(keep.Ceiling).Rank() {
			continue
		}
		base.RepresentedUser = d.Handle
		if err := withdrawDirect(ctx, tx, base, d.DirectConsent); err != nil {
			return err
		}
	}
	return nil
}
