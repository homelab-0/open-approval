// Package linking keeps Linked Accounts: a platform account on a Channel,
// bound to one Person, so that what the account does on the Channel is
// attributed to them. It is the only writer of Linked Accounts, and records
// each link, unlink and refused link as an audit event in the same
// transaction.
package linking

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// deliveryTimeout bounds sending the confirmation that completes a link.
const deliveryTimeout = 10 * time.Second

// ErrMFARequired refuses a link to an account without multi-factor
// authentication, on a Channel that requires it.
var ErrMFARequired = errors.New("the account has no multi-factor authentication")

// ErrAccountTaken refuses a link to an account already linked to someone
// else.
var ErrAccountTaken = errors.New("the account is linked to someone else")

// ErrAlreadyLinked refuses a second link on a Channel for a Person who has
// one.
var ErrAlreadyLinked = errors.New("the person already has an account linked on the channel")

// ErrUndeliverable refuses a link whose confirmation the Channel would not
// deliver to the account, so it could never reach the Person.
var ErrUndeliverable = errors.New("the channel would not deliver the confirmation")

// ErrNotFound means no Linked Account the Person may unlink has the id.
var ErrNotFound = errors.New("no such linked account")

// ErrNotLinked means the account was unlinked already.
var ErrNotLinked = errors.New("the account is no longer linked")

// refusalCodes are the audit codes of refused links.
var refusalCodes = map[error]string{
	ErrUndeliverable: "dm_undeliverable",
	ErrMFARequired:   "mfa_required",
	ErrAccountTaken:  "account_taken",
	ErrAlreadyLinked: "already_linked",
}

// uniqueViolation is Postgres's SQLSTATE for a unique index violated.
const uniqueViolation = "23505"

// uniqueRefusals map the unique indexes on Linked Accounts in use to the
// refusal each enforces, for links that race each other.
var uniqueRefusals = map[string]error{
	"linked_accounts_one_person_per_account": ErrAccountTaken,
	"linked_accounts_one_account_per_person": ErrAlreadyLinked,
}

// Service links and unlinks accounts.
type Service struct {
	pool      *pgxpool.Pool
	clock     clock.Clock
	publicURL *url.URL
	// requireMFA names the Channels that link only accounts with
	// multi-factor authentication.
	requireMFA map[string]bool
}

// New returns a Service. requireMFA names the Channels that link only
// accounts with multi-factor authentication.
func New(pool *pgxpool.Pool, c clock.Clock, publicURL *url.URL, requireMFA map[string]bool) *Service {
	return &Service{pool: pool, clock: c, publicURL: publicURL, requireMFA: requireMFA}
}

// Account is one Linked Account in use.
type Account struct {
	ID             uuid.UUID
	Person         string
	Channel        string
	PlatformUserID string
	// MFA is whether the account had multi-factor authentication on when it
	// was linked.
	MFA      bool
	LinkedAt time.Time
}

// Accounts returns the Tenant's Linked Accounts in use, by Person and
// Channel.
func (s *Service) Accounts(ctx context.Context, tenant string) ([]Account, error) {
	rows, err := db.New(s.pool).ActiveLinkedAccounts(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make([]Account, 0, len(rows))
	for _, r := range rows {
		out = append(out, accountOf(r))
	}
	return out, nil
}

// Link binds the account a Person proved on a Channel to them. The link is
// made only once the Channel has delivered its confirmation to the account.
// A refused link is recorded, and returned as one of the Err values.
func (s *Service) Link(ctx context.Context, tenant, person string, ch channel.Channel, acct channel.Account) error {
	if s.requireMFA[ch.Name()] && !acct.MFA {
		return s.refuse(ctx, tenant, person, ch, acct, ErrMFARequired)
	}
	switch err := s.alreadyLinked(ctx, tenant, person, ch); {
	case errors.Is(err, ErrAlreadyLinked):
		return s.refuse(ctx, tenant, person, ch, acct, err)
	case err != nil:
		return err
	}
	err := s.link(ctx, tenant, person, ch, acct)
	if errors.Is(err, channel.ErrUndeliverable) {
		return s.refuse(ctx, tenant, person, ch, acct, ErrUndeliverable)
	}
	// The account is someone else's, or a link that raced this one took the
	// account or the Person first.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
		if why, ok := uniqueRefusals[pgErr.ConstraintName]; ok {
			return s.refuse(ctx, tenant, person, ch, acct, why)
		}
	}
	return err
}

// alreadyLinked returns ErrAlreadyLinked if the Person has an account on
// the Channel. An account linked to someone else is left to the unique
// index, which also settles links that race.
func (s *Service) alreadyLinked(ctx context.Context, tenant, person string, ch channel.Channel) error {
	switch _, err := db.New(s.pool).ActiveLinkedAccountOf(ctx, db.ActiveLinkedAccountOfParams{Tenant: tenant, Person: person, Channel: ch.Name()}); {
	case err == nil:
		return ErrAlreadyLinked
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	default:
		return err
	}
}

func (s *Service) link(ctx context.Context, tenant, person string, ch channel.Channel, acct channel.Account) error {
	now := s.clock.Now()
	return store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.InsertLinkedAccount(ctx, db.InsertLinkedAccountParams{
			ID: uuid.New(), Tenant: tenant, Person: person, Channel: ch.Name(),
			PlatformUserID: acct.PlatformUserID, MfaAtLink: acct.MFA, LinkedAt: now,
		}); err != nil {
			return err
		}
		// The row, made but not committed, holds the account and the Person
		// against a concurrent link while the confirmation is sent.
		dctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
		defer cancel()
		if _, err := ch.DirectMessage(dctx, acct.PlatformUserID, s.confirmation(ch, person)); err != nil {
			return fmt.Errorf("confirm the link: %w", err)
		}
		return audit.Append(ctx, q, audit.Event{
			Tenant: tenant, Type: audit.LinkedAccountLinked, OccurredAt: now,
			Actor: audit.Actor{Kind: audit.ActorPerson, ID: person},
			Data:  eventData(ch.Name(), person, acct),
		})
	})
}

// Unlink ends a Linked Account at once, for its Person or a Tenant admin.
// Nothing is sent to the account.
func (s *Service) Unlink(ctx context.Context, tenant *policy.Tenant, actor string, id uuid.UUID) error {
	now := s.clock.Now()
	return store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		row, err := q.LockLinkedAccount(ctx, db.LockLinkedAccountParams{ID: id, Tenant: tenant.Slug})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotFound
		case err != nil:
			return err
		case row.Person != actor && !tenant.IsAdmin(actor):
			return ErrNotFound
		case row.RevokedAt != nil:
			return ErrNotLinked
		}
		if err := q.RevokeLinkedAccount(ctx, db.RevokeLinkedAccountParams{ID: id, Now: now}); err != nil {
			return err
		}
		return audit.Append(ctx, q, audit.Event{
			Tenant: tenant.Slug, Type: audit.LinkedAccountUnlinked, OccurredAt: now,
			Actor: audit.Actor{Kind: audit.ActorPerson, ID: actor},
			Data:  eventData(row.Channel, row.Person, channel.Account{PlatformUserID: row.PlatformUserID, MFA: row.MfaAtLink}),
		})
	})
}

// refuse records a refused link and returns why it was refused.
func (s *Service) refuse(ctx context.Context, tenant, person string, ch channel.Channel, acct channel.Account, why error) error {
	err := store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return audit.Append(ctx, db.New(tx), audit.Event{
			Tenant: tenant, Type: audit.LinkedAccountRefused, OccurredAt: s.clock.Now(),
			Actor: audit.Actor{Kind: audit.ActorPerson, ID: person}, Code: refusalCodes[why],
			Data: eventData(ch.Name(), person, acct),
		})
	})
	if err != nil {
		return err
	}
	return why
}

// confirmation is the message that completes a link.
func (s *Service) confirmation(ch channel.Channel, person string) channel.Message {
	return channel.Message{Text: fmt.Sprintf(
		"This %s account is now linked to %s on open-approval, so what you decide here is recorded as theirs. "+
			"If you didn't link it, unlink it now on the Linked accounts page: %s",
		ch.Title(), person, s.publicURL.JoinPath("linked-accounts"))}
}

func eventData(ch, person string, acct channel.Account) map[string]string {
	return map[string]string{
		"channel": ch, "platform_user_id": acct.PlatformUserID,
		"mfa": strconv.FormatBool(acct.MFA), "person": person,
	}
}

func accountOf(r db.LinkedAccount) Account {
	return Account{
		ID: r.ID, Person: r.Person, Channel: r.Channel, PlatformUserID: r.PlatformUserID,
		MFA: r.MfaAtLink, LinkedAt: r.LinkedAt,
	}
}
