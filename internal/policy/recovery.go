package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// OperateIdentity runs as a named operator. Only status is printed, never
// the reviewed document or a replacement subject.
func OperateIdentity(ctx context.Context, conn *pgx.Conn, args []string, dir, issuer string, in io.Reader, out io.Writer) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		login, err := operatorLogin(ctx, tx)
		if err != nil {
			return err
		}
		switch {
		case len(args) == 1 && (args[0] == "suspend" || args[0] == "apply"):
			r, err := readRecovery(in)
			if err != nil {
				return err
			}
			return r.run(ctx, tx, login, args[0], dir, issuer)
		case len(args) == 3 && args[0] == "status":
			return identityStatus(ctx, tx, args[1], args[2], out)
		case len(args) == 3 && args[0] == "adopt":
			t, err := reviewedTenant(ctx, tx, dir, issuer, args[1])
			if err != nil || t.version.Hash != args[2] {
				return errors.New("expected the exact reviewed Tenant Policy and issuer")
			}
			tag, err := tx.Exec(ctx, "UPDATE identity_baselines SET approved=$2 WHERE tenant=$1", t.Slug, bindingHash(issuer, t.version.Hash))
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errors.New("no pending identity baseline")
			}
			return appendLifecycle(ctx, tx, []audit.Event{{Tenant: t.Slug, Type: audit.IdentityAdopted, Actor: audit.Actor{Kind: audit.ActorOperator, ID: login}, OccurredAt: time.Now().UTC(), Data: map[string]string{"hash": t.version.Hash}}})
		default:
			return errors.New("invalid identity command")
		}
	})
}

func reviewedTenant(ctx context.Context, tx pgx.Tx, dir, issuer, slug string) (*Tenant, error) {
	if issuer != "" && dir != "" {
		// Read the service's deployed grammar from the registration. An
		// identity replacement cannot prepare a writer or enroll a Runtime.
		load := Load
		var prepared bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM runtime_sets
 WHERE tenant=$1 AND operation_policy IS NOT NULL)`, slug).Scan(&prepared); err != nil {
			return nil, err
		}
		if prepared {
			load = LoadDispatch
		}
		set, err := load(dir, issuer)
		if err == nil {
			if t, ok := set.Tenant(slug); ok {
				return t, t.checkEnrollment(ctx, tx)
			}
		}
	}
	return nil, errors.New("provide valid OA_POLICY_DIR and OA_OIDC_ISSUER for the reviewed Tenant")
}

func identityStatus(ctx context.Context, tx pgx.Tx, tenant, handle string, out io.Writer) error {
	var id, state, operation string
	var rev int64
	err := tx.QueryRow(ctx, `SELECT person_id::text,revision,
 CASE WHEN NOT member THEN 'removed' WHEN suspended THEN 'suspended' ELSE 'active' END,
 coalesce((SELECT operation::text FROM identity_recoveries r WHERE r.person_id=p.person_id ORDER BY r.revision DESC LIMIT 1),'')
 FROM people p WHERE tenant=$1 AND handle=$2`, tenant, handle).Scan(&id, &rev, &state, &operation)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"person_id": id, "revision": rev, "state": state, "operation": operation})
}

type account struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

type recovery struct {
	Operation   uuid.UUID `json:"operation"`
	Tenant      string    `json:"tenant"`
	Handle      string    `json:"handle"`
	PersonID    uuid.UUID `json:"person_id"`
	Revision    int64     `json:"revision"`
	Current     account   `json:"current"`
	Replacement account   `json:"replacement"`
	Compromise  *bool     `json:"compromise"`
	Reason      string    `json:"reason"`
	Change      string    `json:"change"`
}

// The change reference is public audit metadata, never free-form evidence.
var changeReference = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9]{0,30}-[0-9]{1,20}|[0-9a-f]{40})$`)

func readRecovery(in io.Reader) (recovery, error) {
	var r recovery
	raw, err := io.ReadAll(io.LimitReader(in, 16385))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err != nil || len(raw) > 16384 || dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF ||
		r.Operation == uuid.Nil || r.PersonID == uuid.Nil || r.Tenant == "" || r.Handle == "" || r.Revision < 1 ||
		r.Current.Issuer == "" || r.Current.Subject == "" || r.Replacement.Issuer == "" || r.Replacement.Subject == "" ||
		r.Change == r.Current.Subject || r.Change == r.Replacement.Subject || r.Current == r.Replacement || r.Compromise == nil || !changeReference.MatchString(r.Change) ||
		(r.Reason != "account-replacement" && r.Reason != "issuer-migration" && r.Reason != "suspected-compromise") {
		return r, errors.New("invalid recovery intent")
	}
	return r, nil
}

func (r recovery) event(login string, typ audit.EventType) audit.Event {
	return audit.Event{
		Tenant: r.Tenant, Type: typ, Actor: audit.Actor{Kind: audit.ActorOperator, ID: login},
		OccurredAt: time.Now().UTC(), Reason: r.Reason,
		Data: map[string]string{
			"operation": r.Operation.String(), "person_id": r.PersonID.String(), "handle": r.Handle,
			"revision": strconv.FormatInt(r.Revision, 10), "change": r.Change, "compromise": strconv.FormatBool(*r.Compromise),
		},
	}
}

func (r recovery) run(ctx context.Context, tx pgx.Tx, login, action, dir, issuer string) error {
	// All authorization paths share this lock. Suspension and completion
	// each have their own commit and serialize with Policy reconciliation.
	if _, err := tx.Exec(ctx, "SELECT 1 FROM runtime_sets WHERE tenant=$1 FOR UPDATE", r.Tenant); err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	intent := hashOf(raw)
	var same, completed bool
	err = tx.QueryRow(ctx, "SELECT intent=$2 AND authorizer=$3,completed FROM identity_recoveries WHERE operation=$1", r.Operation, intent, login).Scan(&same, &completed)
	exists := err == nil
	if !exists && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if exists && !same {
		return errors.New("operation already bound to another intent or operator")
	}
	if completed || exists && action == "suspend" {
		return nil
	}
	if !exists && action != "suspend" {
		return errors.New("suspend this operation first")
	}
	var suspended bool
	err = tx.QueryRow(ctx, `SELECT suspended FROM people WHERE person_id=$1 AND tenant=$2 AND handle=$3 AND member AND revision=$4 AND binding=$5 FOR UPDATE`,
		r.PersonID, r.Tenant, r.Handle, r.Revision, bindingHash(r.Current.Issuer, r.Current.Subject)).Scan(&suspended)
	if err != nil || suspended != exists {
		return errors.New("mismatched identity, revision or operation")
	}
	if exists {
		return r.apply(ctx, tx, login, dir, issuer)
	}
	if err := reserveIdentity(ctx, tx, r.PersonID.String(), bindingHash(r.Replacement.Issuer, r.Replacement.Subject)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO identity_recoveries(operation,person_id,revision,intent,authorizer) VALUES ($1,$2,$3,$4,$5)`, r.Operation, r.PersonID, r.Revision, intent, login); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE people SET suspended=true WHERE person_id=$1", r.PersonID); err != nil {
		return err
	}
	return appendLifecycle(ctx, tx, []audit.Event{r.event(login, audit.IdentitySuspended)})
}

// apply requires the operator to read the rendered Policy that the service
// will load. Keep Runtime and membership edits out of this transaction.
func (r recovery) apply(ctx context.Context, tx pgx.Tx, login, dir, issuer string) error {
	t, err := reviewedTenant(ctx, tx, dir, issuer, r.Tenant)
	if err != nil {
		return err
	}
	replacement := bindingHash(r.Replacement.Issuer, r.Replacement.Subject)
	if issuer != r.Replacement.Issuer || t.people[r.Handle].binding() != replacement {
		return errors.New("policy does not match the authorized replacement")
	}
	fingerprint, err := t.registrationHash()
	if err != nil {
		return err
	}
	var matches bool
	err = tx.QueryRow(ctx, `SELECT revision=$2 AND fingerprint=$3 FROM runtime_sets WHERE tenant=$1`, r.Tenant, t.RuntimeRevision, fingerprint).Scan(&matches)
	if err != nil {
		return err
	}
	if !matches {
		return errors.New("apply Runtime changes separately")
	}
	rows, err := tx.Query(ctx, "SELECT handle,binding FROM people WHERE tenant=$1 AND member", r.Tenant)
	if err != nil {
		return err
	}
	count := 0
	for rows.Next() {
		var h, key string
		if err := rows.Scan(&h, &key); err != nil {
			rows.Close()
			return err
		}
		if h != r.Handle && t.people[h].binding() != key {
			rows.Close()
			return errors.New("apply other identity changes separately")
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count != len(t.people) {
		return errors.New("apply membership changes separately")
	}
	if err := endSessions(ctx, tx, r.PersonID.String()); err != nil {
		return err
	}
	event := r.event(login, audit.IdentityRecovered)
	event.Data["hash"] = t.version.Hash
	event.Data["new_revision"] = strconv.FormatInt(r.Revision+1, 10)
	event.Data["actions"] = "invalidate sessions and pending links, unlink channels, cancel requests, revoke grants"
	var events []audit.Event
	for _, i := range sortedKeys(t.runtimes) {
		for _, id := range sortedKeys(t.runtimes[i]) {
			if t.runtimes[i][id].Person != r.Handle {
				continue
			}
			changes, err := endAccess(ctx, tx, r.Tenant, i, id, event.Actor, "Identity Recovery.", event.OccurredAt, nil)
			if err != nil {
				return err
			}
			events = append(events, changes...)
		}
	}
	if *r.Compromise {
		changes, err := r.endReviewedAccess(ctx, tx, event)
		if err != nil {
			return err
		}
		events = append(events, changes...)
	}
	if _, err := tx.Exec(ctx, `WITH next_epoch AS (UPDATE identity_epoch SET epoch=epoch+1 RETURNING epoch)
 UPDATE people SET binding=$2,revision=revision+1,suspended=false,login_epoch=(SELECT epoch FROM next_epoch)
 WHERE person_id=$1`, r.PersonID, replacement); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE identity_recoveries SET completed=true WHERE operation=$1", r.Operation); err != nil {
		return err
	}
	return appendLifecycle(ctx, tx, append(events, event))
}

// A compromised Reviewer may have approved work for another Person.
// Keep the immutable Decisions and limit cleanup to their own approvals.
func (r recovery) endReviewedAccess(ctx context.Context, tx pgx.Tx, operator audit.Event) ([]audit.Event, error) {
	const reason = "Reviewer identity compromised."
	rows, err := tx.Query(ctx, `WITH approvals AS (
 SELECT approval_request_id FROM decisions WHERE tenant=$1 AND reviewer=$2 AND verdict='approve'
 ), cancelled AS (
 UPDATE approval_requests SET state='cancelled',cancel_reason=$3,decided_at=$4
 WHERE state='pending' AND id IN (SELECT approval_request_id FROM approvals)
 RETURNING integration,runtime_id,represented_user,id
 ), revoked AS (
 UPDATE grants SET state='revoked',revoked_at=$4
 WHERE state='active' AND approval_request_id IN (SELECT approval_request_id FROM approvals)
 RETURNING integration,runtime_id,represented_user,approval_request_id,id
 )
 SELECT integration,runtime_id,coalesce(represented_user,''),id,NULL::uuid FROM cancelled
 UNION ALL SELECT integration,runtime_id,coalesce(represented_user,''),approval_request_id,id FROM revoked`, r.Tenant, r.Handle, reason, operator.OccurredAt)
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (audit.Event, error) {
		ev := audit.Event{Tenant: r.Tenant, Actor: operator.Actor, OccurredAt: operator.OccurredAt, Reviewer: r.Handle, Type: audit.ApprovalRequestCancelled, Reason: reason}
		err := row.Scan(&ev.Integration, &ev.Requester, &ev.RepresentedUser, &ev.ApprovalRequestID, &ev.GrantID)
		if ev.GrantID != nil {
			ev.Type = audit.GrantRevoked
		}
		return ev, err
	})
	if err != nil {
		return nil, err
	}
	closed, err := db.New(tx).BlockReviewerWork(ctx, db.BlockReviewerWorkParams{
		Tenant: r.Tenant, Reviewer: r.Handle, Now: operator.OccurredAt,
	})
	if err != nil {
		return nil, err
	}
	operator.Reason = reason
	return append(events, audit.CancelledDispatches(closed, operator)...), nil
}
