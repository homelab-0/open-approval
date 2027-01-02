package policy

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
)

// OperateRuntime authenticates using the database owner connection. Never
// accept a caller-supplied actor name or authorize this via an Integration.
func OperateRuntime(ctx context.Context, conn *pgx.Conn, args []string) error {
	if len(args) < 3 {
		return errors.New("expected runtime action, tenant and target")
	}
	action, tenant := args[0], args[1]
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		login, err := operatorLogin(ctx, tx)
		if err != nil {
			return err
		}
		if action == "activate" {
			// Serialize the first database-wide transition with admissions
			// holding registration locks, including on other Tenants.
			if _, err := tx.Exec(ctx, "LOCK TABLE runtime_sets IN EXCLUSIVE MODE"); err != nil {
				return err
			}
		}
		var revision int64
		if err := tx.QueryRow(ctx, "SELECT revision FROM runtime_sets WHERE tenant=$1 FOR UPDATE", tenant).Scan(&revision); err != nil {
			return err
		}
		actor := audit.Actor{Kind: audit.ActorOperator, ID: login}
		now := time.Now().UTC()
		event := audit.Event{Tenant: tenant, Type: audit.RuntimeChanged, OccurredAt: now, Actor: actor, Reason: action, Data: map[string]string{"revision": strconv.FormatInt(revision, 10)}}
		if action == "adopt" && len(args) == 3 && hashRe.MatchString(args[2]) && revision == 0 {
			if _, err := tx.Exec(ctx, "UPDATE runtime_sets SET fingerprint=$2 WHERE tenant=$1", tenant, args[2]); err != nil {
				return err
			}
			event.Data["hash"] = args[2]
			return appendLifecycle(ctx, tx, []audit.Event{event})
		}
		if len(args) < 4 || revision == 0 {
			return errors.New("invalid operation or unverified registration baseline")
		}
		i, id := args[2], args[3]
		event.Integration = i
		event.Requester = id
		if err := tx.QueryRow(ctx, `SELECT person FROM runtime_bindings JOIN integration_tenants USING(integration)
 WHERE tenant=$1 AND integration=$2 AND runtime_id=$3 AND NOT retired`, tenant, i, id).Scan(&event.RepresentedUser); err != nil {
			return err
		}
		switch {
		case action == "activate" && len(args) == 5 && args[4] == event.Data["revision"]:
			return activate(ctx, tx, event)
		case action == "resume" && len(args) == 5 && args[4] == event.Data["revision"]:
			if _, err := tx.Exec(ctx, "UPDATE runtime_bindings SET suspended=false WHERE integration=$1 AND runtime_id=$2", i, id); err != nil {
				return err
			}
			return appendLifecycle(ctx, tx, []audit.Event{event})
		case action == "disable" && len(args) == 4:
			if _, err := tx.Exec(ctx, "UPDATE runtime_bindings SET suspended=true WHERE integration=$1 AND runtime_id=$2", i, id); err != nil {
				return err
			}
			event.Reason = "Emergency disable."
		case action == "revoke" && len(args) == 5:
			result, err := tx.Exec(ctx, `UPDATE runtime_credentials SET compromised=true
 WHERE integration=$1 AND runtime_id=$2 AND credential_id=$3 AND NOT retired AND NOT compromised`, i, id, args[4])
			if err != nil {
				return err
			}
			if result.RowsAffected() != 1 {
				return errors.New("no matching active credential")
			}
			event.Data["credential_id"] = args[4]
			event.Reason = "Credential compromise."
		default:
			return errors.New("invalid Runtime command or stale revision")
		}
		events, err := endAccess(ctx, tx, tenant, i, id, actor, event.Reason, now, nil)
		if err != nil {
			return err
		}
		return appendLifecycle(ctx, tx, append(events, event))
	})
}

// Only the authenticated database principal may authorize an operation.
func operatorLogin(ctx context.Context, tx pgx.Tx) (string, error) {
	var login string
	var owner bool
	if err := tx.QueryRow(ctx, `SELECT session_user::text, pg_has_role(session_user,relowner,'MEMBER') FROM pg_class WHERE oid='runtime_sets'::regclass`).Scan(&login, &owner); err != nil {
		return "", err
	}
	if !owner {
		return "", errors.New("operator commands require an authenticated database owner")
	}
	return login, nil
}
