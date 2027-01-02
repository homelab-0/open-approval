package policy

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Check extended rules against durable enrollment, including on reload.
// Plain reviewed rules remain usable on unmodified routes.
func (t *Tenant) checkEnrollment(ctx context.Context, tx pgx.Tx) error {
	for _, r := range t.exactRules {
		if r.approval == "" {
			continue
		}
		var enrolled bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM runtime_controls WHERE integration=$1 AND runtime_id=$2)`, r.match.integration[0], r.match.runtime[0]).Scan(&enrolled)
		if err != nil {
			return err
		}
		if !enrolled {
			return conflict("approval rules require explicit Runtime activation")
		}
	}
	return nil
}

// Activation is a one-way operator action. The first enrollment, the global
// minimum and its audit entry become visible together. Retries never reset
// pause, generation, consent or previously recorded activation time.
func activate(ctx context.Context, tx pgx.Tx, event audit.Event) error {
	var version *int64
	err := tx.QueryRow(ctx, `SELECT operation_policy FROM runtime_sets WHERE tenant=$1`, event.Tenant).Scan(&version)
	if err != nil {
		return err
	}
	if version == nil {
		return errors.New("prepare a policy-dispatch service before activation")
	}
	first, err := tx.Exec(ctx, "INSERT INTO authorization_minimum DEFAULT VALUES ON CONFLICT DO NOTHING")
	if err != nil {
		return err
	}
	row, err := tx.Exec(ctx, `INSERT INTO runtime_controls(integration,runtime_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, event.Integration, event.Requester)
	if err != nil || row.RowsAffected() == 0 {
		return err
	}
	event.Type, event.PolicyVersion = audit.RuntimeActivated, version
	event.Reason = "Enrolled Runtime in policy dispatch."
	if first.RowsAffected() != 0 {
		event.Reason = "Activated the database minimum and enrolled Runtime in policy dispatch."
	}
	event.Data["minimum"] = "2"
	return audit.Append(ctx, db.New(tx), event)
}

// RuntimeStatus reports the durable boundary even when no service can start.
func RuntimeStatus(ctx context.Context, conn *pgx.Conn, tenant, integration, id string, out io.Writer) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := operatorLogin(ctx, tx); err != nil {
			return err
		}
		var revision, minimum int64
		var enrolled, paused, disabled, suspended bool
		err := tx.QueryRow(ctx, `SELECT s.revision,coalesce((SELECT minimum FROM authorization_minimum),0),
 c.integration IS NOT NULL,coalesce(c.paused,false),NOT r.enabled OR coalesce(c.disabled,false) OR coalesce(w.disabled,false),r.suspended
 FROM runtime_bindings r JOIN integration_tenants i USING(integration) JOIN runtime_sets s USING(tenant)
 LEFT JOIN runtime_controls c USING(integration,runtime_id) LEFT JOIN workload_bindings w USING(integration,runtime_id)
 WHERE i.tenant=$1 AND r.integration=$2 AND r.runtime_id=$3 AND NOT r.retired`, tenant, integration, id).Scan(&revision, &minimum, &enrolled, &paused, &disabled, &suspended)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "revision=%d minimum=%d enrolled=%t paused=%t disabled=%t suspended=%t\n", revision, minimum, enrolled, paused, disabled, suspended)
		return err
	})
}
