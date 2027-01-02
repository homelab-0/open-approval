package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Migrate applies every pending migration as the role ownerURL connects as.
// A Postgres session advisory lock serializes concurrent callers, so several
// replicas can start at once.
//
// When serviceURL connects as a different role, Migrate then grants that
// role what the service needs and no more: on audit_events, only INSERT and
// SELECT, deleting only through prune_audit_events (ADR-0004).
func Migrate(ctx context.Context, ownerURL, serviceURL string) error {
	// Parsed as a pool's URL, so pool settings such as pool_max_conns are
	// understood rather than sent to Postgres as runtime parameters.
	owner, err := pgxpool.ParseConfig(ownerURL)
	if err != nil {
		return fmt.Errorf("database URL: %w", err)
	}
	db := stdlib.OpenDB(*owner.ConnConfig)
	defer db.Close()
	fsys, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys, goose.WithSessionLocker(locker))
	if err != nil {
		return fmt.Errorf("load migrations: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return grantService(ctx, db, serviceURL)
}

// grantService gives the service's role its privileges on every table, which
// it does after each migration so new tables are covered too.
func grantService(ctx context.Context, db *sql.DB, serviceURL string) error {
	service, err := pgxpool.ParseConfig(serviceURL)
	if err != nil {
		return fmt.Errorf("database URL: %w", err)
	}
	cfg := service.ConnConfig
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var owner, schema string
	if err := tx.QueryRowContext(ctx, "SELECT current_user, current_schema()").Scan(&owner, &schema); err != nil {
		return err
	}
	if cfg.User == owner {
		return nil
	}
	role, in := pgx.Identifier{cfg.User}.Sanitize(), pgx.Identifier{schema}.Sanitize()
	for _, stmt := range []string{
		// Replicas starting together would otherwise race on the catalog rows.
		"SELECT pg_advisory_xact_lock(hashtextextended('open_approval.grants', 0))",
		fmt.Sprintf("GRANT USAGE ON SCHEMA %s TO %s", in, role),
		fmt.Sprintf("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %s TO %s", in, role),
		fmt.Sprintf("REVOKE INSERT, UPDATE, DELETE ON %s.goose_db_version FROM %s", in, role),
		fmt.Sprintf("REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON %s.audit_events FROM %s", in, role),
		fmt.Sprintf("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON %[1]s.authorization_minimum, %[1]s.authorization_operations FROM %[2]s", in, role),
		fmt.Sprintf("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON %s.runtime_controls FROM %s", in, role),
		fmt.Sprintf("GRANT UPDATE (paused, disabled, generation, consent_revision) ON %s.runtime_controls TO %s", in, role),
		fmt.Sprintf("REVOKE UPDATE, DELETE, TRUNCATE ON %s.direct_consents FROM %s", in, role),
		fmt.Sprintf("REVOKE UPDATE, DELETE, TRUNCATE ON %s.review_operations FROM %s", in, role),
		fmt.Sprintf("GRANT UPDATE (withdrawn_at) ON %s.direct_consents TO %s", in, role),
		// The service can complete a claim and close replay, never rewrite
		// the original authorization evidence.
		fmt.Sprintf("REVOKE UPDATE, TRUNCATE ON %s.authorizations FROM %s", in, role),
		fmt.Sprintf("GRANT UPDATE (dispatched_at, claimant_hash, outcome_due_by, replay_blocked, outcome, outcome_at, settled_outcome, settled_at, settled_by_kind, settled_by) ON %s.authorizations TO %s", in, role),
		// Activation is permanent, including across service rollbacks.
		fmt.Sprintf("REVOKE UPDATE, DELETE ON %[1]s.protected_integrations, %[1]s.interactive_runtimes, %[1]s.shared_runtimes FROM %[2]s", in, role),
		// Ordinary reconciliation can enroll and remove members. Authorizing
		// replacements and consuming operations require the operator login.
		fmt.Sprintf("REVOKE INSERT, UPDATE, DELETE ON %[1]s.identity_recoveries, %[1]s.identity_epoch FROM %[2]s", in, role),
		fmt.Sprintf("REVOKE UPDATE, DELETE ON %[1]s.identity_history, %[1]s.people FROM %[2]s", in, role),
		fmt.Sprintf("GRANT UPDATE (member, revision) ON %s.people TO %s", in, role),
		fmt.Sprintf("REVOKE INSERT, UPDATE ON %s.identity_baselines FROM %s", in, role),
		// Retention deletes only through the table owner's function.
		fmt.Sprintf("GRANT EXECUTE ON FUNCTION %s.prune_audit_events(text, bigint) TO %s", in, role),
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("grant the service role: %w", err)
		}
	}
	return tx.Commit()
}

// AuditTrailUnprotected reports whether the role pool connects as could
// change or remove audit events: by being a superuser, by owning the table
// or its schema (which it could drop), or by holding UPDATE, DELETE or
// TRUNCATE on it. On Postgres 15+ the database owner owns the public schema
// through pg_database_owner.
func AuditTrailUnprotected(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	var unprotected bool
	err := pool.QueryRow(ctx, `
		SELECT r.rolsuper
		    OR pg_has_role(current_user, c.relowner, 'MEMBER')
		    OR pg_has_role(current_user, n.nspowner, 'MEMBER')
		    OR has_table_privilege(c.oid, 'UPDATE, DELETE, TRUNCATE')
		FROM pg_roles r, pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE r.rolname = current_user AND c.oid = 'audit_events'::regclass`).Scan(&unprotected)
	return unprotected, err
}
