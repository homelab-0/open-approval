package app_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

// A disposable operator enrollment and a contract-aware service pool. Keep
// the released HTTP server on the old contract, even in these tests.
type controlLab struct {
	*oatest.Instance
	pool                       *pgxpool.Pool
	tenant                     *policy.Tenant
	slug, integration, runtime string
	sessions                   map[string][]byte
}

func enrollControl(t *testing.T, oa *oatest.Instance, slug, integration, runtime string, actors ...string) *controlLab {
	t.Helper()
	l := &controlLab{Instance: oa, slug: slug, integration: integration, runtime: runtime, sessions: map[string][]byte{}}
	c := storageConn(t, oa.DatabaseURL)
	for _, actor := range actors {
		oa.Browser(t).SignIn(actor + "-subject")
		var hash []byte
		if err := c.QueryRow(t.Context(), `SELECT s.token_hash FROM sessions s JOIN people p USING(person_id)
 WHERE p.tenant=$1 AND p.handle=$2`, slug, actor).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		l.sessions[actor] = hash
	}
	oa.Stop()
	owner := storageConn(t, pgtest.OwnerURL(t, oa.DatabaseURL))
	execStorage(t, owner, "INSERT INTO authorization_minimum DEFAULT VALUES")
	execStorage(t, owner, "INSERT INTO runtime_controls(integration,runtime_id) VALUES($1,$2)", integration, runtime)
	l.restart(t, "")
	return l
}

func (l *controlLab) restart(t *testing.T, doc string) {
	t.Helper()
	if l.pool != nil {
		l.pool.Close()
	}
	l.pool = pgtest.ContractPool(t, l.DatabaseURL)
	dir := l.PolicyDir
	if doc != "" {
		dir = t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "tenant.yaml"), []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
	}
	set, err := policy.Load(dir, l.Issuer.URL)
	if err != nil {
		t.Fatal(err)
	}
	live, err := policy.NewLive(t.Context(), set, policy.LiveOptions{Dir: dir, DeploymentIssuer: l.Issuer.URL, Pool: l.pool, Clock: l.Clock, SessionIdle: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	l.tenant, _ = live.Current().Tenant(l.slug)
}

func (l *controlLab) control(t *testing.T, actor string) policy.RuntimeControl {
	t.Helper()
	state, err := l.tenant.Control(t.Context(), l.pool, l.Clock, actor, l.integration, l.runtime)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func (l *controlLab) form(t *testing.T, actor, operation string) policy.ControlChange {
	t.Helper()
	return policy.ControlChange{SessionHash: l.sessions[actor], Integration: l.integration, RuntimeID: l.runtime,
		Operation: operation, Revision: l.tenant.RuntimeRevision, Generation: l.control(t, actor).Generation}
}

func (l *controlLab) submit(t *testing.T, actor string, ch policy.ControlChange, want error) {
	t.Helper()
	if err := l.tenant.ChangeControl(t.Context(), l.pool, l.Clock, actor, ch); !errors.Is(err, want) {
		t.Fatalf("%s %s: got %v want %v", actor, ch.Operation, err, want)
	}
}

func (l *controlLab) kill(t *testing.T, actor string, want error) {
	t.Helper()
	svc := approval.New(l.pool, l.Clock, approval.Options{})
	if err := svc.KillSwitch(t.Context(), l.tenant, actor, l.integration, l.runtime); !errors.Is(err, want) {
		t.Fatalf("kill as %s: got %v want %v", actor, err, want)
	}
}

func TestRuntimePauseWithoutGrants(t *testing.T) {
	l := enrollControl(t, oatest.Start(t, household), "household", "gateway", "bob-assistant", "alice", "bob", "sam")
	ctx := t.Context()
	if _, err := l.tenant.Control(ctx, l.pool, l.Clock, "sam", l.integration, l.runtime); !errors.Is(err, policy.ErrAssignment) {
		t.Fatalf("unrelated viewer: %v", err)
	}
	l.kill(t, "sam", approval.ErrNotPermitted)
	initial := l.control(t, "bob")
	if initial.Paused || initial.Generation < 1 {
		t.Fatalf("unexpected initial state %+v", initial)
	}
	l.kill(t, "bob", nil)
	paused := l.control(t, "alice")
	if !paused.Paused || paused.Generation <= initial.Generation {
		t.Fatalf("pause did not invalidate earlier work: %+v", paused)
	}
	l.submit(t, "bob", l.form(t, "bob", "resume"), policy.ErrAssignment)
	stale := l.form(t, "alice", "resume")
	forged := stale
	forged.SessionHash = l.sessions["sam"]
	l.submit(t, "alice", forged, policy.ErrAssignment)
	rotated := revision(strings.Replace(household, oatest.Hash("bob-assistant"), oatest.Hash("rotated"), 1), 2)
	l.restart(t, rotated)
	if state := l.control(t, "bob"); !state.Paused || state.Generation != paused.Generation {
		t.Fatalf("rotation changed pause: %+v", state)
	}
	if ok, err := l.tenant.RuntimeAvailable(ctx, db.New(l.pool), l.integration, "alice-assistant"); err != nil || !ok {
		t.Fatalf("sibling unavailable: %v", err)
	}
	if ok, err := l.tenant.RuntimeAvailable(ctx, db.New(l.pool), l.integration, l.runtime); err != nil || ok {
		t.Fatalf("paused runtime available: %v", err)
	}
	l.submit(t, "alice", stale, policy.ErrAssignment)
	resume := l.form(t, "alice", "resume")
	l.submit(t, "alice", resume, nil)
	if state := l.control(t, "bob"); state.Paused || state.Generation <= paused.Generation {
		t.Fatalf("stale attempts can return after resume: %+v", state)
	}
	l.kill(t, "alice", nil)
	l.submit(t, "alice", resume, policy.ErrAssignment)
}

func TestRuntimePauseInvalidatesWorkAcrossImmediateResume(t *testing.T) {
	ctx := t.Context()
	oa, call := directAutomation(t)
	gw := oa.Integration(gatewayToken)
	pendingRef(t, authorize(gw, "alice-assistant", "next", "waiting"))
	granted := pendingRef(t, authorize(gw, "alice-assistant", "approved", "ask"))
	decide(t, oa, "sam-subject", granted, "approve")
	l := enrollControl(t, oa, "household", "gateway", "alice-assistant", "alice", "sam")
	l.kill(t, "sam", approval.ErrNotPermitted)
	q := db.New(l.pool)
	call.Permission, call.DeclaredPermission = "write", new("write")
	if err := q.InsertAuthorization(ctx, call); err != nil {
		t.Fatal(err)
	}
	l.kill(t, "alice", nil)
	l.submit(t, "alice", l.form(t, "alice", "resume"), nil)
	var contained bool
	if err := l.pool.QueryRow(ctx, `SELECT a.replay_blocked AND a.outcome='not-executed' AND a.outcome_due_by IS NULL
 AND NOT EXISTS (SELECT FROM approval_requests WHERE state='pending')
 AND EXISTS (SELECT FROM approval_requests WHERE state='cancelled')
 AND EXISTS (SELECT FROM grants WHERE state='revoked')
 AND EXISTS (SELECT FROM audit_events WHERE type='runtime.kill_switch')
 FROM authorizations a WHERE a.id=$1`, call.ID).Scan(&contained); err != nil || !contained {
		t.Fatalf("old work survived: %v, %v", contained, err)
	}
	_, err := l.pool.Exec(ctx, `UPDATE authorizations SET dispatched_at=authorized_at,claimant_hash=repeat('b',64),
 outcome_due_by=authorized_at+interval '5 minutes' WHERE id=$1`, call.ID)
	sqlFailure(t, err, "23514")
	// Even an unspent challenge with a new operation key has its original generation.
	call.ID = uuid.New()
	call.OperationKeyHash = new(oatest.Hash("unspent"))
	sqlFailure(t, q.InsertAuthorization(ctx, call), "23514")
	call.RuntimeGeneration = new(l.control(t, "alice").Generation)
	if err := q.InsertAuthorization(ctx, call); err != nil {
		t.Fatal(err)
	}
	if _, err := l.pool.Exec(ctx, `UPDATE authorizations SET dispatched_at=authorized_at,claimant_hash=repeat('b',64),
 outcome_due_by=authorized_at+interval '5 minutes' WHERE id=$1`, call.ID); err != nil {
		t.Fatal(err)
	}
	l.kill(t, "alice", nil)
	if err := l.pool.QueryRow(ctx, `UPDATE authorizations SET outcome='executed',outcome_at=authorized_at WHERE id=$1
 RETURNING replay_blocked AND outcome_due_by IS NOT NULL`, call.ID).Scan(&contained); err != nil || !contained {
		t.Fatalf("late report: %v, %v", contained, err)
	}
}

func TestRuntimePauseRollsBackOnAuditFailure(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "approved")
	pendingRef(t, authorize(gw, "alice-assistant", "next", "pending"))
	l := enrollControl(t, oa, "household", "gateway", "alice-assistant", "alice")
	ctx := t.Context()
	owner := storageConn(t, pgtest.OwnerURL(t, oa.DatabaseURL))
	execStorage(t, owner, "ALTER TABLE audit_events ADD CONSTRAINT fail_pause CHECK (type <> 'runtime.kill_switch')")
	svc := approval.New(l.pool, l.Clock, approval.Options{})
	if err := svc.KillSwitch(ctx, l.tenant, "alice", l.integration, l.runtime); err == nil {
		t.Fatal("unaudited pause committed")
	}
	var intact bool
	if err := l.pool.QueryRow(ctx, `SELECT NOT paused AND generation=1
 AND EXISTS(SELECT FROM grants WHERE state='active')
 AND EXISTS(SELECT FROM approval_requests WHERE state='pending')
 AND NOT EXISTS(SELECT FROM audit_events WHERE type IN ('approval_request.cancelled','grant.revoked'))
 FROM runtime_controls`).Scan(&intact); err != nil || !intact {
		t.Fatalf("partial pause: %v %v", intact, err)
	}
	for _, stmt := range []string{"DELETE FROM runtime_controls", "INSERT INTO runtime_controls(integration,runtime_id) VALUES('gateway','bob-assistant')", "DELETE FROM direct_consents", "UPDATE direct_consents SET permission='write'"} {
		_, err := l.pool.Exec(ctx, stmt)
		sqlFailure(t, err, "42501")
	}
	_, err := l.pool.Exec(ctx, "UPDATE runtime_controls SET paused=true")
	sqlFailure(t, err, "23514")
}
