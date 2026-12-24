package app_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

func TestAcceptance_PruningOldEventsLeavesAVerifiableChain(t *testing.T) {
	oa := oatest.Start(t, household, anchoring(), oatest.WithEnv("OA_AUDIT_RETENTION", "30d"), oatest.WithEnv("OA_RETENTION_INTERVAL", "50ms"))
	gw := oa.Integration(gatewayToken)
	authorize(gw, "alice-assistant", "old", "k1")
	old := oa.AuditChain()
	last := old[len(old)-1]
	waitFor(t, func() bool {
		as := anchorsFor(t, oa.Logs(), "household")
		return len(as) > 0 && as[len(as)-1]["seq"] == float64(last.Seq)
	})

	// A month and a day later, everything from then is past retention.
	oa.Clock.Advance(31 * 24 * time.Hour)
	authorize(gw, "alice-assistant", "new", "k2")
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "retention.pruned")) == 1 })

	events := oa.AuditEvents()
	if first := events[0]["seq"].(float64); first != float64(last.Seq+1) {
		t.Fatalf("the chain starts at seq %v, want %d", first, last.Seq+1)
	}
	checkpoint := eventsOfType(events, "retention.pruned")[0]
	data := checkpoint["data"].(map[string]any)
	if data["through_seq"] != fmt.Sprint(last.Seq) || data["through_hash"] != hex.EncodeToString(last.Hash) ||
		data["pruned"] != fmt.Sprint(len(old)) || checkpoint["actor"].(map[string]any)["id"] != "retention" {
		t.Errorf("retention.pruned = %v", checkpoint)
	}
	// Pruning again, with nothing old left, records nothing.
	time.Sleep(200 * time.Millisecond)
	if n := len(eventsOfType(oa.AuditEvents(), "retention.pruned")); n != 1 {
		t.Errorf("%d checkpoints", n)
	}

	env := map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}
	logFile := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(logFile, []byte(oa.Logs()), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, stderr := run(t, env, "audit", "verify", "--anchors", logFile); code != 0 {
		t.Fatalf("after pruning: exit %d\n%s%s", code, out, stderr)
	}

	// Deleting the first event the prune kept leaves a start no checkpoint
	// accounts for.
	if err := oa.AsDatabaseAdmin(`ALTER TABLE audit_events DISABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if err := oa.AsDatabaseAdmin(`DELETE FROM audit_events WHERE tenant = 'household' AND seq = $1`, last.Seq+1); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run(t, env, "audit", "verify"); code != 1 || !strings.Contains(stderr, fmt.Sprintf("seq %d", last.Seq+2)) {
		t.Errorf("without the first kept event: exit %d\n%s", code, stderr)
	}
}

// The service's role deletes audit events only through prune_audit_events,
// which keeps whatever its own checks refuse to give up.
func TestRetention_TheServiceCanOnlyPruneOldCheckpointedEvents(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	authorize(gw, "alice-assistant", "old", "k1")
	if err := oa.AsService(`DELETE FROM audit_events`); err == nil {
		t.Error("the service deleted audit events directly")
	}
	// Months old by the database's clock, but no checkpoint accounts for them.
	err := oa.AsService(`SELECT prune_audit_events('household', 1)`)
	if err == nil || !strings.Contains(err.Error(), "no retention.pruned checkpoint") {
		t.Errorf("pruning without a checkpoint: %v", err)
	}
	// A temporary table of the same name, holding a checkpoint, is not the
	// table the function prunes.
	err = oa.AsService(`
		CREATE TEMP TABLE audit_events (tenant text, seq bigint, type text, occurred_at timestamptz, event jsonb);
		GRANT ALL ON audit_events TO PUBLIC;
		INSERT INTO audit_events VALUES
			('household', 1, 'session.login', now() - interval '90 days', '{}'),
			('household', 2, 'retention.pruned', now() - interval '90 days', '{"data":{"through_seq":"1"}}');
		SELECT prune_audit_events('household', 1);`)
	if err == nil || !strings.Contains(err.Error(), "no retention.pruned checkpoint") {
		t.Errorf("pruning through a temporary table: %v", err)
	}
	// Recent by the database's clock, whatever the service's says.
	oa.Clock.Advance(time.Since(oatest.Epoch))
	authorize(gw, "alice-assistant", "recent", "k2")
	head := oa.AuditChain()
	err = oa.AsService(`SELECT prune_audit_events('household', $1)`, head[len(head)-1].Seq)
	if err == nil || !strings.Contains(err.Error(), "younger than 30 days") {
		t.Errorf("pruning a recent event: %v", err)
	}
	if got := oa.AuditChain(); len(got) != len(head) || got[0].Seq != 1 {
		t.Errorf("the trail changed: %d events from seq %d", len(got), got[0].Seq)
	}
}

func TestServe_RefusesARetentionUnderThirtyDays(t *testing.T) {
	oa := oatest.Start(t, household)
	// 213534 days wraps a time.Duration round to just over 30 days.
	for _, retention := range []string{"29d", "719h", "213534d", "-200000d", "forever"} {
		env := map[string]string{
			"OA_DATABASE_URL": oa.DatabaseURL, "OA_OIDC_ISSUER": oa.Issuer.URL, "OA_OIDC_CLIENT_ID": "c", "OA_OIDC_CLIENT_SECRET": "s",
			"OA_POLICY_DIR": oa.PolicyDir, "OA_AUDIT_RETENTION": retention,
		}
		if code, _, stderr := run(t, env, "serve"); code != 1 || !strings.Contains(stderr, "OA_AUDIT_RETENTION must be") {
			t.Errorf("%s: exit %d\n%s", retention, code, stderr)
		}
	}
}

// retaining runs the retention job every 50ms.
func retaining() oatest.Option { return oatest.WithEnv("OA_RETENTION_INTERVAL", "50ms") }

func TestAcceptance_RequestsAndGrantsAreDeletedNinetyDaysAfterTheyAreFinal(t *testing.T) {
	oa := oatest.Start(t, household, sweeping(), retaining())
	gw := oa.Integration(gatewayToken)
	once := approvedInvocation(t, oa, gw, "once")
	if res := reportOutcome(gw, allowed(t, authorize(gw, "alice-assistant", "once", "k1")), "executed", "o1"); res.Status != http.StatusOK {
		t.Fatalf("reporting: %d %s", res.Status, res.Body)
	}
	denied := pendingRef(t, authorize(gw, "alice-assistant", "no", "k2"))
	decide(t, oa, "alice-subject", denied, "deny")
	expired := pendingRef(t, authorize(gw, "alice-assistant", "ignored", "k3"))
	// Its claim goes unreported, so its Outcome is unknown until settled.
	held := reusableRequest(t, oa, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "ask", "k4"))
	found := func(ref *gen.ApprovalRequestRef) bool {
		return gw.Get("/v1/approval-requests/"+ref.Id.String()).Status == http.StatusOK
	}

	// Its claim times out within minutes: long before 90 days, it is only
	// being unsettled that keeps it.
	oa.Clock.Advance(5 * time.Minute)
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "outcome.timed_out")) == 1 })
	oa.Clock.Advance(89 * 24 * time.Hour)
	time.Sleep(300 * time.Millisecond)
	for name, ref := range map[string]*gen.ApprovalRequestRef{"once": once, "denied": denied, "expired": expired, "held": held} {
		if !found(ref) {
			t.Fatalf("%s was deleted before 90 days", name)
		}
	}

	oa.Clock.Advance(2 * 24 * time.Hour)
	waitFor(t, func() bool { return !found(once) && !found(denied) && !found(expired) })
	if !found(held) {
		t.Error("a request whose Outcome is unsettled was deleted")
	}
	if !requestPage(t, oa, "alice-subject", held).Has("unknown-" + claim.Id.String()) {
		t.Error("the unsettled request's page lost its claim")
	}
	// Their history stays on the trail, linking to a request only while it
	// is kept.
	created := eventsOfType(oa.AuditEvents(), "approval_request.created")
	if len(created) != 4 {
		t.Errorf("%d approval_request.created events", len(created))
	}
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	activity := b.Get("/activity")
	for _, ev := range created {
		id := ev["id"].(string)
		if !activity.Has("ev-" + id) {
			t.Errorf("Activity lacks %s", id)
		}
		if linked, want := activity.Has("request-"+id), ev["approval_request_id"] == held.Id.String(); linked != want {
			t.Errorf("event %s links to its request: %v, want %v", id, linked, want)
		}
	}

	// Settled at last, it is final from then.
	if page := settleFrom(t, oa, "alice-subject", held, claim, "executed"); page.Status != http.StatusOK {
		t.Fatalf("settling: %d", page.Status)
	}
	oa.Clock.Advance(89 * 24 * time.Hour)
	time.Sleep(300 * time.Millisecond)
	if !found(held) {
		t.Fatal("deleted before 90 days after its Outcome was settled")
	}
	oa.Clock.Advance(2 * 24 * time.Hour)
	waitFor(t, func() bool { return !found(held) })
}

func TestRetention_KeepsEachRequestNinetyDaysFromWhenAllOfItIsFinal(t *testing.T) {
	// Without the sweep, nothing expires: a pending request stays pending,
	// an unused Grant active.
	oa := oatest.Start(t, withRule("    reusable_lifetime: 3d\n"), retaining())
	gw := oa.Integration(gatewayToken)
	found := func(ref *gen.ApprovalRequestRef) bool {
		return gw.Get("/v1/approval-requests/"+ref.Id.String()).Status == http.StatusOK
	}
	denied := pendingRef(t, authorize(gw, "alice-assistant", "no", "k1"))
	decide(t, oa, "alice-subject", denied, "deny")
	pending := pendingRef(t, authorize(gw, "alice-assistant", "waiting", "k2"))
	active := reusableRequest(t, oa, gw)
	revoked := pendingRef(t, authorize(gw, "bob-assistant", "revoked", "k3"))
	decideAs(t, oa, "bob-subject", revoked, "approve", map[string]string{"shape": "named-reusable"})

	// Decided now, its Grant revoked two days later: final from then.
	oa.Clock.Advance(2 * 24 * time.Hour)
	if page := grantsPage(t, oa, "bob-subject").Form("revoke-" + grantOf(t, gw, revoked)).Submit(); page.Status != http.StatusOK {
		t.Fatalf("revoking: %d", page.Status)
	}
	oa.Clock.Advance(89 * 24 * time.Hour)
	waitFor(t, func() bool { return !found(denied) })
	for name, ref := range map[string]*gen.ApprovalRequestRef{"pending": pending, "active": active, "revoked": revoked} {
		if !found(ref) {
			t.Errorf("the %s request was deleted", name)
		}
	}
	oa.Clock.Advance(2 * 24 * time.Hour)
	waitFor(t, func() bool { return !found(revoked) })
	oa.Clock.Advance(365 * 24 * time.Hour)
	time.Sleep(300 * time.Millisecond)
	if !found(pending) || !found(active) {
		t.Error("a request not yet final was deleted")
	}
}
func TestRetention_ConcurrentReplicasPruneOnce(t *testing.T) {
	opts := []oatest.Option{oatest.WithEnv("OA_AUDIT_RETENTION", "30d"), retaining()}
	oa := oatest.Start(t, household, opts...)
	replica := oatest.Start(t, household, append(opts, oatest.WithIssuer(oa.Issuer), oatest.WithDatabase(oa.DatabaseURL))...)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "old", "k1"))
	decide(t, oa, "alice-subject", ref, "deny")
	old := len(oa.AuditEvents())

	// Both replicas' clocks move on, and both prune.
	for _, i := range []*oatest.Instance{oa, replica} {
		i.Clock.Advance(91 * 24 * time.Hour)
	}
	waitFor(t, func() bool {
		return len(eventsOfType(oa.AuditEvents(), "retention.pruned")) > 0 && gw.Get("/v1/approval-requests/"+ref.Id.String()).Status == http.StatusNotFound
	})
	time.Sleep(200 * time.Millisecond)
	checkpoints := eventsOfType(oa.AuditEvents(), "retention.pruned")
	if len(checkpoints) != 1 || checkpoints[0]["data"].(map[string]any)["pruned"] != fmt.Sprint(old) {
		t.Errorf("checkpoints = %v, want one for %d events", checkpoints, old)
	}
	if code, out, stderr := run(t, map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}, "audit", "verify"); code != 0 {
		t.Errorf("verify: exit %d\n%s%s", code, out, stderr)
	}
	if logs := oa.Logs() + replica.Logs(); strings.Contains(logs, "prune failed") {
		t.Errorf("a replica's prune failed:\n%s", logs)
	}
}

func TestRetention_AServiceClockAheadOfTheDatabasesPrunesNothingTooYoung(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_AUDIT_RETENTION", "30d"), retaining())
	gw := oa.Integration(gatewayToken)
	// An event stamped now by both clocks, then the service's runs 31 days
	// ahead of the database's.
	oa.Clock.Advance(time.Since(oatest.Epoch))
	recent := pendingRef(t, authorize(gw, "alice-assistant", "recent", "k1"))
	oa.Clock.Advance(31 * 24 * time.Hour)
	authorize(gw, "alice-assistant", "later", "k2")
	time.Sleep(300 * time.Millisecond)

	if logs := oa.Logs(); strings.Contains(logs, "prune failed") {
		t.Errorf("the prune failed:\n%s", logs)
	}
	created := false
	for _, ev := range eventsOfType(oa.AuditEvents(), "approval_request.created") {
		created = created || ev["approval_request_id"] == recent.Id.String()
	}
	if !created {
		t.Error("an event younger than 30 days by the database's clock was pruned")
	}
}

func TestRetention_PrunesOnlyAStartOfTheChainThatIsAllOld(t *testing.T) {
	opts := []oatest.Option{oatest.WithEnv("OA_AUDIT_RETENTION", "30d"), retaining()}
	oa := oatest.Start(t, household, opts...)
	// A replica whose clock runs 20 days ahead stamps an event between two
	// of the other's.
	replica := oatest.Start(t, household, append(opts, oatest.WithIssuer(oa.Issuer), oatest.WithDatabase(oa.DatabaseURL))...)
	replica.Clock.Advance(20 * 24 * time.Hour)
	gw := oa.Integration(gatewayToken)
	authorize(gw, "alice-assistant", "first", "k1")
	ahead := pendingRef(t, authorize(replica.Integration(gatewayToken), "alice-assistant", "ahead", "k2"))
	authorize(gw, "alice-assistant", "after", "k3")

	// 31 days on by the first replica's clock, only what came before the
	// event stamped 20 days ahead is old enough to go.
	oa.Clock.Advance(31 * 24 * time.Hour)
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "retention.pruned")) == 1 })
	events := oa.AuditEvents()
	if at := events[0]["occurred_at"]; at != oatest.Epoch.Add(20*24*time.Hour).Format(time.RFC3339) {
		t.Errorf("the chain now starts with an event at %v, want the first stamped ahead", at)
	}
	kept := false
	for _, ev := range eventsOfType(events, "approval_request.created") {
		kept = kept || ev["approval_request_id"] == ahead.Id.String()
	}
	if !kept {
		t.Error("the event stamped ahead was pruned")
	}
	if code, out, stderr := run(t, map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}, "audit", "verify"); code != 0 {
		t.Errorf("verify: exit %d\n%s%s", code, out, stderr)
	}
}

func TestRetention_KeepsEventsNotYetCopiedToStdout(t *testing.T) {
	oa := oatest.Start(t, household)
	authorize(oa.Integration(gatewayToken), "alice-assistant", "old", "k1")
	old := len(oa.AuditEvents())

	// Another session holds the stdout copy, and copies nothing.
	ctx := context.Background()
	holder, err := pgx.Connect(ctx, oa.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx) //nolint:errcheck // a test
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended('audit-export', 0))`); err != nil {
		t.Fatal(err)
	}
	replica := oatest.Start(t, household, oatest.WithIssuer(oa.Issuer), oatest.WithDatabase(oa.DatabaseURL), retaining(),
		oatest.WithEnv("OA_AUDIT_STDOUT", "true"), oatest.WithEnv("OA_AUDIT_RETENTION", "30d"))
	replica.Clock.Advance(31 * 24 * time.Hour)
	time.Sleep(300 * time.Millisecond)
	if n := len(eventsOfType(oa.AuditEvents(), "retention.pruned")); n != 0 {
		t.Fatal("events not yet copied to stdout were pruned")
	}

	// Once copied, they go.
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_unlock(hashtextextended('audit-export', 0))`); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "retention.pruned")) == 1 })
	if n := len(stdoutEvents(t, replica.Stdout())); n < old {
		t.Errorf("%d of %d events copied before they were pruned", n, old)
	}
}
