package app_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

func TestEmergencyDisable_SurvivesReconciliationAndNeedsOperator(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "saved")
	ref := pendingRef(t, authorize(gw, "alice-assistant", "pending", "ask"))
	args := []string{"runtime", "disable", "household", "gateway", "alice-assistant"}
	if code, _, _ := run(t, map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}, args...); code == 0 {
		t.Fatal("service role disabled a Runtime")
	}
	env := upgradeEnv(t, oa)
	if code, _, msg := run(t, env, args...); code != 0 {
		t.Fatal(msg)
	}
	refusedWith(t, authorize(gw, "alice-assistant", "saved", "immediate"), "runtime_disabled")
	cancelled(t, gw, ref, "Emergency disable.")
	oa = oa.Restart(revision(household, 2))
	gw = oa.Integration(gatewayToken)
	refusedWith(t, authorize(gw, "alice-assistant", "saved", "after-restart"), "runtime_disabled")
	if code, _, msg := run(t, env, "runtime", "resume", "household", "gateway", "alice-assistant", "2"); code != 0 {
		t.Fatal(msg)
	}
	pendingRef(t, authorize(gw, "alice-assistant", "saved", "again"))
	if code, _, msg := run(t, env, "runtime", "revoke", "household", "gateway", "alice-assistant", oatest.Hash("alice-assistant")); code != 0 {
		t.Fatal(msg)
	}
	refusedWith(t, authorize(gw, "alice-assistant", "new", "revoked"), "runtime_disabled")
	pendingRef(t, authorize(gw, "bob-assistant", "new", "unrelated"))
}

func TestRotation_PreservesAccessOnlyForCurrentCredentials(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "one")
	waiting := pendingRef(t, authorize(gw, "alice-assistant", "two", "before-rotation"))
	stale := oa.Replica()
	old := oatest.Hash("alice-assistant")
	next := oatest.Hash("v2")
	refusedWith(t, withCredential(gw, "v2", "one", "early"), "runtime_disabled")
	inv := invocation("alice-assistant", "one")
	delete(inv, "credential_id")
	if res := gw.Post("/v1/authorizations", map[string]any{"invocation": inv}, "missing"); res.Status != http.StatusUnprocessableEntity {
		t.Fatalf("missing credential status %d", res.Status)
	}
	overlap := revision(strings.Replace(household, old, next+`", "`+old, 1), 2)
	oa = oa.Restart(overlap)
	gw = oa.Integration(gatewayToken)
	refusedWith(t, authorize(stale.Integration(gatewayToken), "alice-assistant", "one", "stale"), "runtime_disabled")
	allowed(t, withCredential(gw, "v2", "one", "use"))
	for _, res := range []*oatest.Response{
		authorize(gw, "alice-assistant", "two", "overlap"),
		withCredential(gw, "v2", "two", "current"),
	} {
		if again := pendingRef(t, res); again.Id != waiting.Id {
			t.Fatal("credential rotation replaced the pending request")
		}
	}
	oa.Clock.Advance(time.Hour)
	refusedWith(t, authorize(gw, "alice-assistant", "two", "expired"), "runtime_disabled")
	oa = oa.Restart(revision(strings.Replace(household, old, next, 1), 3))
	gw = oa.Integration(gatewayToken)
	refusedWith(t, authorize(gw, "alice-assistant", "two", "retired"), "runtime_disabled")
	oa.CheckReviews(oatest.ReviewCounts{Requests: 2, Decisions: 1, Grants: 1, Consumed: 1, Authorizations: 1})
}

func TestRuntimeRevision_RejectsRollbackAndRetiredIDs(t *testing.T) {
	oa := oatest.Start(t, household)
	approvedInvocation(t, oa, oa.Integration(gatewayToken), "write")
	renamed := revision(strings.Replace(household, "person: alice", "person: alice\n      name: Code", 1), 2)
	oa = oa.Restart(renamed)
	claim := allowed(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "write", "run"))
	oa = oa.Restart(revision(removeAliceRuntime(household), 3))
	gw := oa.Integration(gatewayToken)
	if res := gw.Post("/v1/authorizations/"+claim.Id.String()+"/outcome", map[string]any{"outcome": "executed"}, "late"); res.Status != 200 {
		t.Fatalf("late report: %d", res.Status)
	}
	for _, bad := range []string{household, revision(household, 3), revision(household, 4), revision(strings.Replace(household, "alice-assistant:", "new-runtime:", 1), 4)} {
		if code, _, _ := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", bad)), "serve"); code == 0 {
			t.Error("accepted rollback or reused identifier")
		}
	}
	replacement := revision(strings.Replace(renamed, "alice-assistant:", "new-runtime:", 1), 4)
	oa = oa.Restart(strings.Replace(replacement, oatest.Hash("alice-assistant"), oatest.Hash("new-runtime"), 1))
	pendingRef(t, authorize(oa.Integration(gatewayToken), "new-runtime", "write", "replacement"))
}

func TestRuntimeMigration_AdoptsOnlyTheVerifiedDocument(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "write")
	ref := pendingRef(t, authorize(gw, "alice-assistant", "pending", "pending"))
	original := approvedInvocation(t, oa, gw, "dispatched")
	claim := allowed(t, authorize(gw, "alice-assistant", "dispatched", "execute"))
	rollBackTo(t, oa, 14)
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", household))
	if code, _, msg := run(t, env, "migrate"); code != 0 {
		t.Fatal(msg)
	}
	if code, _, msg := run(t, env, "serve"); code == 0 || !strings.Contains(msg, "runtime adopt") {
		t.Fatalf("unverified upgrade: %s", msg)
	}
	if code, _, msg := run(t, env, "runtime", "adopt", "household", oatest.Hash(remapAlice())); code != 0 {
		t.Fatal(msg)
	}
	if code, _, msg := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", remapAlice())), "serve"); code == 0 || !strings.Contains(msg, "ambiguous active assignment") {
		t.Fatalf("unverified assignment: %s", msg)
	}
	if code, _, msg := run(t, env, "runtime", "adopt", "household", oatest.Hash(household)); code != 0 {
		t.Fatal(msg)
	}
	if code, _, _ := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", remapAlice())), "serve"); code == 0 {
		t.Fatal("approved a different baseline")
	}
	if code, _, msg := run(t, env, "identity", "adopt", "household", oatest.Hash(household)); code != 0 {
		t.Fatal(msg)
	}
	oa = oa.Restart(household)
	gw = oa.Integration(gatewayToken)
	allowed(t, authorize(gw, "alice-assistant", "write", "use"))
	assertPending(t, gw, ref)
	if res := reportOutcome(gw, claim, "unknown", "after-migration"); res.Status != http.StatusOK {
		t.Fatalf("report after migration: %d", res.Status)
	}
	unsettled(t, authorize(gw, "alice-assistant", "dispatched", "duplicate"), original)
	oa = oa.Restart(remapAlice())
	gw = oa.Integration(gatewayToken)
	unsettled(t, withCredential(gw, "new-bob", "dispatched", "duplicate-after-remap"), original)
	oa = oa.Restart(revision(removeAliceRuntime(household), 3))
	if res := reportOutcome(oa.Integration(gatewayToken), claim, "executed", "after-retirement"); res.Status != http.StatusOK {
		t.Fatalf("settling original claim after retirement: %d", res.Status)
	}
}

func TestEmergencyDisable_StopsAWaitingAuthorization(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	done := make(chan *oatest.Response, 1)
	go func() {
		done <- gw.Post("/v1/authorizations?wait=5", map[string]any{"invocation": invocation("alice-assistant", "waiting")}, "wait")
	}()
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "approval_request.created")) == 1 })
	if code, _, msg := run(t, upgradeEnv(t, oa), "runtime", "disable", "household", "gateway", "alice-assistant"); code != 0 {
		t.Fatal(msg)
	}
	refusedWith(t, <-done, "runtime_disabled")
}

func TestRuntimeDeclaration_RejectsImplicitOrConflictingTypes(t *testing.T) {
	oa := oatest.Start(t, household)
	for _, bad := range []string{"", "type: automation", "type: other"} {
		doc := strings.Replace(household, "type: personal", bad, 1)
		if code, _, msg := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", doc)), "serve"); code == 0 || !strings.Contains(msg, "type personal") {
			t.Fatalf("invalid type accepted: %s", msg)
		}
	}
}

func TestRuntimeRevision_RejectsTheEntireChangeOnAuditFailure(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "approved")
	pending := pendingRef(t, authorize(gw, "alice-assistant", "pending", "ask"))
	if err := oa.AsDatabaseAdmin("ALTER TABLE audit_events ADD CONSTRAINT reject_change CHECK (type <> 'runtime.changed')"); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("changed.yaml", disableAlice())), "serve"); code == 0 {
		t.Fatal("partial transition committed")
	}
	allowed(t, authorize(gw, "alice-assistant", "approved", "original"))
	assertPending(t, gw, pending)
	if len(eventsOfType(oa.AuditEvents(), "grant.revoked")) != 0 {
		t.Fatal("revocation survived rollback")
	}
}

func TestRuntimeRevision_DisplayNameKeepsTheIDVisible(t *testing.T) {
	oa := oatest.Start(t, strings.Replace(household, "person: alice", "name: Coding assistant\n      person: alice", 1))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "write", "ask"))
	label := requestPage(t, oa, "alice-subject", ref).Text("runtime")
	if !strings.Contains(label, "Coding assistant") || !strings.Contains(label, "alice-assistant") {
		t.Fatalf("runtime label: %q", label)
	}
}

// Race a pending Decision and a same-key retry with emergency disable.
// Either can win before containment. Neither can restore access afterwards.
func TestConcurrentEmergencyDisableAndDecision(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "issued")
	allowed(t, authorize(gw, "alice-assistant", "issued", "issued"))
	ref := pendingRef(t, authorize(gw, "alice-assistant", "pending", "ask"))
	form := requestPage(t, oa, "alice-subject", ref).Form("decision").Set("verdict", "approve")
	done := make(chan int, 2)
	start := make(chan struct{})
	go func() { <-start; done <- form.Submit().Status }()
	go func() { <-start; done <- authorize(gw, "alice-assistant", "issued", "issued").Status }()
	env := upgradeEnv(t, oa)
	close(start)
	if code, _, msg := run(t, env, "runtime", "disable", "household", "gateway", "alice-assistant"); code != 0 {
		t.Fatal(msg)
	}
	for range 2 {
		if status := <-done; status >= 500 {
			t.Fatalf("concurrent call failed with %d", status)
		}
	}
	if code, _, msg := run(t, env, "runtime", "resume", "household", "gateway", "alice-assistant", "1"); code != 0 {
		t.Fatal(msg)
	}
	refusedWith(t, authorize(gw, "alice-assistant", "issued", "issued"), "runtime_disabled")
	fresh := pendingRef(t, authorize(gw, "alice-assistant", "pending", "new"))
	if ref.Id == fresh.Id {
		t.Fatal("old request survived containment")
	}
	events := eventsOfType(oa.AuditEvents(), "runtime.changed")
	if len(events) != 2 || events[0]["actor"].(map[string]any)["kind"] != "operator" {
		t.Fatal("missing operator attribution")
	}
}
