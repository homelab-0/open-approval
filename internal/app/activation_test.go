package app_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

func TestDispatchActivation(t *testing.T) {
	old := oatest.Start(t, household)
	opts := []oatest.Option{
		oatest.WithDatabase(old.DatabaseURL), oatest.WithIssuer(old.Issuer),
		oatest.WithEnv("OA_MIGRATION_DATABASE_URL", pgtest.OwnerURL(t, old.DatabaseURL)),
		oatest.WithEnv("OA_POLICY_DISPATCH", "true"),
	}
	env := upgradeEnv(t, old)
	owner := storageConn(t, pgtest.OwnerURL(t, old.DatabaseURL))
	check := func(count int) {
		t.Helper()
		var min, controls, events int
		err := owner.QueryRow(t.Context(), `SELECT coalesce((SELECT minimum FROM authorization_minimum),0),
  (SELECT count(*) FROM runtime_controls),(SELECT count(*) FROM audit_events WHERE type='runtime.activated')`).Scan(&min, &controls, &events)
		if err != nil || controls != count || events != count || count == 0 && min != 0 || count > 0 && min != 2 {
			t.Fatalf("minimum %d controls %d events %d: %v", min, controls, events, err)
		}
	}
	activate := func(env map[string]string, id, rev string, want bool) {
		t.Helper()
		code, _, msg := run(t, env, "runtime", "activate", "household", "gateway", id, rev)
		if (code == 0) != want {
			t.Fatalf("activate %s revision %s: code %d %s", id, rev, code, msg)
		}
	}
	activate(env, "alice-assistant", "1", false)
	candidate := oatest.Start(t, household, opts...)
	check(0)
	activate(map[string]string{"OA_DATABASE_URL": old.DatabaseURL}, "alice-assistant", "1", false)
	activate(env, "alice-assistant", "2", false)
	activate(env, "missing", "1", false)
	check(0)
	// A failed audit append must not lock out the previous release.
	execStorage(t, owner, `ALTER TABLE audit_events ADD CONSTRAINT reject_activation CHECK (type <> 'runtime.activated')`)
	activate(env, "alice-assistant", "1", false)
	check(0)
	execStorage(t, owner, "ALTER TABLE audit_events DROP CONSTRAINT reject_activation")
	activate(env, "alice-assistant", "1", true)
	activate(env, "alice-assistant", "1", true)
	check(1)
	if probe(t, old, "/readyz") != 503 || probe(t, candidate, "/readyz") != 200 {
		t.Fatal("old service still ready or prepared service unavailable")
	}
	if code, out, msg := run(t, env, "runtime", "status", "household", "gateway", "alice-assistant"); code != 0 || !strings.Contains(out, "minimum=2 enrolled=true") {
		t.Fatalf("activation status %q %s", out, msg)
	}
	candidate = candidate.Restart("")
	if res := authorize(candidate.Integration(gatewayToken), "alice-assistant", "one", "old-route"); res.Status != http.StatusForbidden {
		t.Fatalf("v1 enrolled: %d", res.Status)
	}
	pendingRef(t, authorize(candidate.Integration(gatewayToken), "bob-assistant", "other", "waiting"))
	check(1)
	activate(env, "bob-assistant", "1", true)
	check(2)
	execStorage(t, owner, `UPDATE runtime_controls SET paused=true,generation=generation+1 WHERE runtime_id='bob-assistant'`)
	activate(env, "bob-assistant", "1", true)
	check(2)
	if code, out, msg := run(t, env, "runtime", "status", "household", "gateway", "bob-assistant"); code != 0 || !strings.Contains(out, "enrolled=true paused=true") {
		t.Fatalf("activation retry reset pause: %q %s", out, msg)
	}
}

func TestDispatchActivationReload(t *testing.T) {
	doc := strings.Replace(household, "person: alice\n      type: personal", "type: automation", 1)
	pos := strings.Index(doc, "rules:\n")
	if pos < 0 {
		t.Fatal("fixture rules")
	}
	base := doc[:pos] + "rules:\n  - match: {runtime: bob-assistant}\n    requirements: [[sam]]\n"
	direct := base + `  - id: contacts
    match: {integration: gateway, runtime: alice-assistant, connection: conn-household-crm, action: fakecrm.contacts.list, permission: read}
    approval: none
`
	oa := oatest.Start(t, base, oatest.WithEnv("OA_POLICY_DISPATCH", "true"), reloading())
	env := upgradeEnv(t, oa)
	invalid := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", direct), oatest.WithEnv("OA_POLICY_DISPATCH", "true"))
	if code, _, _ := run(t, invalid, "serve"); code == 0 {
		t.Fatal("direct Policy before enrollment")
	}
	if code, _, msg := run(t, env, "runtime", "activate", "household", "gateway", "alice-assistant", "1"); code != 0 {
		t.Fatal(msg)
	}
	admin := oa.Browser(t)
	admin.SignIn("alice-subject")
	writePolicy(t, oa, "tenant.yaml", direct)
	waitFor(t, func() bool {
		return strings.Contains(admin.Get("/agents/gateway/alice-assistant").Text("direct-gateway-alice-assistant"), "fakecrm.contacts.list")
	})
	data := fmt.Sprintf(`{"key":"%s","capability":"policy-dispatch-v1","runtime_id":"alice-assistant","credential_id":"%s"}`, uuid.NewString(), oatest.Hash("alice-assistant"))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, oa.APIURL+"/credential/v2/attempts", strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+gatewayToken)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("enrolled credential attempt: %d", res.StatusCode)
	}
	writePolicy(t, oa, "tenant.yaml", base)
	waitFor(t, func() bool { return admin.Get("/policy").Text("version") == "1" })
	if code, _, _ := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", base)), "serve"); code == 0 {
		t.Fatal("rule removal permitted rollback")
	}
}

func TestDispatchPreparationRollback(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_POLICY_DISPATCH", "true"))
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", household))
	if code, _, msg := run(t, env, "serve"); code != 0 {
		t.Fatal(msg)
	}
	if code, _, _ := run(t, env, "runtime", "activate", "household", "gateway", "alice-assistant", "1"); code == 0 {
		t.Fatal("reviewed-only startup left the previous preparation in force")
	}
}

func TestDispatchIdentityRecovery(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_POLICY_DISPATCH", "true"))
	updated := strings.Replace(household, "alice-subject", "alice-replacement", 1)
	updated = strings.Replace(updated, "rules:\n", `rules:
  - id: contacts
    match: {integration: gateway, runtime: alice-assistant, connection: conn-household-crm, action: fakecrm.contacts.list, permission: read}
    approval: none
`, 1)
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", updated))
	if code, _, msg := run(t, env, "runtime", "activate", "household", "gateway", "alice-assistant", "1"); code != 0 {
		t.Fatal(msg)
	}
	intent := recoveryIntent(t, oa, "alice", false)
	for _, command := range []string{"suspend", "apply"} {
		if code, _, msg := runWithStdin(t, env, intent, "identity", command); code != 0 {
			t.Fatal(msg)
		}
	}
}
