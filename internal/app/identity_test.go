package app_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

func TestIdentity_PolicyCannotReplaceOrTransferASignIn(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	altered := strings.Replace(household, "alice-subject", "unapproved-subject", 1)
	writePolicy(t, oa, "tenant.yaml", altered)
	waitFor(t, func() bool {
		return rejectionOf(oa.AuditEvents(), oatest.Hash(altered)) != nil || strings.Count(oa.Logs(), "policy loaded") > 1
	})
	if signedOut(t, alice) || oa.Browser(t).SignIn("unapproved-subject").Status != http.StatusForbidden {
		t.Fatal("unauthorized edit replaced Alice")
	}
	for _, doc := range []string{altered, strings.Replace(household, "subject: alice-subject", "issuer: https://unexpected.example\n    subject: alice-subject", 1)} {
		env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", doc))
		if code, _, _ := run(t, env, "serve"); code == 0 {
			t.Fatal("accepted a new binding on startup")
		}
	}
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", household))
	env["OA_OIDC_ISSUER"] = "https://unexpected.example"
	if code, _, _ := run(t, env, "serve"); code == 0 {
		t.Fatal("accepted a changed deployment issuer")
	}
	withoutSam := strings.Replace(household, "  sam:\n    subject: sam-subject\n", "", 1)
	oa = oa.Restart(withoutSam)
	for _, doc := range []string{strings.Replace(household, "sam-subject", "new-human", 1), strings.Replace(household, "  sam:", "  eve:", 1), strings.Replace(neighbours, "carol-subject", "sam-subject", 1)} {
		if code, _, _ := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", doc)), "serve"); code == 0 {
			t.Fatal("reused a handle or transferred a historical identity")
		}
	}
}

func TestIdentity_AdoptRestoredPolicyAndEffectiveIssuer(t *testing.T) {
	oa := oatest.Start(t, household)
	newer := strings.Replace(household, "admins: [alice]", "admins: [alice, sam]", 1)
	oa = oa.Restart(newer)
	oa = oa.Restart(household)
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	rollBackTo(t, oa, 15)
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", household))
	if code, _, msg := run(t, env, "migrate"); code != 0 {
		t.Fatal(msg)
	}
	if code, _, msg := run(t, env, "serve"); code == 0 || !strings.Contains(msg, "identity adopt") {
		t.Fatalf("unverified upgrade: %s", msg)
	}
	if code, _, _ := run(t, env, "identity", "adopt", "household", oatest.Hash(newer)); code == 0 {
		t.Fatal("verified a different file")
	}
	if code, _, msg := run(t, env, "identity", "adopt", "household", oatest.Hash(household)); code != 0 {
		t.Fatal(msg)
	}
	env["OA_OIDC_ISSUER"] = "https://wrong.example"
	if code, _, _ := run(t, env, "serve"); code == 0 {
		t.Fatal("used different implicit issuer")
	}
	oa = oa.Restart(household)
	if signedOut(t, alice.On(oa)) || oa.Browser(t).SignIn("sam-subject").Has("nav-policy") {
		t.Fatal("lost original membership or used highest version")
	}
	first := identityStatus(t, oa, "alice")
	oa = oa.Restart(newer)
	if first.PersonID == "" || first.Revision != 1 || first != identityStatus(t, oa, "alice") {
		t.Fatal("identity changed on Policy update")
	}
}

type identityState struct {
	PersonID  string `json:"person_id"`
	Revision  int    `json:"revision"`
	State     string `json:"state"`
	Operation string `json:"operation"`
}

func identityStatus(t *testing.T, oa *oatest.Instance, handle string) identityState {
	t.Helper()
	code, out, msg := run(t, upgradeEnv(t, oa), "identity", "status", "household", handle)
	var state identityState
	if code != 0 || json.Unmarshal([]byte(out), &state) != nil {
		t.Fatalf("identity status: %s %s", out, msg)
	}
	return state
}

func recoveryIntent(t *testing.T, oa *oatest.Instance, handle string, compromise bool) string {
	t.Helper()
	status := identityStatus(t, oa, handle)
	return mustJSON(map[string]any{
		"operation": "44444444-4444-4444-8444-444444444444",
		"tenant":    "household", "handle": handle, "person_id": status.PersonID, "revision": status.Revision,
		"current":     map[string]string{"issuer": oa.Issuer.URL, "subject": handle + "-subject"},
		"replacement": map[string]string{"issuer": oa.Issuer.URL, "subject": handle + "-replacement"},
		"compromise":  compromise, "reason": "account-replacement", "change": "OPS-24",
	})
}

func TestIdentity_SuspensionStopsEveryReplica(t *testing.T) {
	oa := oatest.Start(t, channelDecisions)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "write", "ask"))
	dm := announcement(t, oa, oatest.DiscordID, ref)
	stale := oa.Replica()
	intent := recoveryIntent(t, oa, "alice", false)
	env := upgradeEnv(t, oa)
	for _, bad := range []string{strings.Replace(intent, `"revision":1`, `"revision":2`, 1), strings.Replace(intent, "alice-subject", "other", 1), strings.Replace(intent, "alice-replacement", "bob-subject", 1), strings.Replace(intent, `"handle":"alice"`, `"handle":"bob"`, 1), strings.Replace(intent, "{", `{"authorizer":"forged",`, 1)} {
		if code, _, _ := runWithStdin(t, env, bad, "identity", "suspend"); code == 0 {
			t.Fatal("accepted an invalid intent")
		}
	}
	if code, _, _ := runWithStdin(t, map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}, intent, "identity", "suspend"); code == 0 {
		t.Fatal("service login authorized recovery")
	}
	if signedOut(t, alice) {
		t.Fatal("rejected changes suspended Alice")
	}
	for range 2 {
		if code, _, msg := runWithStdin(t, env, intent, "identity", "suspend"); code != 0 {
			t.Fatal(msg)
		}
	}
	if identityStatus(t, oa, "alice").State != "suspended" || !signedOut(t, alice.On(stale)) {
		t.Fatal("old session survived suspension")
	}
	for _, subject := range []string{"alice-subject", "alice-replacement"} {
		if stale.Browser(t).SignIn(subject).Status != http.StatusForbidden {
			t.Fatal("signed in during suspension")
		}
	}
	_, reply := pressAs(t, oa, oatest.DiscordID, verdictButtons(dm)["Approve"])
	if strings.Contains(reply.Text, "Approved") {
		t.Fatal("Discord Decision during recovery")
	}
	assertPending(t, gw, ref)
	oa = oa.Restart(channelDecisions)
	for _, replica := range []*oatest.Instance{oa, stale} {
		refusedWith(t, authorize(replica.Integration(gatewayToken), "alice-assistant", "write", "blocked"), "runtime_disabled")
	}
	pendingRef(t, authorize(oa.Integration(gatewayToken), "bob-assistant", "other", "unrelated"))
	events := oa.AuditEvents()
	if len(eventsOfType(events, "identity.suspended")) != 1 || strings.Contains(mustJSON(events), "alice-subject") || strings.Contains(mustJSON(events), "alice-replacement") {
		t.Fatal("missing, repeated or sensitive audit event")
	}
}

func TestIdentity_AtomicRecoveryRequiresFreshAccessOnBothRuntimes(t *testing.T) {
	doc := strings.Replace(household, "    bob-assistant:", `    coding: {type: personal, person: alice, credential_ids: ["`+oatest.Hash("coding")+`"]}
    bob-assistant:`, 1)
	updated := strings.Replace(doc, "alice-subject", "alice-replacement", 1)
	oa := oatest.Start(t, doc)
	stale := oa.Replica()
	old := oa.Browser(t)
	old.SignIn("alice-subject")
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	gw := oa.Integration(gatewayToken)
	for _, id := range []string{"alice-assistant", "coding", "bob-assistant"} {
		ref := pendingRef(t, authorize(gw, id, "ready", "ask-"+id))
		subject := "alice-subject"
		if id == "bob-assistant" {
			subject = "bob-subject"
		}
		decide(t, oa, subject, ref, "approve")
		pendingRef(t, authorize(gw, id, "waiting", "wait-"+id))
	}
	original := approvedInvocation(t, oa, gw, "in-flight")
	claim := allowed(t, authorize(gw, "alice-assistant", "in-flight", "claim"))
	unfinished := oa.Browser(t)
	callback := unfinished.StartSignIn("alice-replacement")
	before := identityStatus(t, oa, "alice")
	intent := recoveryIntent(t, oa, "alice", false)
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", updated))
	if code, _, msg := runWithStdin(t, env, intent, "identity", "suspend"); code != 0 {
		t.Fatal(msg)
	}
	if code, _, _ := runWithStdin(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", doc)), intent, "identity", "apply"); code == 0 {
		t.Fatal("applied without matching Policy")
	}
	if err := oa.AsDatabaseAdmin("ALTER TABLE audit_events ADD CONSTRAINT block_recovery CHECK(type <> 'identity.recovered')"); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runWithStdin(t, env, intent, "identity", "apply"); code == 0 {
		t.Fatal("completed without audit")
	}
	if identityStatus(t, oa, "alice").State != "suspended" || len(eventsOfType(oa.AuditEvents(), "grant.revoked")) != 0 {
		t.Fatal("failed replacement partially committed")
	}
	if err := oa.AsDatabaseAdmin("ALTER TABLE audit_events DROP CONSTRAINT block_recovery"); err != nil {
		t.Fatal(err)
	}
	if code, _, msg := runWithStdin(t, env, intent, "identity", "apply"); code != 0 {
		t.Fatal(msg)
	}
	after := identityStatus(t, oa, "alice")
	if after.PersonID != before.PersonID || after.Revision != 2 || after.State != "active" || after.Operation == "" {
		t.Fatalf("wrong status: %+v", after)
	}
	if code, _, _ := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", doc)), "serve"); code == 0 {
		t.Fatal("rollback restored old binding")
	}
	if stale.Browser(t).SignIn("alice-subject").Status != http.StatusForbidden {
		t.Fatal("old replica signed in Alice")
	}
	refusedWith(t, authorize(stale.Integration(gatewayToken), "coding", "ready", "stale"), "runtime_disabled")
	oa = oa.Restart(updated)
	if page := unfinished.On(oa).Get(callback); page.Status == http.StatusOK {
		t.Fatal("a sign-in begun before recovery became a new session")
	}
	if !signedOut(t, old.On(oa)) {
		t.Fatal("old session restored")
	}
	gw = oa.Integration(gatewayToken)
	refusedWith(t, authorize(gw, "alice-assistant", "in-flight", "claim"), "runtime_disabled")
	if reportOutcome(gw, claim, "unknown", "unknown").Status != http.StatusOK {
		t.Fatal("lost claim")
	}
	unsettled(t, authorize(gw, "alice-assistant", "in-flight", "duplicate"), original)
	if reportOutcome(gw, claim, "executed", "late").Status != http.StatusOK {
		t.Fatal("lost late Outcome")
	}
	allowed(t, authorize(gw, "bob-assistant", "ready", "unrelated"))
	fresh := oa.Browser(t)
	if fresh.SignIn("alice-replacement").Status != http.StatusOK {
		t.Fatal("replacement could not sign in")
	}
	linkAs(t, oa, "alice-replacement", oatest.DiscordID)
	for _, id := range []string{"alice-assistant", "coding"} {
		ref := pendingRef(t, authorize(gw, id, "ready", "new-"+id))
		decide(t, oa, "alice-replacement", ref, "approve")
	}
	for _, action := range []string{"suspend", "apply"} {
		if code, _, msg := runWithStdin(t, env, intent, "identity", action); code != 0 {
			t.Fatal(msg)
		}
	}
	if signedOut(t, fresh) || !fresh.Get("/linked-accounts").Has("unlink-discord") {
		t.Fatal("retry invalidated fresh access")
	}
	for _, id := range []string{"alice-assistant", "coding"} {
		allowed(t, authorize(gw, id, "ready", "fresh-"+id))
	}
	events := oa.AuditEvents()
	completed := eventsOfType(events, "identity.recovered")
	if len(completed) != 1 || len(eventsOfType(events, "approval_request.cancelled")) != 2 || len(eventsOfType(events, "grant.revoked")) != 2 {
		t.Fatal("wrong recovery scope")
	}
	ev := mustJSON(completed)
	for _, want := range []string{"OPS-24", "operator", "account-replacement", before.PersonID} {
		if !strings.Contains(ev, want) {
			t.Fatalf("missing %s in recovery audit", want)
		}
	}
}

func TestIdentity_ReviewersEarlierDecisions(t *testing.T) {
	for _, mode := range []string{"routine", "compromise"} {
		t.Run(mode, func(t *testing.T) {
			doc := replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [alice, sam]
      - [represented_user]
`)
			oa := oatest.Start(t, doc)
			gw := oa.Integration(gatewayToken)
			for _, seed := range []string{"reviewed", "unrelated"} {
				ref := pendingRef(t, authorize(gw, "bob-assistant", seed, "request-"+seed))
				reviewer := "alice-subject"
				if seed == "unrelated" {
					reviewer = "sam-subject"
				}
				decide(t, oa, reviewer, ref, "approve")
				decide(t, oa, "bob-subject", ref, "approve")
			}
			partial := pendingRef(t, authorize(gw, "bob-assistant", "partial", "partial"))
			decide(t, oa, "alice-subject", partial, "approve")
			untouched := pendingRef(t, authorize(gw, "bob-assistant", "untouched", "untouched"))
			updated := strings.Replace(doc, "alice-subject", "alice-replacement", 1)
			env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", updated))
			intent := recoveryIntent(t, oa, "alice", mode == "compromise")
			for _, action := range []string{"suspend", "apply"} {
				if code, _, msg := runWithStdin(t, env, intent, "identity", action); code != 0 {
					t.Fatal(msg)
				}
			}
			oa = oa.Restart(updated)
			gw = oa.Integration(gatewayToken)
			allowed(t, authorize(gw, "bob-assistant", "unrelated", "run-other"))
			assertPending(t, gw, untouched)
			if mode == "compromise" {
				cancelled(t, gw, partial, "Reviewer identity compromised.")
				pendingRef(t, authorize(gw, "bob-assistant", "reviewed", "review-again"))
			} else {
				if unmet(t, gw, partial) != 1 {
					t.Fatal("lost prior vote")
				}
				cannotDecide(t, oa, "alice-replacement", partial)
				decide(t, oa, "bob-subject", partial, "approve")
				allowed(t, authorize(gw, "bob-assistant", "partial", "use-partial"))
				allowed(t, authorize(gw, "bob-assistant", "reviewed", "run-reviewed"))
			}
			if !strings.Contains(mustJSON(eventsOfType(oa.AuditEvents(), "decision.recorded")), `"reviewer":"alice"`) {
				t.Fatal("lost attribution")
			}
		})
	}
}

func TestIdentity_ResumeWithLivePolicyAndPendingLink(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	link, callback := startLink(t, oa, "alice-subject")
	bob := oa.Browser(t)
	other := bob.StartSignIn("bob-subject")
	env := upgradeEnv(t, oa)
	env["OA_POLICY_DIR"] = oa.PolicyDir
	intent := recoveryIntent(t, oa, "alice", false)
	if code, _, msg := runWithStdin(t, env, intent, "identity", "suspend"); code != 0 {
		t.Fatal(msg)
	}
	updated := strings.Replace(household, "alice-subject", "alice-replacement", 1)
	writePolicy(t, oa, "tenant.yaml", updated)
	waitFor(t, func() bool { return rejectionOf(oa.AuditEvents(), oatest.Hash(updated)) != nil })
	for _, altered := range []string{strings.Replace(intent, "false", "true", 1), strings.Replace(intent, "alice-replacement", "other-account", 1)} {
		if code, _, _ := runWithStdin(t, env, altered, "identity", "apply"); code == 0 {
			t.Fatal("changed a reserved operation")
		}
	}
	if code, _, msg := runWithStdin(t, env, intent, "identity", "apply"); code != 0 {
		t.Fatal(msg)
	}
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 2 })
	if !link.Get(callback).Has("login") {
		t.Fatal("old link callback survived")
	}
	if bob.Get(other).Status != http.StatusOK || signedOut(t, bob) {
		t.Fatal("Bob's concurrent login was interrupted")
	}
	if page := linkedAccountsPage(t, oa, "alice-replacement"); !page.Has("link-discord") {
		t.Fatal("expected fresh link")
	}
	writePolicy(t, oa, "tenant.yaml", household)
	waitFor(t, func() bool { return rejectionOf(oa.AuditEvents(), oatest.Hash(household)) != nil })
	if oa.Browser(t).SignIn("alice-subject").Status != http.StatusForbidden || oa.Browser(t).SignIn("alice-replacement").Status != http.StatusOK {
		t.Fatal("live rollback restored old subject")
	}
	if strings.Contains(oa.Logs(), "alice-subject") || strings.Contains(oa.Logs(), "alice-replacement") {
		t.Fatal("subject in logs")
	}
}
