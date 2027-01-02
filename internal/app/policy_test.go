package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/net/html"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestPolicy_TheAdminSeesThePolicyInForce(t *testing.T) {
	oa := oatest.Start(t, household)
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")

	page := alice.Get("/policy")
	if page.Status != http.StatusOK {
		t.Fatalf("the admin's Policy page: %d", page.Status)
	}
	want := map[string]string{
		"source":  filepath.Join(oa.PolicyDir, "tenant.yaml"),
		"version": "1",
		"hash":    sha256Hex(household),
	}
	for id, v := range want {
		if got := page.Text(id); got != v {
			t.Errorf("%s = %q, want %q", id, got, v)
		}
	}
	if got := attrOf(page.ByID("loaded-at"), "datetime"); got != oatest.Epoch.Format(time.RFC3339) {
		t.Errorf("loaded-at = %q, want the time it was first loaded", got)
	}
	if got := page.Text("document"); got != strings.Join(strings.Fields(household), " ") {
		t.Errorf("document = %q", got)
	}
	for _, f := range page.All(hasTag("form")) {
		if attrOf(f, "action") != "/logout" {
			t.Errorf("the Policy page has a form posting to %q", attrOf(f, "action"))
		}
	}

	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	if page := bob.Get("/policy"); page.Status != http.StatusForbidden || page.Has("document") {
		t.Errorf("a non-admin's Policy page: %d", page.Status)
	}
}

func TestPolicy_EachDistinctDocumentIsAVersion(t *testing.T) {
	oa := oatest.Start(t, household)
	loaded := func() []map[string]any { return eventsOfType(oa.AuditEvents(), "policy.loaded") }
	if ev := loaded(); len(ev) != 1 || ev[0]["tenant"] != "household" || ev[0]["policy_version"] != float64(1) {
		t.Fatalf("policy.loaded after the first start = %v", ev)
	}
	data, _ := loaded()[0]["data"].(map[string]any)
	if data["hash"] != sha256Hex(household) || data["source"] != filepath.Join(oa.PolicyDir, "tenant.yaml") {
		t.Errorf("policy.loaded data = %v", data)
	}

	// The same document again, as another replica or a restart loads it.
	oa = oa.Restart("")
	if n := len(loaded()); n != 1 {
		t.Fatalf("reloading the same document recorded %d versions", n)
	}

	edited := strings.Replace(household, "admins: [alice]", "admins: [alice, bob]", 1)
	oa.Clock.Advance(time.Hour)
	oa = oa.Restart(edited)
	if ev := loaded(); len(ev) != 2 || ev[1]["policy_version"] != float64(2) {
		t.Fatalf("an edited document: policy.loaded = %v", ev)
	}
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	page := bob.Get("/policy")
	if page.Text("version") != "2" || page.Text("hash") != sha256Hex(edited) ||
		attrOf(page.ByID("loaded-at"), "datetime") != oatest.Epoch.Add(time.Hour).Format(time.RFC3339) {
		t.Errorf("after the edit: version %q, hash %q", page.Text("version"), page.Text("hash"))
	}

	// Going back to a stored document goes back to its version.
	oa = oa.Restart(household)
	if n := len(loaded()); n != 2 {
		t.Fatalf("returning to a stored document recorded a new version: %d", n)
	}
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	if got := alice.Get("/policy").Text("version"); got != "1" {
		t.Errorf("version after going back = %q, want 1", got)
	}
}

func hasTag(tag string) func(*html.Node) bool {
	return func(n *html.Node) bool { return n.Type == html.ElementNode && n.Data == tag }
}

// reloading starts the service polling its Policy directory every 50 ms.
func reloading() oatest.Option { return oatest.WithEnv("OA_POLICY_RELOAD_INTERVAL", "50ms") }

// Publish one complete edit per poll. In-place truncation can expose an
// unintended, empty Policy and add a separate rejection to the Audit Trail.
func writePolicy(t *testing.T, oa *oatest.Instance, name, content string) {
	t.Helper()
	path := filepath.Join(oa.PolicyDir, name)
	if err := os.WriteFile(path+".tmp", []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

func TestPolicy_AnEditIsPickedUpWithoutARestart(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	if page := bob.Get("/policy"); page.Status != http.StatusForbidden {
		t.Fatalf("before the edit Bob is no admin: %d", page.Status)
	}

	oa.Clock.Advance(time.Minute)
	edited := strings.Replace(household, "admins: [alice]", "admins: [alice, bob]", 1)
	writePolicy(t, oa, "tenant.yaml", edited)
	var page *oatest.Page
	waitFor(t, func() bool { page = bob.Get("/policy"); return page.Status == http.StatusOK })
	if page.Text("version") != "2" || page.Text("hash") != sha256Hex(edited) ||
		attrOf(page.ByID("loaded-at"), "datetime") != oatest.Epoch.Add(time.Minute).Format(time.RFC3339) {
		t.Errorf("after the edit: version %q, hash %q", page.Text("version"), page.Text("hash"))
	}
	if ev := eventsOfType(oa.AuditEvents(), "policy.loaded"); len(ev) != 2 || ev[1]["policy_version"] != float64(2) {
		t.Errorf("policy.loaded = %v", ev)
	}
}

func TestPolicy_PreviewRulesCannotReplaceTheReviewedPolicy(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	admin := oa.Browser(t)
	admin.SignIn("alice-subject")
	for _, rules := range []string{
		`  - id: update-contact
    match: {integration: gateway, runtime: alice-assistant, connection: conn-household-crm, action: fakecrm.contacts.update, permission: write}
    approval: none
`,
		`  - id: new-tools
    match: {integration: gateway, runtime: alice-assistant, connection: conn-household-crm}
    approval: review_unlisted
    requirements: [[represented_user]]
`,
	} {
		candidate := replaceRules(rules)
		if _, err := policy.CompilePreview([]byte(candidate), "https://issuer.example.org"); err != nil {
			t.Fatal(err)
		}
		writePolicy(t, oa, "tenant.yaml", candidate)
		if _, err := policy.Load(oa.PolicyDir, "https://issuer.example.org"); err == nil {
			t.Fatal("startup accepted a preview rule")
		}
		waitFor(t, func() bool {
			return rejectionOf(eventsOfType(oa.AuditEvents(), "policy.rejected"), sha256Hex(candidate)) != nil
		})
		if page := admin.Get("/policy"); page.Text("version") != "1" || page.Text("hash") != sha256Hex(household) {
			t.Fatal("preview replaced the active Policy")
		}
	}
	pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "review-still-required"))
}

func TestPolicy_AnInvalidEditKeepsTheLastGoodVersion(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithPolicyFile("neighbours.yaml", neighbours), reloading())
	rejected := func() []map[string]any { return eventsOfType(oa.AuditEvents(), "policy.rejected") }

	invalid := strings.Replace(household, "admins: [alice]", "admins: [alice, nobody]", 1)
	writePolicy(t, oa, "tenant.yaml", invalid)
	waitFor(t, func() bool { return len(rejected()) == 1 })
	time.Sleep(300 * time.Millisecond) // several more polls of the same file

	ev := rejected()
	if len(ev) != 1 {
		t.Fatalf("the same invalid file was rejected %d times", len(ev))
	}
	data, _ := ev[0]["data"].(map[string]any)
	if ev[0]["tenant"] != "household" || data["hash"] != sha256Hex(invalid) ||
		data["source"] != filepath.Join(oa.PolicyDir, "tenant.yaml") || !strings.Contains(ev[0]["reason"].(string), `unknown handle "nobody"`) {
		t.Errorf("policy.rejected = %v", ev[0])
	}
	if n := strings.Count(oa.Logs(), `unknown handle \"nobody\"`); n != 1 {
		t.Errorf("the rejection was logged %d times:\n%s", n, oa.Logs())
	}

	// The last good version stays in force.
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	if page := alice.Get("/policy"); page.Text("version") != "1" || page.Text("hash") != sha256Hex(household) {
		t.Errorf("in force after the rejection: version %q", page.Text("version"))
	}
	pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))

	// Valid alone, but Bob's subject is already the neighbours' Carol.
	colliding := strings.Replace(household, "subject: bob-subject", "subject: carol-subject", 1)
	writePolicy(t, oa, "tenant.yaml", colliding)
	waitFor(t, func() bool { return len(rejected()) == 2 })
	if ev := rejectionOf(rejected(), sha256Hex(colliding)); ev == nil || ev["tenant"] != "household" ||
		!strings.Contains(ev["reason"].(string), `people.bob: the subject is already a Person in tenant "neighbours"`) {
		t.Errorf("the colliding file's rejection = %v", ev)
	}
	if strings.Contains(oa.Logs(), "carol-subject") || strings.Contains(fmt.Sprint(rejected()), "carol-subject") {
		t.Error("a Policy subject was logged or recorded")
	}
	if page := alice.Get("/policy"); page.Text("version") != "1" {
		t.Errorf("in force after the collision: version %q", page.Text("version"))
	}

	// A file that never had a valid version belongs to no Tenant yet.
	writePolicy(t, oa, "broken.yaml", "tenant: [")
	waitFor(t, func() bool { return len(rejected()) == 3 })
	if ev := rejectionOf(rejected(), sha256Hex("tenant: [")); ev == nil || ev["tenant"] != "_deployment" {
		t.Errorf("the new file's rejection = %v", ev)
	}

	// Fixing the file puts it in force.
	edited := strings.Replace(household, "admins: [alice]", "admins: [alice, bob]", 1)
	writePolicy(t, oa, "tenant.yaml", edited)
	waitFor(t, func() bool { return alice.Get("/policy").Text("version") == "2" })
}

// rejectionOf finds the policy.rejected event for the document with hash.
func rejectionOf(events []map[string]any, hash string) map[string]any {
	for _, e := range events {
		if data, _ := e["data"].(map[string]any); data["hash"] == hash {
			return e
		}
	}
	return nil
}

// configMap lays out a Policy directory the way Kubernetes mounts a
// ConfigMap: each file a symlink through ..data to a timestamped directory.
type configMap struct {
	t   *testing.T
	dir string
	n   int
}

func newConfigMap(t *testing.T, files map[string]string) *configMap {
	c := &configMap{t: t, dir: t.TempDir()}
	c.update(files)
	return c
}

// update swaps in new contents atomically, as the kubelet does, then links
// any new file names and unlinks removed ones.
func (c *configMap) update(files map[string]string) {
	defer c.link(files)
	c.n++
	version := fmt.Sprintf("..2026_03_02_09_00_00.%d", c.n)
	if err := os.Mkdir(filepath.Join(c.dir, version), 0o700); err != nil {
		c.t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(c.dir, version, name), []byte(content), 0o600); err != nil {
			c.t.Fatal(err)
		}
	}
	tmp := filepath.Join(c.dir, "..data_tmp")
	if err := os.Symlink(version, tmp); err != nil {
		c.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(c.dir, "..data")); err != nil {
		c.t.Fatal(err)
	}
}

// link makes the top-level symlinks match the file names.
func (c *configMap) link(files map[string]string) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, e := range entries {
		if _, keep := files[e.Name()]; !keep && !strings.HasPrefix(e.Name(), "..") {
			if err := os.Remove(filepath.Join(c.dir, e.Name())); err != nil {
				c.t.Fatal(err)
			}
		}
	}
	for name := range files {
		if _, err := os.Lstat(filepath.Join(c.dir, name)); err == nil {
			continue
		}
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(c.dir, name)); err != nil {
			c.t.Fatal(err)
		}
	}
}

func TestPolicy_AConfigMapUpdateIsPickedUp(t *testing.T) {
	cm := newConfigMap(t, map[string]string{"household.yaml": household})
	oa := oatest.Start(t, "", oatest.WithEnv("OA_POLICY_DIR", cm.dir), reloading())
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	if page := alice.Get("/policy"); page.Text("version") != "1" || page.Text("source") != filepath.Join(cm.dir, "household.yaml") {
		t.Fatalf("from the ConfigMap: version %q, source %q", page.Text("version"), page.Text("source"))
	}

	edited := strings.Replace(household, "admins: [alice]", "admins: [alice, bob]", 1)
	cm.update(map[string]string{"household.yaml": edited})
	waitFor(t, func() bool { return alice.Get("/policy").Text("version") == "2" })
	if got := alice.Get("/policy").Text("hash"); got != sha256Hex(edited) {
		t.Errorf("hash after the swap = %q", got)
	}
}

func TestPolicy_RequestsDecisionsAndGrantsRecordTheVersionInForce(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))

	writePolicy(t, oa, "tenant.yaml", strings.Replace(household, "admins: [alice]", "admins: [alice, bob]", 1))
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	waitFor(t, func() bool { return alice.Get("/policy").Text("version") == "2" })
	page := decide(t, oa, "alice-subject", ref, "approve")
	if got := page.Text("policy-version"); got != "1" {
		t.Errorf("the request page's Policy version = %q, want the one it was opened under", got)
	}
	reviews := page.All(hasClass("review-policy-version"))
	if len(reviews) != 1 || oatest.Text(reviews[0]) != "2" || page.Text("grant-policy-version") != "2" {
		t.Errorf("the Decision's and the Grant's Policy versions: %d reviews, grant %q, want both under version 2",
			len(reviews), page.Text("grant-policy-version"))
	}
	claim := allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
	gw.Post("/v1/authorizations/"+claim.Id.String()+"/outcome", map[string]any{"outcome": "executed"}, "o1")

	want := map[string]float64{
		"approval_request.created": 1, "authorization.denied": 1,
		"decision.recorded": 2, "approval_request.approved": 2, "grant.issued": 2,
		"grant.consumed": 2, "authorization.allowed": 2, "outcome.reported": 2,
	}
	for _, e := range withoutPolicyEvents(oa.AuditEvents()) {
		if v, ok := want[e["type"].(string)]; ok && e["policy_version"] != v {
			t.Errorf("%s policy_version = %v, want %v", e["type"], e["policy_version"], v)
		}
	}
}

func TestPolicy_ACollidingEditKeepsItsLastGoodVersionWhileOthersLoad(t *testing.T) {
	cm := newConfigMap(t, map[string]string{"household.yaml": household, "neighbours.yaml": neighbours})
	oa := oatest.Start(t, "", oatest.WithEnv("OA_POLICY_DIR", cm.dir), reloading())

	// In one swap: a valid edit for the household, and a neighbours edit
	// whose new Person has Bob's subject.
	edited := strings.Replace(household, "admins: [alice]", "admins: [alice, bob]", 1)
	colliding := strings.Replace(neighbours, "people:\n", "people:\n  dave:\n    subject: bob-subject\n", 1)
	cm.update(map[string]string{"household.yaml": edited, "neighbours.yaml": colliding})

	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	waitFor(t, func() bool { return bob.Get("/policy").Text("version") == "2" })
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 1 })
	// The neighbours keep their last good version: Carol's Runtime still asks.
	pendingRef(t, authorize(oa.Integration(otherToken), "carol-assistant", "dana-phone", "k1"))
}

func TestPolicy_AYAMLErrorNeverQuotesASubject(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	// A Person written as a scalar: the decoder would quote the value.
	writePolicy(t, oa, "tenant.yaml", strings.Replace(household, "  sam:\n    subject: sam-subject", "  sam: sam-subject", 1))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 1 })
	// A value holding a backtick, which the decoder quotes unescaped.
	writePolicy(t, oa, "tenant.yaml", strings.Replace(household, "  sam:\n    subject: sam-subject", "  sam: x`secret-1", 1))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 2 })
	if strings.Contains(oa.Logs(), "secret-1") || strings.Contains(fmt.Sprint(oa.AuditEvents()), "secret-1") {
		t.Errorf("part of a quoted value was logged or recorded:\n%s", oa.Logs())
	}
	// The decoder quotes up to the first seven characters of a value.
	if strings.Contains(oa.Logs(), "sam-sub") || strings.Contains(fmt.Sprint(oa.AuditEvents()), "sam-sub") {
		t.Errorf("a Policy subject was logged or recorded:\n%s", oa.Logs())
	}
}

func TestPolicy_AFileCannotSwitchItsTenantWhileRunning(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	renamed := strings.Replace(household, "tenant: household", "tenant: household-2", 1)
	writePolicy(t, oa, "tenant.yaml", renamed)
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 1 })
	ev := eventsOfType(oa.AuditEvents(), "policy.rejected")[0]
	if ev["tenant"] != "household" || !strings.Contains(ev["reason"].(string), `tenant "household" can't become "household-2" while running`) {
		t.Errorf("policy.rejected = %v", ev)
	}
	// The household's Integration still works.
	pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
}

// Hold the locks a reload takes before it updates role_sources. A concurrent
// login must leave the Person and role source free while awaiting the reload.
func TestPolicy_ConcurrentSignInDoesNotBlockReload(t *testing.T) {
	oa := oatest.Start(t, household)
	bob := oa.Browser(t)
	callback := bob.StartSignIn("bob-subject")
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, pgtest.SuperuserURL(t, oa.DatabaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx) //nolint:errcheck // test connection
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT revision FROM runtime_sets WHERE tenant='household' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if err := db.New(tx).LockAuditChain(ctx, "household"); err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() { done <- bob.Get(callback).Status }()
	waitFor(t, func() bool {
		if _, err := tx.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		var waiting bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		return waiting
	})
	// NOWAIT makes a lock-order inversion fail here instead of leaving
	// PostgreSQL to choose an unpredictable deadlock victim.
	_, err = tx.Exec(ctx, `SELECT epoch FROM role_sources WHERE tenant='household' FOR UPDATE NOWAIT;
		SELECT person_id FROM people WHERE tenant='household' AND handle='bob' FOR UPDATE NOWAIT`)
	if err != nil {
		_ = tx.Rollback(ctx)
		<-done
		t.Fatalf("login blocks pending Policy reload: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if status := <-done; status != http.StatusOK {
		t.Fatalf("sign-in returned %d", status)
	}
}

func TestPolicy_ARenamedFileKeepsItsTenant(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	edited := strings.Replace(household, "admins: [alice]", "admins: [alice, bob]", 1)
	if err := os.Rename(filepath.Join(oa.PolicyDir, "tenant.yaml"), filepath.Join(oa.PolicyDir, "household.yaml")); err != nil {
		t.Fatal(err)
	}
	writePolicy(t, oa, "household.yaml", edited)
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	waitFor(t, func() bool { return bob.Get("/policy").Text("version") == "2" })
	if got := bob.Get("/policy").Text("source"); got != filepath.Join(oa.PolicyDir, "household.yaml") {
		t.Errorf("source after the rename = %q", got)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "policy.rejected")); n != 0 {
		t.Errorf("the renamed file was rejected %d times", n)
	}
}

const allotmentToken = "oai_test-allotment-token-0123456789abcd"

// allotment is a third Tenant with its own Integration.
var allotment = fmt.Sprintf(`
tenant: allotment
people:
  erin:
    subject: erin-subject
integrations:
  allotment-gateway:
    token_sha256: [%q]
runtime_revision: 1
runtimes:
  allotment-gateway:
    erin-assistant:
      person: erin
      type: personal
      credential_ids: [%q]
rules:
  - match:
      action: "fakecrm.*"
    requirements:
      - [represented_user]
`, oatest.Hash(allotmentToken), oatest.Hash("erin-assistant"))

func TestPolicy_AnIntegrationNeverMovesToAnotherTenant(t *testing.T) {
	cm := newConfigMap(t, map[string]string{"household.yaml": household, "neighbours.yaml": neighbours})
	oa := oatest.Start(t, "", oatest.WithEnv("OA_POLICY_DIR", cm.dir), reloading())
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))

	// In one swap, the household gives up its gateway and the neighbours
	// take it, with the same token.
	without := strings.Replace(household, fmt.Sprintf("integrations:\n  gateway:\n    token_sha256: [%q]\n", oatest.Hash(gatewayToken)), "", 1)
	without = revision(without[:strings.Index(without, "runtimes:")]+without[strings.Index(without, "rules:"):], 2)
	taking := strings.Replace(neighbours, "integrations:\n", fmt.Sprintf("integrations:\n  gateway:\n    token_sha256: [%q]\n", oatest.Hash(gatewayToken)), 1)
	cm.update(map[string]string{"household.yaml": without, "neighbours.yaml": taking})

	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 1 })
	ev := eventsOfType(oa.AuditEvents(), "policy.rejected")[0]
	if ev["tenant"] != "neighbours" || !strings.Contains(ev["reason"].(string), `integration "gateway" belongs to tenant "household"`) {
		t.Errorf("policy.rejected = %v", ev)
	}
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 3 })
	if res := gw.Get("/v1/approval-requests/" + ref.Id.String()); res.Status != http.StatusUnauthorized {
		t.Errorf("the moved token reading the household's request: %d %s", res.Status, res.Body)
	}
}

func TestPolicy_ARenamedFileThatCollidesKeepsItsTenant(t *testing.T) {
	cm := newConfigMap(t, map[string]string{"household.yaml": household, "neighbours.yaml": neighbours, "allotment.yaml": allotment})
	oa := oatest.Start(t, "", oatest.WithEnv("OA_POLICY_DIR", cm.dir), reloading())

	// In one swap: the household moves to home.yaml with a Person whose
	// subject is the neighbours' Carol's, and the allotment changes validly.
	colliding := strings.Replace(household, "people:\n", "people:\n  dave:\n    subject: carol-subject\n", 1)
	edited := strings.Replace(allotment, "people:\n", "admins: [erin]\npeople:\n", 1)
	cm.update(map[string]string{"home.yaml": colliding, "neighbours.yaml": neighbours, "allotment.yaml": edited})

	erin := oa.Browser(t)
	erin.SignIn("erin-subject")
	waitFor(t, func() bool { return erin.Get("/policy").Text("version") == "2" })
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 1 })
	// The household keeps its last good version: its Runtime still asks.
	pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
}

func TestPolicy_ARestartCannotMoveAnIntegration(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithPolicyFile("neighbours.yaml", neighbours))
	env := oatest.Env(t, "", oatest.WithDatabase(oa.DatabaseURL), oatest.WithEnv("OA_AUTO_MIGRATE", "false"),
		oatest.WithPolicyFile("neighbours.yaml", strings.ReplaceAll(neighbours, "other-gateway", "gateway")),
		oatest.WithPolicyFile("household.yaml", strings.ReplaceAll(household, "gateway", "household-gateway")))
	code, _, stderr := run(t, env, "serve")
	if code != 1 || !strings.Contains(stderr, `integration "gateway" belongs to tenant "household"`) {
		t.Fatalf("serve with a moved Integration: exit %d\n%s", code, stderr)
	}
}

// withIntegration adds an Integration to a Policy document.
func withIntegration(doc, id, token string) string {
	return strings.Replace(doc, "integrations:\n", fmt.Sprintf("integrations:\n  %s:\n    token_sha256: [%q]\n", id, oatest.Hash(token)), 1)
}

// rollBackTo takes the Instance's database back to before migration
// version, running that migration's Down section and every later one's,
// newest first.
func rollBackTo(t *testing.T, oa *oatest.Instance, version int) {
	t.Helper()
	// Stop the current writer and its sweep jobs before removing tables
	// from underneath them. The fixture restarts on the migrated schema.
	oa.Stop()
	migrations, err := filepath.Glob("../store/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(migrations)
	for _, m := range migrations {
		if filepath.Base(m) < fmt.Sprintf("%05d", version) {
			break
		}
		raw, err := os.ReadFile(m) //nolint:gosec // the repository's own migrations
		if err != nil {
			t.Fatal(err)
		}
		_, down, _ := strings.Cut(string(raw), "-- +goose Down")
		if err := oa.AsDatabaseAdmin(down); err != nil {
			t.Fatalf("%s down: %v", m, err)
		}
	}
	if err := oa.AsDatabaseAdmin(`DELETE FROM goose_db_version WHERE version_id >= $1`, version); err != nil {
		t.Fatal(err)
	}
}

// upgradeEnv is the environment for serving the Instance's database again,
// migrating it as its owner.
func upgradeEnv(t *testing.T, oa *oatest.Instance, opts ...oatest.Option) map[string]string {
	t.Helper()
	return oatest.Env(t, "", append([]oatest.Option{oatest.WithIssuer(oa.Issuer), oatest.WithDatabase(oa.DatabaseURL),
		oatest.WithEnv("OA_MIGRATION_DATABASE_URL", pgtest.OwnerURL(t, oa.DatabaseURL))}, opts...)...)
}

func TestPolicy_AnUpgradeBindsIntegrationsToTheTenantOfTheirStoredRequests(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithPolicyFile("neighbours.yaml", neighbours))
	pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	// Take the database back to before Integrations were bound to Tenants.
	rollBackTo(t, oa, 5)

	// The upgraded service starts with the gateway given to the neighbours.
	env := upgradeEnv(t, oa,
		oatest.WithPolicyFile("neighbours.yaml", withIntegration(neighbours, "gateway", "oai_test-new-neighbours-token-0123")),
		oatest.WithPolicyFile("household.yaml", strings.ReplaceAll(household, "gateway", "household-gateway")))
	code, _, stderr := run(t, env, "serve")
	if code != 1 || !strings.Contains(stderr, `integration "gateway" belongs to tenant "household"`) {
		t.Fatalf("serve with a moved Integration: exit %d\n%s", code, stderr)
	}
}

func TestPolicy_ConcurrentReplicasBindAnIntegrationToOneTenant(t *testing.T) {
	cm := newConfigMap(t, map[string]string{"household.yaml": household, "neighbours.yaml": neighbours})
	oa := oatest.Start(t, "", oatest.WithEnv("OA_POLICY_DIR", cm.dir), reloading())
	ctx := context.Background()
	// Another replica is binding a new Integration to the neighbours.
	other, err := pgx.Connect(ctx, pgtest.SuperuserURL(t, oa.DatabaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close(ctx) //nolint:errcheck // a test connection
	tx, err := other.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO integration_tenants VALUES ('shared-gateway', 'neighbours', now())`); err != nil {
		t.Fatal(err)
	}

	// Meanwhile this replica loads, in one swap, the household with the same
	// new id and an edit for the neighbours.
	cm.update(map[string]string{
		"household.yaml":  withIntegration(household, "shared-gateway", "oai_test-shared-token-0123456789ab"),
		"neighbours.yaml": strings.Replace(neighbours, "people:\n", "people:\n  dave:\n    subject: dave-subject\n", 1),
	})
	waitFor(t, func() bool {
		var waiting bool
		// pg_stat_activity is a snapshot for the whole transaction; take a fresh one.
		_ = other.QueryRow(ctx, `SELECT pg_stat_clear_snapshot()::text`).Scan(new(string))
		_ = other.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%integration_tenants%')`).Scan(&waiting)
		return waiting
	})
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 1 })
	ev := eventsOfType(oa.AuditEvents(), "policy.rejected")[0]
	if ev["tenant"] != "household" || !strings.Contains(ev["reason"].(string), `integration "shared-gateway" belongs to tenant "neighbours"`) {
		t.Errorf("policy.rejected = %v", ev)
	}
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 3 })
	for _, ev := range eventsOfType(oa.AuditEvents(), "policy.loaded") {
		if ev["tenant"] == "household" && ev["policy_version"] != float64(1) {
			t.Errorf("the household's edit was put in force anyway: %v", ev)
		}
	}
	// The household keeps its last good version beside the neighbours' edit.
	pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
}

func TestPolicy_ALifetimeAboveTheHardMaximumKeepsTheLastGoodVersion(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	writePolicy(t, oa, "tenant.yaml", withRule("    reusable_lifetime: 8d\n"))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 1 })
	ev := eventsOfType(oa.AuditEvents(), "policy.rejected")[0]
	if !strings.Contains(ev["reason"].(string), "8d is above the hard maximum of 7d") {
		t.Errorf("policy.rejected = %v", ev)
	}
	// The household's last good version, with the default pending lifetime.
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	if want := oatest.Epoch.Add(time.Hour); !ref.ExpiresAt.Equal(want) {
		t.Errorf("expires_at = %s, want %s", ref.ExpiresAt, want)
	}
}

func TestPolicy_AnUnknownGroupKeepsTheLastGoodVersion(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	writePolicy(t, oa, "tenant.yaml", withGroups("  parents: [alice, bob]\n", "  - match: {}\n    requirements:\n      - [group:parnets]\n"))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.rejected")) == 1 })
	if ev := eventsOfType(oa.AuditEvents(), "policy.rejected")[0]; !strings.Contains(ev["reason"].(string), `unknown group "parnets"`) {
		t.Errorf("policy.rejected = %v", ev)
	}
	// The household's last good version: alice reviews her own Runtime's request.
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	decideAs(t, oa, "alice-subject", ref, "approve", nil)
}
