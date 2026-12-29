package app_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

func personalPolicy() string {
	return strings.Replace(protectedPolicy, "type: automation", "type: personal\n      person: alice", 1)
}

func agents(t *testing.T, oa *oatest.Instance, sub string) *oatest.Page {
	t.Helper()
	b := oa.Browser(t)
	b.SignIn(sub + "-subject")
	p := b.Get("/agents")
	if p.Status != 200 {
		t.Fatalf("Agents returned %d", p.Status)
	}
	return p
}

func agentForm(t *testing.T, p *oatest.Page, id string) *oatest.Form {
	t.Helper()
	f := p.Form(id)
	if f == nil {
		t.Fatalf("missing %s on %s (status %d)", id, p.URL.Path, p.Status)
	}
	return f
}

func personalEvidence(key, ref string) map[string]any {
	body := evidence(key)
	body["evidence"].(map[string]any)["delegation_id"] = ref
	return body
}

func TestStandingPairing(t *testing.T) {
	oa, c := protectedLab(t, personalPolicy())
	protectedPost(t, c, oa, "authorizations", evidence("no-consent"), 403)
	admin := agents(t, oa, "sam")
	if agents(t, oa, "alice").Has("propose-tools-report") {
		t.Fatal("owner may not propose")
	}
	proposed := agentForm(t, admin, "propose-tools-report").Set("action", "crm.lookup").Set("ceiling", "read").Submit()
	if proposed.Has("accept-tools-report") {
		t.Fatal("admin may not consent for alice")
	}
	owner := agents(t, oa, "alice")
	for _, part := range []string{dedicatedIdentity, "crm.lookup", "sample", "30 days", "Standing"} {
		if !strings.Contains(owner.Text("proposal-tools-report"), part) {
			t.Fatalf("proposal missing %s", part)
		}
	}
	ref := owner.Text("reference-tools-report")
	if _, err := uuid.Parse(ref); err != nil {
		t.Fatal(err)
	}
	protectedPost(t, c, oa, "authorizations", personalEvidence("pending", ref), 403)
	active := agentForm(t, owner, "accept-tools-report").Submit()
	if !active.Has("revoke-tools-report") {
		t.Fatalf("consent failed: %d", active.Status)
	}
	protectedPost(t, c, oa, "authorizations", personalEvidence("wrong", uuid.NewString()), 403)
	protectedPost(t, c, oa, "authorizations", evidence("missing"), 403)
	out := protectedPost(t, c, oa, "authorizations", personalEvidence("start", ref), 200)
	if out["state"] != "pending" || out["authorization_id"] != nil {
		t.Fatalf("pairing skipped review: %v", out)
	}
	id := uuid.MustParse(out["request_id"].(string))
	decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: id}, "approve")
	if got := protectedPost(t, c, oa, "authorizations", personalEvidence("use", ref), 200); got["authorization_id"] == nil {
		t.Fatal(got)
	}
}

func pairRuntime(t *testing.T, oa *oatest.Instance, rt, action, level string) string {
	t.Helper()
	admin := agents(t, oa, "sam")
	proposal := agentForm(t, admin, "propose-tools-"+rt).Set("action", action).Set("ceiling", level).Submit()
	if !proposal.Has("withdraw-tools-" + rt) {
		t.Fatalf("proposal failed: %d", proposal.Status)
	}
	active := agentForm(t, agents(t, oa, "alice"), "accept-tools-"+rt).Submit()
	ref := active.Text("active-tools-" + rt)
	if _, err := uuid.Parse(ref); err != nil {
		t.Fatal("missing active Delegation", active.Status)
	}
	return ref
}

func delegatedCall(ref, key, rt, action, level, digest string) map[string]any {
	b := personalEvidence(key, ref)
	inv := protected.Invocation{Runtime: rt, Connection: "crm", Account: "sample", Action: "crm." + action, Permission: level, Digest: oatest.Hash(digest)}
	b["invocation"] = inv
	e := b["evidence"].(map[string]any)
	e["digest"] = protected.Hash(inv)
	if rt == "other" {
		e["origin"] = dedicatedIdentity + "-other"
		e["binding_id"] = "other"
	}
	return b
}

func reviewStanding(t *testing.T, c *http.Client, oa *oatest.Instance, b map[string]any) string {
	t.Helper()
	ask := protectedPost(t, c, oa, "authorizations", b, 200)
	id := ask["request_id"].(string)
	if decide(t, oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(id)}, "approve").Text("state") != "Approved" {
		t.Fatal("decision failed")
	}
	return id
}

func TestStandingSeparateConsentAndScope(t *testing.T) {
	doc := strings.Replace(personalPolicy(), "admins: [sam]", "admins: [sam, alice]", 1)
	oa, c := protectedLab(t, doc)
	p := agents(t, oa, "alice")
	for _, bad := range [][2]string{{"action", "crm.unknown"}, {"action", "crm.*"}, {"ceiling", "destructive"}, {"days", "91"}, {"days", "0"}} {
		if agentForm(t, p, "propose-tools-report").Set("action", "crm.lookup").Set("ceiling", "read").Set(bad[0], bad[1]).Submit().Status != 403 {
			t.Fatalf("bad proposal accepted %v", bad)
		}
	}
	offered := agentForm(t, p, "propose-tools-report").Set("action", "crm.lookup").Set("ceiling", "read").Set("days", "90").Submit()
	accept := agentForm(t, offered, "accept-tools-report")
	ref := offered.Text("reference-tools-report")
	protectedPost(t, c, oa, "authorizations", personalEvidence("proposed", ref), 403)
	sam := oa.Browser(t)
	sam.SignIn("sam-subject")
	if sam.PostForm(accept.Action(), url.Values{"generation": {"2"}, "revision": {"1"}, "reference": {ref}}, offered.Origin()).Status != 403 {
		t.Fatal("admin accepted for owner")
	}
	if agentForm(t, offered, "accept-tools-report").Set("ceiling", "write").Submit().Status != 403 {
		t.Fatal("accepted modified proposal")
	}
	agentForm(t, offered, "decline-tools-report").Submit()
	if accept.Submit().Status != 403 {
		t.Fatal("stale acceptance")
	}
	ref = pairRuntime(t, oa, "report", "crm.lookup", "read")
	protectedPost(t, c, oa, "authorizations", delegatedCall(ref, "too-high", "report", "lookup", "write", "x"), 403)
	protectedPost(t, c, oa, "authorizations", delegatedCall(ref, "too-wide", "report", "update", "read", "y"), 403)
	if len(eventsOfType(oa.AuditEvents(), "delegation.declined")) != 1 || len(eventsOfType(oa.AuditEvents(), "assignment.authorized")) != 2 {
		t.Fatal("missing separate authorization or decline")
	}
	oa = oa.Restart(revision(doc+"\ndelegation: {separate_administrator: true}\n", 2))
	if agents(t, oa, "alice").Has("propose-tools-report") {
		t.Fatal("self-proposal despite separation")
	}
}

func TestStandingTwoRuntimesAndWithdrawal(t *testing.T) {
	doc := personalPolicy()
	_, runtime, _ := strings.Cut(doc, "    report:")
	runtime, _, _ = strings.Cut(runtime, "\nrules:")
	copyRT := strings.NewReplacer(dedicatedIdentity, dedicatedIdentity+"-other", "reports", "other").Replace(runtime)
	doc = strings.Replace(doc, "\nrules:", "\n    other:"+copyRT+"\nrules:", 1)
	doc = strings.Replace(doc, "people:", "people:\n  bob: {subject: bob-subject}", 1)
	oa, c := protectedLab(t, doc)
	peer := oa.Replica()
	waitFor(t, func() bool { return probe(t, peer, "/readyz/identity") == 200 })
	if page := agents(t, peer, "bob"); !page.Has("no-agents") || strings.Contains(page.Body, dedicatedIdentity) {
		t.Fatal("unrelated workload visible")
	}
	first := pairRuntime(t, oa, "report", "crm.lookup", "read")
	second := pairRuntime(t, peer, "other", "crm.lookup", "read")
	if first == second {
		t.Fatal("transitive delegation")
	}
	protectedPost(t, c, oa, "authorizations", delegatedCall(first, "cross", "other", "lookup", "read", "x"), 403)
	other := func(k string) map[string]any { return delegatedCall(second, k, "other", "lookup", "read", "x") }
	reviewStanding(t, c, oa, other("od"))
	reviewStanding(t, c, peer, personalEvidence("ask", first))
	issued := protectedPost(t, c, oa, "authorizations", personalEvidence("use", first), 200)
	dispatch := personalEvidence("use", first)
	dispatch["authorization_id"] = issued["authorization_id"]
	reviewStanding(t, c, oa, delegatedCall(first, "unused", "report", "lookup", "read", "new"))
	protectedPost(t, c, oa, "approval-requests", personalEvidence("pending", first), 200)
	if agentForm(t, agents(t, peer, "alice"), "revoke-tools-report").Submit().Status != 200 {
		t.Fatal("withdrawal failed")
	}
	protectedPost(t, c, oa, "dispatch", dispatch, 403)
	protectedPost(t, c, oa, "authorizations", personalEvidence("use", first), 403)
	if got := protectedPost(t, c, peer, "authorizations", other("ok"), 200); got["authorization_id"] == nil {
		t.Fatal("other runtime lost its Grant", got)
	}
	fresh := pairRuntime(t, oa, "report", "crm.lookup", "read")
	protectedPost(t, c, peer, "authorizations", personalEvidence("use", fresh), 409)
	protectedPost(t, c, oa, "authorizations", personalEvidence("wrong", first), 403)
	if got := protectedPost(t, c, oa, "authorizations", personalEvidence("again", fresh), 200); got["state"] != "pending" {
		t.Fatal("recovered old Grant", got)
	}
	for name, want := range map[string]int{"delegation.revoked": 1, "approval_request.cancelled": 1, "grant.revoked": 1, "delegation.accepted": 3, "decision.recorded": 3} {
		if n := len(eventsOfType(oa.AuditEvents(), name)); n != want {
			t.Fatalf("%s got %d want %d", name, n, want)
		}
	}
}

func TestStandingExpiryAndReview(t *testing.T) {
	oa, c := protectedLab(t, personalPolicy()+"\ndelegation: {max_standing_days: 2, review_days: 5}\n")
	p := agents(t, oa, "sam")
	if agentForm(t, p, "propose-tools-report").Set("action", "crm.lookup").Set("days", "3").Submit().Status != 403 {
		t.Fatal("Tenant limit ignored")
	}
	ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
	oa.Clock.Advance(48*time.Hour - time.Minute)
	agentForm(t, agents(t, oa, "sam"), "review-tools-report").Submit()
	reviewStanding(t, c, oa, personalEvidence("approved", ref))
	protectedPost(t, c, oa, "approval-requests", delegatedCall(ref, "pending", "report", "lookup", "read", "other"), 200)
	oa.Clock.Advance(time.Minute)
	protectedPost(t, c, oa, "authorizations", personalEvidence("expired", ref), 403)
	if probe(t, oa, "/readyz/workload") != 503 || agents(t, oa, "alice").Has("revoke-tools-report") {
		t.Fatal("review extended consent")
	}
	for name, want := range map[string]int{"grant.expired": 1, "grant.revoked": 0, "delegation.expired": 1, "approval_request.cancelled": 1, "assignment.reviewed": 1} {
		if n := len(eventsOfType(oa.AuditEvents(), name)); n != want {
			t.Fatalf("%s got %d want %d", name, n, want)
		}
	}
}

func TestStandingNarrowRenewAndDisable(t *testing.T) {
	oa, c := protectedLab(t, personalPolicy())
	admin := oa.Browser(t)
	admin.SignIn("sam-subject")
	p := admin.Get("/agents")
	proposal := admin.PostForm(agentForm(t, p, "propose-tools-report").Action(), url.Values{
		"revision": {"1"}, "generation": {"1"}, "action": {"crm.lookup", "crm.update"}, "days": {"30"}, "ceiling": {"write"},
	}, p.Origin())
	if !proposal.Has("withdraw-tools-report") {
		t.Fatal("multi-action proposal failed", proposal.Status)
	}
	active := agentForm(t, agents(t, oa, "alice"), "accept-tools-report").Submit()
	ref := active.Text("active-tools-report")
	reviewStanding(t, c, oa, personalEvidence("lookup", ref))
	write := func(k string) map[string]any { return delegatedCall(ref, k, "report", "update", "write", "update") }
	reviewStanding(t, c, oa, write("a"))
	protectedPost(t, c, oa, "approval-requests", delegatedCall(ref, "waiting", "report", "update", "write", "pending"), 200)
	if agentForm(t, active, "narrow-tools-report").Set("action", "crm.lookup").Set("ceiling", "read").Submit().Status != 200 {
		t.Fatal("owner failed to narrow")
	}
	if n := len(eventsOfType(oa.AuditEvents(), "grant.revoked")); n != 1 {
		t.Fatalf("revoked %d Grants, wanted only update", n)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "approval_request.cancelled")); n != 1 {
		t.Fatal("pending update not cancelled")
	}
	protectedPost(t, c, oa, "authorizations", write("update"), 403)
	if out := protectedPost(t, c, oa, "authorizations", personalEvidence("lookup-use", ref), 200); out["authorization_id"] == nil {
		t.Fatal("unaffected Grant lost", out)
	}
	if agentForm(t, admin.Get("/agents"), "narrow-tools-report").Set("action", "crm.update").Set("ceiling", "write").Submit().Status != 403 {
		t.Fatal("admin widened Scope")
	}
	agentForm(t, admin.Get("/agents"), "propose-tools-report").Set("action", "crm.update").Set("ceiling", "write").Submit()
	protectedPost(t, c, oa, "authorizations", write("change"), 403)
	updated := agentForm(t, agents(t, oa, "alice"), "accept-tools-report").Submit()
	old := ref
	ref = updated.Text("active-tools-report")
	if ref == old {
		t.Fatal("new consent reused reference")
	}
	protectedPost(t, c, oa, "authorizations", personalEvidence("lookup-use", old), 403)
	reviewStanding(t, c, oa, write("new"))
	issued := protectedPost(t, c, oa, "authorizations", write("write"), 200)
	dispatch := write("write")
	dispatch["authorization_id"] = issued["authorization_id"]
	protectedPost(t, c, oa, "dispatch", dispatch, 200)
	disabled := agentForm(t, updated, "disable-tools-report").Submit()
	if disabled.Status != 200 || disabled.Has("enable-tools-report") {
		t.Fatal("disable or re-enable authorization")
	}
	protectedPost(t, c, oa, "authorizations", write("write"), 403)
	protectedPost(t, c, oa, "outcomes", map[string]any{"authorization_id": issued["authorization_id"], "outcome": "executed"}, 204)
	enabled := agentForm(t, admin.Get("/agents"), "enable-tools-report").Submit()
	if enabled.Has("revoke-tools-report") || !enabled.Has("propose-tools-report") {
		t.Fatal("fresh pairing missing")
	}
	protectedPost(t, c, oa, "authorizations", write("write"), 403)
}

func TestStandingIdentityRecovery(t *testing.T) {
	doc := strings.Replace(personalPolicy(), "tenant: lab", "tenant: household", 1)
	oa, c := protectedLab(t, doc)
	ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
	id := reviewStanding(t, c, oa, personalEvidence("ask", ref))
	protectedPost(t, c, oa, "approval-requests", delegatedCall(ref, "waiting", "report", "lookup", "read", "pending"), 200)
	next := strings.Replace(doc, "alice-subject", "alice-replacement", 1)
	intent := recoveryIntent(t, oa, "alice", true)
	for _, op := range []string{"suspend", "apply"} {
		if code, _, msg := runWithStdin(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", next)), intent, "identity", op); code != 0 {
			t.Fatal(op, msg)
		}
		protectedPost(t, c, oa, "authorizations", personalEvidence(op, ref), 403)
	}
	oa = oa.Restart(next)
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	protectedPost(t, c, oa, "authorizations", personalEvidence("replacement", ref), 403)
	if p := agents(t, oa, "sam"); p.Has("revoke-tools-report") || !p.Has("propose-tools-report") {
		t.Fatal("old authority survived recovery")
	}
	for _, name := range []string{"delegation.revoked", "grant.revoked", "approval_request.cancelled", "decision.recorded"} {
		events := eventsOfType(oa.AuditEvents(), name)
		if len(events) != 1 || name == "decision.recorded" && events[0]["approval_request_id"] != id {
			t.Fatalf("bad history for %s", name)
		}
	}
}

func TestStandingReassignmentRequiresFreshIdentity(t *testing.T) {
	doc := strings.Replace(personalPolicy(), "people:", "people:\n  bob: {subject: bob-subject}", 1)
	oa, c := protectedLab(t, doc)
	ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
	reviewStanding(t, c, oa, personalEvidence("ask", ref))
	next := revision(strings.NewReplacer("person: alice", "person: bob", "assignment_revision: 1", "assignment_revision: 2").Replace(doc), 2)
	if code, _, msg := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", next)), "serve"); code == 0 || !strings.Contains(msg, "fresh") {
		t.Fatal("same credentials on reassignment", msg)
	}
	next = strings.NewReplacer(dedicatedIdentity, dedicatedIdentity+"-other", "binding_id: reports", "binding_id: other").Replace(next)
	oa = oa.Restart(next)
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	protectedPost(t, c, oa, "authorizations", personalEvidence("old", ref), 403)
	if !agents(t, oa, "alice").Has("no-agents") || agents(t, oa, "bob").Has("revoke-tools-report") {
		t.Fatal("consent transferred")
	}
	rollback := revision(strings.ReplaceAll(doc, "assignment_revision: 1", "assignment_revision: 3"), 3)
	if code, _, msg := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", rollback)), "serve"); code == 0 || !strings.Contains(msg, "reused") {
		t.Fatal("retired identity restored", msg)
	}
	fresh := pairForBob(t, oa)
	call := personalEvidence("fresh", fresh)
	e := call["evidence"].(map[string]any)
	e["assignment_revision"] = 2
	e["origin"] = dedicatedIdentity + "-other"
	e["binding_id"] = "other"
	if got := protectedPost(t, c, oa, "authorizations", call, 200); got["state"] != "pending" {
		t.Fatal("inherited Grant", got)
	}
}

func pairForBob(t *testing.T, oa *oatest.Instance) string {
	t.Helper()
	agentForm(t, agents(t, oa, "sam"), "propose-tools-report").Set("action", "crm.lookup").Set("ceiling", "read").Submit()
	return agentForm(t, agents(t, oa, "bob"), "accept-tools-report").Submit().Text("active-tools-report")
}

func TestStandingRoleChangeAndReviewDeadline(t *testing.T) {
	doc := strings.Replace(personalPolicy(), "admins: [sam]", "role_source: oidc", 1) + "\ndelegation: {review_days: 1}\n"
	oa, c := protectedLab(t, doc)
	oa.Issuer.SetProfile("alice-subject", map[string]any{"name": "Alex Example", "roles": []string{"OpenApproval.Reviewer"}})
	oa.Issuer.SetProfile("sam-subject", map[string]any{"roles": []string{"OpenApproval.Admin", "OpenApproval.Reviewer"}})
	ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
	reviewStanding(t, c, oa, personalEvidence("approved", ref))
	protectedPost(t, c, oa, "approval-requests", delegatedCall(ref, "wait", "report", "lookup", "read", "other"), 200)
	owner := agents(t, oa, "alice")
	if owner.Has("propose-tools-report") || !strings.Contains(owner.Text("assignment-tools-report"), "Alex Example") ||
		!strings.Contains(owner.Text("work-tools-report"), "1 pending") || !strings.Contains(owner.Text("work-tools-report"), "1 active") ||
		!strings.Contains(owner.Text("history-tools-report"), "delegation.accepted") {
		t.Fatal("incorrect assignment details", owner.Text("work-tools-report"))
	}
	stale := agentForm(t, agents(t, oa, "sam"), "review-tools-report")
	oa.Clock.Advance(time.Minute)
	oa.Issuer.SetProfile("sam-subject", map[string]any{"roles": []string{"OpenApproval.Reviewer"}})
	if agents(t, oa, "sam").Has("review-tools-report") {
		t.Fatal("admin retained access")
	}
	stale.Submit()
	if len(eventsOfType(oa.AuditEvents(), "assignment.reviewed")) != 0 {
		t.Fatal("old role extended review")
	}
	oa.Clock.Advance(24*time.Hour - time.Minute)
	protectedPost(t, c, oa, "authorizations", personalEvidence("overdue", ref), 403)
	if agents(t, oa, "alice").Has("revoke-tools-report") {
		t.Fatal("review overdue")
	}
}

func TestStandingPolicyTightening(t *testing.T) {
	doc := strings.Replace(personalPolicy(), "admins: [sam]", "admins: [sam, alice]", 1)
	oa, c := protectedLab(t, doc)
	self := agentForm(t, agents(t, oa, "alice"), "propose-tools-report").Set("action", "crm.lookup").Set("ceiling", "read").Submit()
	if self.Has("revoke-tools-report") {
		t.Fatal("self proposal auto-accepted")
	}
	ref := agentForm(t, self, "accept-tools-report").Submit().Text("active-tools-report")
	protectedPost(t, c, oa, "authorizations", personalEvidence("valid", ref), 200)
	stricter := revision(doc+"\ndelegation: {separate_administrator: true}\n", 2)
	oa = oa.Restart(stricter)
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	protectedPost(t, c, oa, "authorizations", personalEvidence("stale", ref), 403)
	if len(eventsOfType(oa.AuditEvents(), "delegation.revoked")) != 1 {
		t.Fatal("self-authorization remained active")
	}
	ref = pairRuntime(t, oa, "report", "crm.lookup", "read")
	oa = oa.Restart(revision(doc+"\ndelegation: {max_standing_days: 1}\n", 3))
	oa = oa.Restart(revision(doc, 4))
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	protectedPost(t, c, oa, "authorizations", delegatedCall(ref, "expansion", "report", "update", "read", "x"), 403)
	oa.Clock.Advance(24 * time.Hour)
	protectedPost(t, c, oa, "authorizations", personalEvidence("expired", ref), 403)
}

func TestStandingKillSwitchAndEmergencyDisable(t *testing.T) {
	oa, c := protectedLab(t, personalPolicy())
	ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
	reviewStanding(t, c, oa, personalEvidence("a", ref))
	owner := oa.Browser(t)
	owner.SignIn("alice-subject")
	if owner.PostForm("/runtimes/tools/report/kill-switch", nil, oatest.PublicURL).Status != 200 {
		t.Fatal("Kill Switch failed")
	}
	if out := protectedPost(t, c, oa, "authorizations", personalEvidence("b", ref), 200); out["state"] != "pending" {
		t.Fatal("Kill Switch changed consent or retained Grant", out)
	}
	page := owner.Get("/agents")
	if err := oa.AsDatabaseAdmin("ALTER TABLE audit_events ADD CONSTRAINT refuse_change CHECK(type <> 'delegation.revoked')"); err != nil {
		t.Fatal(err)
	}
	if agentForm(t, page, "revoke-tools-report").Submit().Status < 500 {
		t.Fatal("withdrawal without audit")
	}
	if err := oa.AsDatabaseAdmin("ALTER TABLE audit_events DROP CONSTRAINT refuse_change"); err != nil {
		t.Fatal(err)
	}
	if out := protectedPost(t, c, oa, "authorizations", personalEvidence("b", ref), 200); out["state"] != "pending" {
		t.Fatal("rollback lost work", out)
	}
	for _, op := range [][]string{{"runtime", "disable", "lab", "tools", "report"}, {"runtime", "resume", "lab", "tools", "report", "1"}} {
		if code, _, msg := run(t, upgradeEnv(t, oa), op...); code != 0 {
			t.Fatal(msg)
		}
		protectedPost(t, c, oa, "authorizations", personalEvidence("b", ref), 403)
		if agents(t, oa, "sam").Has("enable-tools-report") {
			t.Fatal("web UI can lift emergency suspension")
		}
	}
	if n := len(eventsOfType(oa.AuditEvents(), "delegation.revoked")); n != 1 {
		t.Fatal(n)
	}
}

func TestStandingAutomationIsSeparate(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	admin := agents(t, oa, "sam")
	if admin.Has("propose-tools-report") || !agents(t, oa, "alice").Has("no-agents") {
		t.Fatal("personal automation")
	}
	protectedPost(t, c, oa, "authorizations", personalEvidence("invalid", uuid.NewString()), 403)
	oa.Clock.Advance(91 * 24 * time.Hour)
	protectedPost(t, c, oa, "authorizations", evidence("periodic"), 200)
	p := agentForm(t, agents(t, oa, "sam"), "review-tools-report").Submit()
	if !p.Has("disable-tools-report") {
		t.Fatal("review failed")
	}
	agentForm(t, p, "disable-tools-report").Submit()
	protectedPost(t, c, oa, "authorizations", evidence("closed"), 403)
	if probe(t, oa, "/readyz/workload") != 503 {
		t.Fatal("disabled automation ready")
	}
}

func TestStandingInvalidLimits(t *testing.T) {
	oa := oatest.Start(t, neighbours)
	for _, limit := range []string{"standing_days: 0", "max_standing_days: 91", "review_days: 0", "review_days: 91", "standing_days: 31, max_standing_days: 30"} {
		doc := personalPolicy() + "\ndelegation: {" + limit + "}\n"
		if code, _, msg := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", doc)), "serve"); code == 0 || !strings.Contains(msg, "standing_days") {
			t.Fatal(limit, msg)
		}
	}
}

func TestStandingWithdrawalDuringWait(t *testing.T) {
	oa, c := protectedLab(t, personalPolicy())
	ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
	peer := oa.Replica()
	waitFor(t, func() bool { return probe(t, peer, "/readyz/identity") == 200 })
	id := protectedPost(t, c, oa, "approval-requests", personalEvidence("open", ref), 200)["request_id"]
	body := personalEvidence("status", ref)
	body["wait_seconds"] = 5
	body["request_id"] = id
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), oa.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context()) //nolint:errcheck
	req, err := http.NewRequestWithContext(t.Context(), "POST", peer.WorkloadURL+"/v2/status", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	result := make(chan int, 1)
	go func() {
		res, err := c.Do(req)
		if err != nil {
			result <- 0
			return
		}
		defer res.Body.Close()
		result <- res.StatusCode
	}()
	// Observe a completed first poll before changing the assignment.
	waitFor(t, func() bool {
		var seen bool
		err := conn.QueryRow(t.Context(), "SELECT EXISTS(SELECT FROM protected_attempts WHERE attempt_id=$1)", body["evidence"].(map[string]any)["attempt_id"]).Scan(&seen)
		return err == nil && seen
	})
	agentForm(t, agents(t, oa, "sam"), "revoke-tools-report").Submit()
	if status := <-result; status != 403 {
		t.Fatal("wait released protected status after revocation", status)
	}
}

func TestStandingSearchOnlyVisibleAssignments(t *testing.T) {
	oa, _ := protectedLab(t, strings.Replace(personalPolicy(), "people:", "people:\n  bob: {subject: bob-subject}", 1))
	b := oa.Browser(t)
	b.SignIn("sam-subject")
	if b.Get("/agents?q=absent").Has("agent-tools-report") || !b.Get("/agents?q=RESEARCH").Has("agent-tools-report") {
		t.Fatal("SPIFFE ID search")
	}
	b = oa.Browser(t)
	b.SignIn("bob-subject")
	if b.Get("/agents?q=research").Has("agent-tools-report") {
		t.Fatal("search crossed assignments")
	}
}
