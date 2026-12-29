package app_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

func managedRoles(doc string) string {
	return strings.Replace(doc, "admins: [alice]", "role_source: oidc", 1)
}

func TestOIDCProfile_NameAndRolesComeFromVerifiedToken(t *testing.T) {
	oa := oatest.Start(t, managedRoles(household))
	for _, tc := range []struct {
		name            string
		roles           any
		admin, reviewer bool
	}{
		{"both", []string{"OpenApproval.Admin", "OpenApproval.Reviewer"}, true, true},
		{"review only", []string{"OpenApproval.Reviewer"}, false, true},
		{"oversight only", []string{"OpenApproval.Admin"}, true, false},
		{"malformed", []any{"OpenApproval.Admin", false}, false, false},
		{"unrelated", []string{"Admin", "openapproval.admin", "OpenApproval.Reviewer.All"}, false, false},
		{"scalar", "OpenApproval.Admin", false, false},
		{"missing", nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oa.Clock.Advance(time.Second)
			oa.Issuer.SetProfile("bob-subject", map[string]any{"name": "Robin <Team>", "preferred_username": "fallback", "roles": tc.roles, "groups": []string{"OpenApproval.Admin"}})
			b := oa.Browser(t)
			page := b.SignIn("bob-subject")
			me := page.Text("me")
			if !strings.Contains(me, "Robin <Team>") || strings.Contains(page.Body, "Robin <Team>") || strings.Contains(me, "bob") || page.Has("nav-policy") != tc.admin || strings.Contains(me, "Reviewer") != tc.reviewer {
				t.Fatalf("wrong profile %q", me)
			}
			if (b.Get("/policy").Status == http.StatusOK) != tc.admin {
				t.Fatal("admin page permission differs from role")
			}
		})
	}
	if got := oa.Issuer.Authorizations()[0].Get("scope"); got != "openid profile" {
		t.Fatalf("scope %q", got)
	}
	oa.Issuer.SetProfile("other", map[string]any{"name": "bob", "roles": []string{"OpenApproval.Admin"}})
	if !oa.Browser(t).SignIn("other").Has("not-a-member") {
		t.Fatal("claim bypassed enrollment")
	}
}

func TestOIDCProfile_FreshRolesAcrossReplicas(t *testing.T) {
	oa := oatest.Start(t, managedRoles(household))
	replica := oa.Replica()
	oa.Issuer.SetProfile("alice-subject", map[string]any{"preferred_username": "New name", "roles": []string{"OpenApproval.Admin"}})
	first := oa.Browser(t)
	if p := first.SignIn("alice-subject"); !p.Has("nav-policy") || !strings.Contains(p.Text("me"), "New name") {
		t.Fatal("expected admin")
	}
	oa.Issuer.SetProfile("alice-subject", nil)
	if replica.Browser(t).SignIn("alice-subject").Has("nav-policy") {
		t.Fatal("role removal ignored")
	}
	if first.Get("/policy").Form("login") == nil {
		t.Fatal("stale admin session survived role change")
	}
	oa.Issuer.SetProfile("bob-subject", map[string]any{"roles": []string{"OpenApproval.Admin"}})
	b := oa.Browser(t)
	b.SignIn("bob-subject")
	oa.Clock.Advance(15 * time.Minute)
	if b.Get("/policy").Form("login") == nil {
		t.Fatal("role outlived freshness bound")
	}
}

func TestOIDCProfile_RulesStillConstrainReviewers(t *testing.T) {
	oa := oatest.Start(t, managedRoles(replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [group:reviewers]
`)))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "contact", "k1"))
	oa.Issuer.SetProfile("alice-subject", map[string]any{"roles": []string{"OpenApproval.Reviewer"}})
	cannotDecide(t, oa, "alice-subject", ref)
	oa.Issuer.SetProfile("sam-subject", map[string]any{"roles": []string{"OpenApproval.Admin"}})
	cannotDecide(t, oa, "sam-subject", ref)
	if requestPage(t, oa, "bob-subject", ref).Status != http.StatusNotFound {
		t.Fatal("member saw another user's request")
	}
	oa.Clock.Advance(time.Second)
	oa.Issuer.SetProfile("bob-subject", map[string]any{"roles": []string{"OpenApproval.Reviewer"}})
	decideAs(t, oa, "bob-subject", ref, "approve", nil)
	allowed(t, authorize(gw, "alice-assistant", "contact", "k2"))
}

func TestOIDCProfile_LegacyPolicyIgnoresRoleClaims(t *testing.T) {
	oa := oatest.Start(t, household)
	oa.Issuer.SetProfile("bob-subject", map[string]any{"name": "Bob Example", "roles": []string{"OpenApproval.Admin"}})
	page := oa.Browser(t).SignIn("bob-subject")
	if page.Has("nav-policy") || !strings.Contains(page.Text("me"), "Bob Example") {
		t.Fatal("incorrect legacy mode")
	}
}

func TestOIDCProfile_RejectsMixedRoleSources(t *testing.T) {
	for _, config := range []string{
		"role_source: oidc\nadmins: [alice]",
		"role_source: oidc\ngroups: {reviewers: [sam]}",
		"role_source: unknown",
	} {
		dir := t.TempDir()
		doc := strings.Replace(household, "admins: [alice]", config, 1)
		if err := os.WriteFile(filepath.Join(dir, "tenant.yaml"), []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Load(dir, "https://issuer.example"); err == nil || !strings.Contains(err.Error(), "role_source") {
			t.Fatalf("invalid configuration %q returned %v", config, err)
		}
	}
}

func TestOIDCProfile_RemovedRoleCannotCompletePendingApproval(t *testing.T) {
	oa := oatest.Start(t, managedRoles(replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [sam]
      - [bob]
`)))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "contact", "k1"))
	reviewer := map[string]any{"roles": []string{"OpenApproval.Reviewer"}}
	oa.Issuer.SetProfile("sam-subject", reviewer)
	decideAs(t, oa, "sam-subject", ref, "approve", nil)
	oa.Issuer.SetProfile("sam-subject", nil)
	oa.Replica().Browser(t).SignIn("sam-subject")
	oa.Issuer.SetProfile("bob-subject", reviewer)
	decideAs(t, oa, "bob-subject", ref, "approve", nil)
	assertPending(t, gw, ref)
	if len(eventsOfType(oa.AuditEvents(), "decision.recorded")) != 2 {
		t.Fatal("both decisions should remain in the audit trail")
	}
	oa.Clock.Advance(time.Second)
	oa.Issuer.SetProfile("sam-subject", reviewer)
	oa.Browser(t).SignIn("sam-subject")
	allowed(t, authorize(gw, "alice-assistant", "contact", "k2"))
	if len(eventsOfType(oa.AuditEvents(), "grant.issued")) != 1 {
		t.Fatal("renewed reviewer did not issue exactly one grant")
	}
}

func TestOIDCProfile_SwitchingRoleSourceRequiresNewSignIn(t *testing.T) {
	oa := oatest.Start(t, household, reloading())
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	writePolicy(t, oa, "tenant.yaml", managedRoles(household))
	waitFor(t, func() bool { return b.Get("/policy").Form("login") != nil })
	if p := b.SignIn("alice-subject"); p.Has("nav-policy") {
		t.Fatal("policy admin carried over to OIDC roles")
	}
}

func TestOIDCProfile_LogoutDoesNotForgetNewerOrEqualRoleRemoval(t *testing.T) {
	oa := oatest.Start(t, managedRoles(household))
	other := oa.Replica()
	oa.Browser(t).SignIn("alice-subject").Form("logout").Submit()
	admin := []string{"OpenApproval.Admin"}
	oa.Issuer.SetProfile("alice-subject", map[string]any{"roles": admin, "iat": oatest.Epoch.Add(-time.Second).Unix()})
	if p := other.Browser(t).SignIn("alice-subject"); p.Has("me") {
		t.Fatal("older assertion created a new session")
	}
	oa.Issuer.SetProfile("alice-subject", map[string]any{"roles": admin})
	if other.Browser(t).SignIn("alice-subject").Has("nav-policy") {
		t.Fatal("equal timestamp restored Admin")
	}
	oa.Clock.Advance(time.Second)
	first := oa.Browser(t)
	if !first.SignIn("alice-subject").Has("nav-policy") || !other.Browser(t).SignIn("alice-subject").Has("nav-policy") || first.Get("/policy").Status != http.StatusOK {
		t.Fatal("identical concurrent roles should keep both sessions active")
	}
}

func TestOIDCProfile_RoundTripDoesNotReviveSessions(t *testing.T) {
	doc := managedRoles(household)
	oa := oatest.Start(t, doc, reloading())
	oa.Issuer.SetProfile("bob-subject", map[string]any{"roles": []string{"OpenApproval.Admin"}})
	b := oa.Browser(t)
	if !b.SignIn("bob-subject").Has("nav-policy") {
		t.Fatal("expected admin")
	}
	writePolicy(t, oa, "tenant.yaml", household)
	waitFor(t, func() bool { return oa.Browser(t).SignIn("alice-subject").Has("nav-policy") })
	writePolicy(t, oa, "tenant.yaml", doc)
	waitFor(t, func() bool { return !oa.Browser(t).SignIn("alice-subject").Has("nav-policy") })
	if !signedOut(t, b) {
		t.Fatal("unused session revived after switching roles twice")
	}
}

func TestOIDCProfile_ChannelFollowsReviewerSession(t *testing.T) {
	oa := oatest.Start(t, managedRoles(withRule("    channel_decisions: true\n")), oatest.WithEnv("OA_SESSION_IDLE_TIMEOUT", "1m"))
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "contact", "k1"))
	oa.Clock.Advance(time.Second)
	oa.Issuer.SetProfile("alice-subject", map[string]any{"roles": []string{"OpenApproval.Reviewer"}})
	oa.Browser(t).SignIn("alice-subject")
	if len(verdictButtons(announcement(t, oa, oatest.DiscordID, ref))) != 2 {
		t.Fatal("missing channel actions after role sign-in")
	}
	oa.Clock.Advance(time.Minute)
	waitFor(t, func() bool { return len(verdictButtons(announcement(t, oa, oatest.DiscordID, ref))) == 0 })
}

func TestOIDCProfile_LongPollCountsOnlyFreshVotes(t *testing.T) {
	oa := oatest.Start(t, managedRoles(replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [bob]
      - [sam]
`)), oatest.WithEnv("OA_SESSION_IDLE_TIMEOUT", "1m"))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "contact", "k1"))
	oa.Issuer.SetProfile("bob-subject", map[string]any{"roles": []string{"OpenApproval.Reviewer"}})
	decideAs(t, oa, "bob-subject", ref, "approve", nil)
	done := make(chan *oatest.Response, 1)
	go func() { done <- gw.Get("/v1/approval-requests/" + ref.Id.String() + "?wait=1") }()
	time.Sleep(200 * time.Millisecond)
	oa.Clock.Advance(time.Minute)
	var res gen.ApprovalRequest
	(<-done).JSON(t, &res)
	if res.State != gen.Pending || res.UnmetRequirements != 2 {
		t.Fatalf("stale vote in long poll %v", res)
	}
}

func TestOIDCProfile_RoleRemovalWhileWaitingForRequestLock(t *testing.T) {
	for _, mode := range []string{"actor", "prior"} {
		t.Run(mode, func(t *testing.T) {
			oa := oatest.Start(t, managedRoles(replaceRules(`  - match: {action: "fakecrm.*"}
    requirements:
      - [sam]
      - [bob]
`)))
			other := oa.Replica()
			gw := oa.Integration(gatewayToken)
			ref := pendingRef(t, authorize(gw, "alice-assistant", "contact", "k1"))
			role := map[string]any{"roles": []string{"OpenApproval.Reviewer"}}
			oa.Issuer.SetProfile("sam-subject", role)
			oa.Issuer.SetProfile("bob-subject", role)
			decideAs(t, oa, "sam-subject", ref, "approve", nil)
			form := requestPage(t, oa, "bob-subject", ref).Form("decision").Set("verdict", "approve")
			// Pause the second vote after inbox authentication but before
			// settlement. A different replica removes one of the roles.
			ctx := t.Context()
			conn, err := pgx.Connect(ctx, oa.DatabaseURL)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close(ctx) }()
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, "SELECT id FROM approval_requests WHERE id=$1 FOR UPDATE", ref.Id); err != nil {
				t.Fatal(err)
			}
			done := make(chan int, 1)
			go func() { done <- form.Submit().Status }()
			waitFor(t, func() bool {
				var waiting bool
				if _, err := tx.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
					t.Fatal(err)
				}
				err := tx.QueryRow(ctx, "select exists(select 1 from pg_stat_activity where pg_backend_pid() = any(pg_blocking_pids(pid)) and query like '%LockTenantRequest%')").Scan(&waiting)
				if err != nil {
					t.Fatal(err)
				}
				return waiting
			})
			sub := "bob-subject"
			if mode == "prior" {
				sub = "sam-subject"
			}
			oa.Clock.Advance(time.Second)
			oa.Issuer.SetProfile(sub, nil)
			other.Browser(t).SignIn(sub)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if status := <-done; mode == "actor" && status != http.StatusNotFound || mode == "prior" && status != http.StatusOK {
				t.Fatalf("decision response %d", status)
			}
			assertPending(t, gw, ref)
			if len(eventsOfType(oa.AuditEvents(), "grant.issued")) > 0 {
				t.Fatal("role replacement bypassed")
			}
		})
	}
}

func TestOIDCProfile_RequestShowsViewerNameWithoutChangingAttribution(t *testing.T) {
	oa := oatest.Start(t, managedRoles(household))
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "contact", "ask"))
	oa.Issuer.SetProfile("alice-subject", map[string]any{"name": "Alice <Lab>", "roles": []string{"OpenApproval.Reviewer"}})
	b := oa.Browser(t)
	const label = "Alice <Lab> (you)"
	if p := b.SignIn("alice-subject"); !strings.Contains(p.Text("needs"), label) {
		t.Fatalf("inbox row = %q", p.Text("needs"))
	}
	p := b.Get(requestPath(ref))
	if p.Text("represented-user") != label || !strings.Contains(p.Text("asking"), label) || !strings.Contains(p.Text("requirements"), label) || strings.Contains(p.Body, "Alice <Lab>") {
		t.Fatalf("pending attribution = %q / %q / %q", p.Text("represented-user"), p.Text("asking"), p.Text("requirements"))
	}
	if p.Text("runtime") != "alice-assistant" || p.Text("integration") != "gateway" {
		t.Fatal("missing stable requester identity")
	}
	p = p.Form("decision").Set("verdict", "approve").Submit()
	if !strings.Contains(p.Text("reviews"), "Approved by "+label) || !strings.Contains(p.Text("asking"), label) || p.Text("represented-user") != label {
		t.Fatalf("decided attribution = %q / %q", p.Text("reviews"), p.Text("asking"))
	}
	if !strings.Contains(b.Get("/").Text("recent"), label) || !strings.Contains(b.Get("/grants").Text("runtime-gateway-alice-assistant-h"), label) {
		t.Fatal("missing viewer name in recent decisions or grants")
	}
	// Another viewer can even have a name matching the original person's handle.
	oa.Issuer.SetProfile("sam-subject", map[string]any{"name": "alice", "roles": []string{"OpenApproval.Admin"}})
	other := requestPage(t, oa, "sam-subject", ref)
	if other.Text("represented-user") != "alice" || !strings.Contains(other.Text("reviews"), "Approved by alice") || strings.Contains(other.Text("reviews"), "(you)") {
		t.Fatal("display name collision changed attribution")
	}
	events := eventsOfType(oa.AuditEvents(), "decision.recorded")
	if len(events) != 1 || events[0]["reviewer"] != "alice" {
		t.Fatal("audit reviewer must remain the enrolled handle")
	}
	allowed(t, authorize(gw, "alice-assistant", "contact", "retry"))
}
