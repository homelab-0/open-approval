package app_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
