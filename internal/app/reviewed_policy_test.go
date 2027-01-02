package app_test

import (
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

// These values came from PostgreSQL after loading the existing test Policies
// with v0.3.1 (9973879). A field added to a Policy can change a protected
// registration's fingerprint even if the operator never set the field.
// Changing a fixture? Keep the released document as a compatibility case.
func TestReviewedPolicyV031(t *testing.T) {
	for _, tc := range []struct {
		name, document, admin string
		hash, fingerprint     string
		assignment            int
		scopeHash             string
	}{
		{
			name: "credential", document: household, admin: "alice-subject",
			hash:        "aabd37b7e3a303f617bbf7c5d3fb7970a388cbd70aff3ca16c893dfa48186a82",
			fingerprint: "e5ae6f973cf052f02d53f4eb44b62e08de6d92a48c41a797b1f1c42cb7510d3e",
		},
		{
			name: "dedicated", document: protectedPolicy, admin: "sam-subject",
			hash:        "7d2e72a3f4e71a998dcaf59f762400d58dc835415c915dd244f6754dd07bffec",
			fingerprint: "22fcf3decddc216b42c909ef94ffe8ef72e83e91b4e3c7c95d218aa63d50db24",
			assignment:  1,
			scopeHash:   "cfef0cb0e5895df5a1323e05fa30dedc09594aa55e3d71985bb2e973c78e8fa9",
		},
		{
			// Use a fixed issuer instead of the chat lab's random loopback port.
			name: "shared", document: sharedPolicy(interactivePolicy("https://issuer.example.org")), admin: "sam-subject",
			hash:        "0d6ed283a9e281f261c1bff8f16f1eedf715cb75058d1fb041c7aae35a372428",
			fingerprint: "32a058ea64e166ab01485ab2765389d1c2080c2b46f4fde3af58ad71c4346d94",
			assignment:  1,
			scopeHash:   "e79f0a7e25f9f20517abccf9b79e2011ec85c390907c9f18eb21ccb45c8ebae8",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oa := oatest.Start(t, tc.document, reloading())
			// Read the durable upgrade contract independently of the service's
			// cached Policy. Each fixture has one Tenant and at most one binding.
			conn, err := pgx.Connect(t.Context(), pgtest.OwnerURL(t, oa.DatabaseURL))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(t.Context())
			admin := oa.Browser(t)
			admin.SignIn(tc.admin)
			check := func() {
				t.Helper()
				page := admin.Get("/policy")
				if page.Text("version") != "1" || page.Text("hash") != tc.hash {
					t.Fatalf("Policy version %q hash %q, want version 1 hash %s", page.Text("version"), page.Text("hash"), tc.hash)
				}
				var revision, assignment int
				var fingerprint, scopeHash string
				err := conn.QueryRow(t.Context(), `SELECT revision, fingerprint,
					coalesce((SELECT assignment_revision FROM workload_bindings), 0),
					coalesce((SELECT scope_hash FROM workload_bindings), '')
					FROM runtime_sets`).Scan(&revision, &fingerprint, &assignment, &scopeHash)
				if err != nil {
					t.Fatal(err)
				}
				if revision != 1 || fingerprint != tc.fingerprint || assignment != tc.assignment || scopeHash != tc.scopeHash {
					t.Fatalf("registration %d %q, assignment %d %q, want registration 1 %q, assignment %d %q",
						revision, fingerprint, assignment, scopeHash, tc.fingerprint, tc.assignment, tc.scopeHash)
				}
			}
			check()
			// Force the live loader to process two distinct edits. Returning to
			// the original bytes must reuse version 1 at the same revision.
			writePolicy(t, oa, "tenant.yaml", tc.document+"# comment only\n")
			waitFor(t, func() bool { return admin.Get("/policy").Text("version") == "2" })
			writePolicy(t, oa, "tenant.yaml", tc.document)
			waitFor(t, func() bool { return admin.Get("/policy").Text("version") == "1" })
			check()
			oa = oa.Restart("")
			admin = oa.Browser(t)
			admin.SignIn(tc.admin)
			check()
			if n := len(eventsOfType(oa.AuditEvents(), "policy.loaded")); n != 2 {
				t.Fatalf("two distinct documents loaded %d versions, want 2", n)
			}
		})
	}
}

// Keep these states together. An upgrade must preserve each answer even
// when other work on the same Integration is at a different stage of review.
func TestReviewedCallsV031SurviveRestart(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	waiting := pendingRef(t, authorize(gw, "bob-assistant", "waiting", "open"))
	denied := pendingRef(t, authorize(gw, "bob-assistant", "declined", "ask-decline"))
	decide(t, oa, "bob-subject", denied, "deny")
	write := pendingRef(t, authorize(gw, "bob-assistant", "uncertain", "ask-write"))
	decide(t, oa, "bob-subject", write, "approve")
	claim := allowed(t, authorize(gw, "bob-assistant", "uncertain", "write"))
	if res := reportOutcome(gw, claim, "unknown", "report"); res.Status != http.StatusOK {
		t.Fatalf("reporting the unknown write: %d %s", res.Status, res.Body)
	}

	lease := pendingRef(t, authorizeAs(gw, "list", "fakecrm.contacts.list", "read", "ask-list"))
	approveAs(t, oa, lease, map[string]string{"shape": "lease", "ceiling": "read"})
	first := allowed(t, authorizeAs(gw, "list", "fakecrm.contacts.list", "read", "list"))
	before := oatest.ReviewCounts{Requests: 4, Decisions: 3, Grants: 2, Consumed: 1, Authorizations: 2}
	oa.CheckReviews(before)

	oa = oa.Restart("")
	gw = oa.Integration(gatewayToken)
	assertPending(t, gw, waiting)
	if again := pendingRef(t, authorize(gw, "bob-assistant", "waiting", "join")); again.Id != waiting.Id {
		t.Fatal("a pending request was replaced")
	}
	refusal := authorize(gw, "bob-assistant", "declined", "after-denial")
	refusedWith(t, refusal, "approval_denied")
	if p := refusal.Problem(t); p.ApprovalRequest == nil || p.ApprovalRequest.Id != denied.Id ||
		p.DeniedUntil == nil || !p.DeniedUntil.Equal(denied.ExpiresAt) {
		t.Fatal("denial lost its request or original deadline")
	}
	unsettled(t, authorize(gw, "bob-assistant", "uncertain", "duplicate"), write)
	retry := authorizeAs(gw, "list", "fakecrm.contacts.list", "read", "list")
	if replay := allowed(t, retry); retry.Header.Get("Idempotent-Replayed") != "true" || replay.Id != first.Id || replay.Grant.Id != first.Grant.Id {
		t.Fatal("the original operation did not recover its Authorization and Grant")
	}
	oa.CheckReviews(before)

	// An unchanged service lease still covers a sibling action. This is
	// a new Authorization, unlike replaying the earlier response.
	sibling := allowed(t, authorizeAs(gw, "lookup", "fakecrm.contacts.lookup", "read", "lookup"))
	if sibling.Id == first.Id || sibling.Grant.Shape != gen.Lease || sibling.Grant.Id != first.Grant.Id {
		t.Fatalf("sibling call did not use the same lease: %+v", sibling)
	}
	oa.CheckReviews(oatest.ReviewCounts{Requests: 4, Decisions: 3, Grants: 2, Consumed: 1, Authorizations: 3})
}
