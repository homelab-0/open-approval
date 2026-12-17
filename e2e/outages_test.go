//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

const unavailable = "The approval service is unavailable, so nothing was done."

// Acceptance: a pending request survives a service restart, and approving it
// still works.
func TestAcceptance_APendingRequestSurvivesARestartAndApprovingItStillWorks(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	update := `{"id":"c-3","email":"marcus.lee@example.com"}`
	printed := asksForApproval(t, "alice-assistant", "contacts.update", update)

	mustCompose(t, "restart", "open-approval")
	waitForInbox(t)

	decide(t, "alice", printed, "approve", map[string]string{"shape": "exact"})
	if printed, res := agent(t, "alice-assistant", "contacts.update", update); res.IsError {
		t.Fatalf("the update approved after the restart:\n%s", printed)
	}
	if n := strings.Count(changeLog(t), "<td>marcus@example.com</td>"); n != 1 {
		t.Fatalf("the change log shows %d changes from Marcus's old email, want 1", n)
	}
}

// Acceptance: with open-approval down, a protected call fails closed with
// approval_unavailable and changes nothing; it goes through once it's back.
func TestAcceptance_WhileOpenApprovalIsDownCallsFailClosedAndChangeNothing(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	update := `{"id":"c-3","phone":"+1 555 0199"}`
	printed := asksForApproval(t, "alice-assistant", "contacts.update", update)
	decide(t, "alice", printed, "approve", map[string]string{"shape": "exact"})

	mustCompose(t, "stop", "open-approval")
	t.Cleanup(func() { startAgain(t, "open-approval") })

	printed, res := agent(t, "alice-assistant", "contacts.update", update)
	if !res.IsError || !strings.Contains(printed, unavailable) {
		t.Fatalf("the call should fail closed as approval_unavailable:\n%s", printed)
	}
	if log := changeLog(t); strings.Contains(log, "+1 555 0199") {
		t.Fatalf("the call changed the contact while open-approval was down:\n%s", log)
	}

	startAgain(t, "open-approval")
	// The gate fails fast for a while after failures, so the first calls
	// back may still be refused.
	if err := until(time.Minute, func() error {
		if printed, res := agent(t, "alice-assistant", "contacts.update", update); res.IsError {
			return fmt.Errorf("the approved update is still refused:\n%s", printed)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(changeLog(t), "<td>+1 555 0199</td>"); n != 1 {
		t.Fatalf("the change log shows the new phone %d times, want once", n)
	}
}

// Acceptance: with Postgres down, the service answers 503 and a protected
// call fails closed.
func TestAcceptance_WhilePostgresIsDownTheServiceAnswers503AndCallsFailClosed(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	update := `{"id":"c-1","phone":"+1 555 0177"}`
	printed := asksForApproval(t, "alice-assistant", "contacts.update", update)
	decide(t, "alice", printed, "approve", map[string]string{"shape": "exact"})
	api := oatest.NewClient(t, apiURL, strings.TrimSpace(readState(t, "gate/integration-token")))

	mustCompose(t, "stop", "postgres")
	t.Cleanup(func() { startAgain(t, "postgres") })

	if res := api.Post("/v1/authorizations", authorization("alice-assistant", update), "postgres-down"); res.Status != http.StatusServiceUnavailable {
		t.Fatalf("an Authorization with Postgres down: %d %s, want 503", res.Status, res.Body)
	}
	printed, res := agent(t, "alice-assistant", "contacts.update", update)
	if !res.IsError || !strings.Contains(printed, unavailable) {
		t.Fatalf("the call should fail closed as approval_unavailable:\n%s", printed)
	}
	if log := changeLog(t); strings.Contains(log, "+1 555 0177") {
		t.Fatalf("the call changed the contact while Postgres was down:\n%s", log)
	}
}

// startAgain starts a stopped service, waits for it to be healthy, and then
// for the inbox to serve.
func startAgain(t *testing.T, service string) {
	t.Helper()
	mustCompose(t, "up", "--detach", "--wait", "--no-deps", service)
	waitForInbox(t)
}

// authorization is an Authorization request for a contacts.update, shaped
// as the gate sends one.
func authorization(runtime, arguments string) map[string]any {
	digest := sha256.Sum256([]byte(arguments))
	return map[string]any{"invocation": map[string]any{
		"digest":     map[string]any{"version": 1, "value": hex.EncodeToString(digest[:])},
		"runtime_id": runtime,
		"connection": map[string]any{
			"id": "fakecrm", "label": "fakecrm",
			"account": map[string]any{"id": "household-crm", "verified": true},
		},
		"action": map[string]any{
			"id": "fakecrm.contacts.update", "title": "contacts.update",
			"declared_permission": "write",
		},
	}}
}
