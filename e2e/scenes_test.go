//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

// Acceptance: demo scene 1.
func TestAcceptance_DemoScene1_AlicesReadIsApprovedAsAOneHourLease(t *testing.T) {
	revokeEveryGrantAfterwards(t)

	printed := asksForApproval(t, "alice-assistant", "contacts.list")
	decide(t, "alice", printed, "approve", map[string]string{"shape": "lease", "lifetime-lease": "1h0m0s"})

	printed, res := agent(t, "alice-assistant", "contacts.list")
	if res.IsError || !strings.Contains(printed, "Dana Whitfield") {
		t.Fatalf("the approved read:\n%s", printed)
	}
	// The lease covers the next read too.
	if printed, res = agent(t, "alice-assistant", "contacts.list"); res.IsError {
		t.Fatalf("the lease didn't cover a second read:\n%s", printed)
	}
}

// Acceptance: demo scene 2.
func TestAcceptance_DemoScene2_AlicesUpdateIsApprovedJustThisOnce_ThenAsksAgain(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	update := `{"id":"c-1","email":"dana.whitfield@example.com"}`

	printed := asksForApproval(t, "alice-assistant", "contacts.update", update)
	decide(t, "alice", printed, "approve", map[string]string{"shape": "exact"})

	printed, res := agent(t, "alice-assistant", "contacts.update", update)
	if res.IsError || !strings.Contains(printed, "dana.whitfield@example.com") {
		t.Fatalf("the approved update:\n%s", printed)
	}
	if log := changeLog(t); !strings.Contains(log, "<td>dana@example.com</td>") {
		t.Fatalf("the change log doesn't show the update:\n%s", log)
	}

	// Just this call was spent: the same update asks again, and runs no more.
	asksForApproval(t, "alice-assistant", "contacts.update", update)
	if n := strings.Count(changeLog(t), "<td>dana@example.com</td>"); n != 1 {
		t.Fatalf("the change log shows %d changes from the old email, want 1", n)
	}
}

// Acceptance: demo scene 3.
func TestAcceptance_DemoScene3_BobsAssistantAsksForTheSameUpdate_AndBobDeniesIt(t *testing.T) {
	revokeEveryGrantAfterwards(t)
	update := `{"id":"c-2","email":"priya.raman@example.com"}`
	// Alice approves her assistant's update, which hasn't run yet.
	printed := asksForApproval(t, "alice-assistant", "contacts.update", update)
	alicesRequest := requestURL.FindString(printed)
	decide(t, "alice", printed, "approve", map[string]string{"shape": "exact"})

	// Alice's Grant is for her Runtime only: Bob's assistant, making the
	// identical call, neither uses it nor joins her request.
	printed = asksForApproval(t, "bob-assistant", "contacts.update", update)
	if requestURL.FindString(printed) == alicesRequest {
		t.Fatalf("Bob's identical update joined Alice's request:\n%s", printed)
	}
	decide(t, "bob", printed, "deny", nil)

	printed, res := agent(t, "bob-assistant", "contacts.update", update)
	if !res.IsError || !strings.Contains(printed, "A reviewer denied this call") {
		t.Fatalf("Bob's assistant should be told no:\n%s", printed)
	}
	// Bob's denial is Bob's: Alice's Grant still lets her call through.
	if printed, res = agent(t, "alice-assistant", "contacts.update", update); res.IsError {
		t.Fatalf("Alice's approved update:\n%s", printed)
	}
	if n := strings.Count(changeLog(t), "<td>priya@example.com</td>"); n != 1 {
		t.Fatalf("the change log shows %d changes from Priya's old email, want Alice's one", n)
	}
}
