package app_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// approveFromInbox waits for a request to need Alice, then approves it.
func approveFromInbox(t *testing.T, oa *oatest.Instance) {
	t.Helper()
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	var rows []string
	waitFor(t, func() bool { rows = alice.Get("/").RowIDs("needs"); return len(rows) == 1 })
	page := alice.Get("/requests/" + strings.TrimPrefix(rows[0], "request-"))
	if page := page.Form("decision").Set("verdict", "approve").Submit(); page.Text("state") != "Approved" {
		t.Fatalf("approving: %d %q", page.Status, page.Text("state"))
	}
}

func TestWait_AnApprovalDuringTheWaitSucceedsWithinTheCall(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)

	start := time.Now()
	done := make(chan *oatest.Response, 1)
	go func() {
		done <- gw.Post("/v1/authorizations?wait=20", map[string]any{"invocation": invocation("alice-assistant", "dana-phone")}, "k1")
	}()
	approveFromInbox(t, oa)
	a := allowed(t, <-done)
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("the call returned %s after the approval", took.Round(time.Second))
	}
	if a.OutcomeDueBy == nil {
		t.Error("the write got no claim")
	}
}

func TestWait_UntilTheWaitEndsTheCallIsPending(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	start := time.Now()
	pendingRef(t, gw.Post("/v1/authorizations?wait=1", map[string]any{"invocation": invocation("alice-assistant", "dana-phone")}, "k1"))
	if took := time.Since(start); took < time.Second || took > 5*time.Second {
		t.Errorf("a 1 s wait took %s", took)
	}
}

func TestWait_AWaitingCallDoesNotHoldUpTheRuntime(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	waiting := make(chan *oatest.Response, 1)
	go func() {
		waiting <- gw.Post("/v1/authorizations?wait=4", map[string]any{"invocation": invocation("alice-assistant", "dana-phone")}, "k1")
	}()
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "approval_request.created")) == 1 })

	start := time.Now()
	pendingRef(t, authorize(gw, "alice-assistant", "dana-email", "k2"))
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("another call for the Runtime waited %s behind the long-poll", took.Round(time.Second))
	}
	pendingRef(t, <-waiting)
}

func TestWait_StatusReturnsOnceTheRequestIsDecided(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))

	done := make(chan *oatest.Response, 1)
	go func() { done <- gw.Get("/v1/approval-requests/" + ref.Id.String() + "?wait=20") }()
	approveFromInbox(t, oa)
	res := <-done
	var got gen.ApprovalRequest
	res.JSON(t, &got)
	if res.Status != http.StatusOK || got.State != gen.Approved || got.Grant == nil {
		t.Fatalf("status after waiting: %d %s", res.Status, res.Body)
	}
}
