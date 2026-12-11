package app_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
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

func TestWait_WaitingCallsDoNotStarveTheService(t *testing.T) {
	url := pgtest.NewDatabase(t)
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	oa := oatest.Start(t, household, oatest.WithDatabase(url+sep+"pool_max_conns=2"))
	gw := oa.Integration(gatewayToken)

	// Twice as many long-polls as the service has database connections.
	waiting := make(chan *oatest.Response, 4)
	for i := range cap(waiting) {
		go func() {
			waiting <- gw.Post("/v1/authorizations?wait=3", map[string]any{"invocation": invocation("alice-assistant", fmt.Sprintf("wait-%d", i))}, fmt.Sprintf("w%d", i))
		}()
	}
	time.Sleep(500 * time.Millisecond)

	start := time.Now()
	pendingRef(t, authorize(gw, "alice-assistant", "dana-email", "k2"))
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("a call waited %s behind long-polls", took.Round(time.Second))
	}
	for range cap(waiting) {
		pendingRef(t, <-waiting)
	}
}

func TestWait_AKeyReusedForAnotherInvocationDuringAWaitOpensNothing(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	waiting := make(chan *oatest.Response, 1)
	go func() {
		waiting <- gw.Post("/v1/authorizations?wait=3", map[string]any{"invocation": invocation("alice-assistant", "dana-phone")}, "k1")
	}()
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "approval_request.created")) == 1 })

	res := gw.Post("/v1/authorizations?wait=3", map[string]any{"invocation": invocation("alice-assistant", "dana-email")}, "k1")
	if res.Status != http.StatusConflict || res.Problem(t).Code != "idempotency_conflict" {
		t.Fatalf("the same key for another Invocation: %d %s", res.Status, res.Body)
	}
	pendingRef(t, <-waiting)
	if n := len(eventsOfType(oa.AuditEvents(), "approval_request.created")); n != 1 {
		t.Fatalf("%d Approval Requests opened; the conflicting call opened one", n)
	}
}

func TestWait_ARetryDuringTheWaitGetsTheSameAuthorization(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	body := map[string]any{"invocation": invocation("alice-assistant", "dana-phone")}
	first, retry := make(chan *oatest.Response, 1), make(chan *oatest.Response, 1)
	go func() { first <- gw.Post("/v1/authorizations?wait=20", body, "k1") }()
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "approval_request.created")) == 1 })
	go func() { retry <- gw.Post("/v1/authorizations?wait=20", body, "k1") }()
	approveFromInbox(t, oa)

	a, b := allowed(t, <-first), allowed(t, <-retry)
	if a.Id != b.Id {
		t.Errorf("the retry was authorized separately: %s and %s", a.Id, b.Id)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "approval_request.created")); n != 1 {
		t.Errorf("%d Approval Requests opened", n)
	}
}
