package app_test

import (
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// sweeping runs the expiry sweep often, so a test sees it soon after
// advancing the Clock.
func sweeping() oatest.Option { return oatest.WithEnv("OA_SWEEP_INTERVAL", "50ms") }

func TestAcceptance_TheSweepExpiresUnansweredRequestsAndUnusedGrants(t *testing.T) {
	oa := oatest.Start(t, household, sweeping())
	gw := oa.Integration(gatewayToken)
	unanswered := pendingRef(t, authorize(gw, "alice-assistant", "unanswered", "ask"))
	approved := approvedInvocation(t, oa, gw, "unused")

	// The Grant's 15 minutes end first, then the request's hour.
	oa.Clock.Advance(15 * time.Minute)
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "grant.expired")) == 1 })
	if ev := eventsOfType(oa.AuditEvents(), "grant.expired")[0]; ev["approval_request_id"] != approved.Id.String() || ev["grant_id"] == nil {
		t.Errorf("grant.expired = %v", ev)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "approval_request.expired")); n != 0 {
		t.Errorf("%d requests expired before their hour", n)
	}
	stillPending(t, authorize(gw, "alice-assistant", "unused", "after-expiry"), "The Grant has expired.")

	oa.Clock.Advance(45 * time.Minute)
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "approval_request.expired")) == 1 })
	expired := eventsOfType(oa.AuditEvents(), "approval_request.expired")[0]
	if expired["approval_request_id"] != unanswered.Id.String() || expired["actor"].(map[string]any)["id"] != "expiry" {
		t.Errorf("approval_request.expired = %v", expired)
	}
	if s := status(t, gw, unanswered); s.State != gen.Expired {
		t.Errorf("the unanswered request: %+v", s)
	}
	// Each is recorded once, however often the sweep runs.
	time.Sleep(200 * time.Millisecond)
	if g, r := len(eventsOfType(oa.AuditEvents(), "grant.expired")), len(eventsOfType(oa.AuditEvents(), "approval_request.expired")); g != 1 || r != 1 {
		t.Errorf("%d grant.expired and %d approval_request.expired events, want 1 and 1", g, r)
	}
}
