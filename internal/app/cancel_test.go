package app_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// cancelAsIntegration cancels the request through the Integration API.
func cancelAsIntegration(gw *oatest.Client, id, key string) *oatest.Response {
	return gw.Post("/v1/approval-requests/"+id+"/cancel", "", key)
}

func TestAcceptance_AnIntegrationCancelsItsPendingRequest(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "unwanted", "ask"))

	for _, key := range []string{"c1", "c2"} {
		res := cancelAsIntegration(gw, ref.Id.String(), key)
		var got gen.ApprovalRequest
		res.JSON(t, &got)
		if res.Status != http.StatusOK || got.State != gen.Cancelled || got.Reason == nil || *got.Reason != "Cancelled by the Integration." {
			t.Fatalf("cancelling (%s): %d %s", key, res.Status, res.Body)
		}
	}
	if s := status(t, gw, ref); s.State != gen.Cancelled {
		t.Errorf("status after cancelling: %+v", s)
	}
	cancelled := eventsOfType(oa.AuditEvents(), "approval_request.cancelled")
	if len(cancelled) != 1 || cancelled[0]["approval_request_id"] != ref.Id.String() ||
		cancelled[0]["actor"].(map[string]any)["kind"] != "integration" || cancelled[0]["actor"].(map[string]any)["id"] != "gateway" ||
		cancelled[0]["reason"] != "Cancelled by the Integration." {
		t.Errorf("approval_request.cancelled events = %v", cancelled)
	}
	// Cancelling the request lets the Runtime ask again.
	if again := pendingRef(t, authorize(gw, "alice-assistant", "unwanted", "ask-again")); again.Id == ref.Id {
		t.Errorf("asking again reopened the cancelled request")
	}
}

func TestCancel_ASettledRequestIsNotPending(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approved := approvedInvocation(t, oa, gw, "approved")
	denied := pendingRef(t, authorize(gw, "alice-assistant", "denied", "ask-denied"))
	decideAs(t, oa, "alice-subject", denied, "deny", nil)
	expired := pendingRef(t, authorize(gw, "alice-assistant", "expired", "ask-expired"))
	oa.Clock.Advance(time.Hour)

	for name, id := range map[string]string{"approved": approved.Id.String(), "denied": denied.Id.String(), "expired": expired.Id.String()} {
		res := cancelAsIntegration(gw, id, "cancel-"+name)
		if p := res.Problem(t); res.Status != http.StatusConflict || p.Code != "not_pending" || p.Detail == nil || !strings.Contains(*p.Detail, "it is "+name) {
			t.Errorf("cancelling the %s request: %d %s", name, res.Status, res.Body)
		}
	}
	if res := cancelAsIntegration(gw, uuid.NewString(), "cancel-none"); res.Status != http.StatusNotFound {
		t.Errorf("cancelling no request: %d", res.Status)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "approval_request.cancelled")); n != 0 {
		t.Errorf("%d requests were cancelled", n)
	}
}

func TestAcceptance_AnAdminCancelsAPendingRequestFromItsPage(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "bob-assistant", "unwanted", "ask"))

	// Bob may decide his own request, but only an admin may cancel it; Sam
	// may not even see it.
	bobs := requestPage(t, oa, "bob-subject", ref)
	if bobs.Has("cancel") {
		t.Errorf("Bob is offered Cancel")
	}
	for subject, want := range map[string]int{"bob-subject": http.StatusForbidden, "sam-subject": http.StatusNotFound} {
		b := oa.Browser(t)
		b.SignIn(subject)
		if p := b.PostForm(requestPath(ref)+"/cancel", nil, oatest.PublicURL); p.Status != want {
			t.Errorf("%s cancelling: %d, want %d", subject, p.Status, want)
		}
	}

	page := requestPage(t, oa, "alice-subject", ref).Form("cancel").Submit()
	if page.Status != http.StatusOK || page.Text("state") != "Cancelled" || page.Text("cancel-reason") != "Cancelled by an admin." || page.Has("cancel") {
		t.Fatalf("after cancelling: %d %q %q", page.Status, page.Text("state"), page.Text("cancel-reason"))
	}
	if s := status(t, gw, ref); s.State != gen.Cancelled || s.Reason == nil || *s.Reason != "Cancelled by an admin." {
		t.Errorf("status after cancelling: %+v", s)
	}
	cancelled := eventsOfType(oa.AuditEvents(), "approval_request.cancelled")
	if len(cancelled) != 1 || cancelled[0]["actor"].(map[string]any)["kind"] != "person" || cancelled[0]["actor"].(map[string]any)["id"] != "alice" {
		t.Errorf("approval_request.cancelled events = %v", cancelled)
	}
	// Cancelling it again from a stale page changes nothing.
	admin := oa.Browser(t)
	admin.SignIn("alice-subject")
	if p := admin.PostForm(requestPath(ref)+"/cancel", nil, oatest.PublicURL); p.Status != http.StatusOK {
		t.Errorf("cancelling it again: %d", p.Status)
	}
}
