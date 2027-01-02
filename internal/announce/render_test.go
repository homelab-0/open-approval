package announce

import (
	"net/url"
	"strings"
	"testing"

	"github.com/homelab-0/open-approval/internal/approval"
)

func TestOutcomeNamesActualActionUnderLease(t *testing.T) {
	// A lease from the note request also covered an update. Only the
	// latter needs settlement.
	o := approval.OutcomePage{UnknownOutcome: approval.UnknownOutcome{
		Source: "grant", Title: "Add a contact note", ActionID: "crm.contacts.update",
	}}
	for _, unsettled := range []bool{true, false} {
		o.Unsettled = unsettled
		msg := outcomeMessage(o, &url.URL{Scheme: "https", Host: "example.org"})
		heading, _, _ := strings.Cut(msg.Text, "\n")
		if !strings.Contains(heading, o.ActionID) || strings.Contains(heading, o.Title) {
			t.Errorf("wrong action in alert: %s", heading)
		}
	}
}
