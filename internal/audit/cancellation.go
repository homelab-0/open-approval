package audit

import "github.com/homelab-0/open-approval/internal/store/db"

// CancelledDispatches records each write closed by a control before a
// successful claim. Use the immutable call snapshot for the evidence. The
// control may be changing the very assignment which authorized the call.
// Callers append these events in the control transaction after taking locks.
func CancelledDispatches(rows []db.Authorization, control Event) []Event {
	events := make([]Event, 0, len(rows))
	for _, a := range rows {
		ev := Event{
			Type: DispatchCancelled, OccurredAt: control.OccurredAt, Actor: control.Actor,
			Tenant: a.Tenant, Integration: a.Integration, Requester: a.RuntimeID,
			AuthorizationID: &a.ID, GrantID: a.GrantID, PolicyVersion: a.PolicyVersion,
			Scope:  &Scope{Connection: *a.ConnectionID, Account: *a.AccountID, Action: a.ActionID, Permission: a.Permission},
			Digest: &Digest{Version: int(a.DigestVersion), Value: a.Digest},
			Reason: control.Reason, Data: map[string]string{"source": a.Source, "outcome": "not-executed"},
		}
		if a.RepresentedUser != nil {
			ev.RepresentedUser = *a.RepresentedUser
		}
		if a.Resource != nil {
			ev.Scope.Resource = *a.Resource
		}
		events = append(events, ev)
	}
	return events
}
