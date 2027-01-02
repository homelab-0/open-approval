package inbox

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// activityPageSize is how many events the Activity page shows at a time.
const activityPageSize = 50

// activityPage lists the events concerning the viewer, newest first: those
// naming them as the Represented User, the Reviewer or the actor. Admins see
// the whole Tenant's, and may filter them.
func (s *server) activityPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	admin := v.tenant.IsAdmin(v.person.Handle)
	f := activityFilter{}
	if admin {
		var ok bool
		if f, ok = s.parseFilter(w, r); !ok {
			return
		}
	}
	query := f.Filter
	if !admin {
		query.Person = v.person.Handle
	}
	if before, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil && before > 0 {
		query.Before = before
	}
	entries, err := audit.Activity(r.Context(), db.New(s.Pool), v.tenant.Slug, query, activityPageSize+1)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	in, err := s.Service.Inbox(r.Context(), v.tenant, v.person.Handle)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	page := activityView{
		shellPage: shellPage{Title: "Activity", Nav: "activity", Viewer: v.view(), NeedsCount: len(in.NeedsYou)},
		Admin:     admin, Filter: f,
	}
	if len(entries) > activityPageSize {
		entries = entries[:activityPageSize]
		older := f.query()
		older.Set("before", strconv.FormatInt(entries[len(entries)-1].Seq, 10))
		page.Older = "/activity?" + older.Encode()
	}
	if page.Events, err = s.activityRows(r, v, admin, entries); err != nil {
		s.unavailable(w, err)
		return
	}
	// Link only to currently unresolved writes the viewer can settle.
	// An old timeout in the immutable trail doesn't imply either.
	open := make(map[uuid.UUID]bool, len(in.Unknown))
	for _, u := range in.Unknown {
		open[u.AuthorizationID] = true
	}
	for i, e := range page.Events {
		if e.AuthorizationID != nil && open[*e.AuthorizationID] && (e.Type == audit.OutcomeReported || e.Type == audit.OutcomeTimedOut || e.Type == audit.AuthorizationAllowed) {
			page.Events[i].Unsettled = true
			delete(open, *e.AuthorizationID)
		}
	}
	if admin {
		// A filter for someone Policy no longer names still shows, and
		// survives the next one.
		page.Types = audit.EventTypes
		page.People = withChosen(v.tenant.People(), f.Person)
		page.Runtimes = withChosen(v.tenant.RuntimeIDs(), f.Runtime)
		export := url.Values{}
		export.Set("from", f.From)
		export.Set("to", f.To)
		page.Export = "/activity/export?" + export.Encode()
		if s.AuditStdout {
			lag, err := audit.ExportLag(r.Context(), s.Pool, []string{v.tenant.Slug})
			if err != nil {
				s.Log.Warn("could not read audit export backlog", "error", err.Error())
			} else {
				page.ExportLag = &lag
			}
		}
	}
	s.render(w, "activity", page)
}

// activityExport downloads, for admins, the Tenant's events in a date range
// as NDJSON, each exactly as hashed.
func (s *server) activityExport(w http.ResponseWriter, r *http.Request, v *viewer) {
	if !v.tenant.IsAdmin(v.person.Handle) {
		s.problem(w, http.StatusForbidden, "not-admin", "Only admins can export the Activity", "Ask one of your Tenant's admins.")
		return
	}
	f, ok := s.parseFilter(w, r)
	if !ok {
		return
	}
	name := v.tenant.Slug + "-audit"
	for _, d := range []string{f.From, f.To} {
		if d != "" {
			name += "-" + d
		}
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name+".ndjson"))
	if err := audit.ExportNDJSON(r.Context(), db.New(s.Pool), v.tenant.Slug, f.Since, f.Until, w); err != nil {
		// The status is sent: all that is left is to say the file is cut short.
		s.Log.Error("activity export failed", "error", err.Error())
		panic(http.ErrAbortHandler)
	}
}

// activityRow is one event on the Activity page.
type activityRow struct {
	audit.Entry
	// Request is the id of the event's request while it is still stored:
	// requests are pruned long before their events.
	Request   string
	Unsettled bool
}

// The event type remains visible for matching an exported record.
var activityLabels = map[audit.EventType]string{
	audit.RuntimeActivated:         "Policy dispatch activated",
	audit.AssignmentAuthorized:     "Assignment authorized",
	audit.AssignmentReviewed:       "Registration reviewed",
	audit.DelegationAccepted:       "Consent accepted",
	audit.DelegationDeclined:       "Consent declined",
	audit.DelegationRevoked:        "Consent revoked",
	audit.DelegationNarrowed:       "Consent narrowed",
	audit.DelegationExpired:        "Consent expired",
	audit.DirectConsentAccepted:    "Direct consent accepted",
	audit.DirectConsentWithdrawn:   "Direct consent withdrawn",
	audit.RuntimeChanged:           "Runtime changed",
	audit.RuntimeKillSwitch:        "Runtime kill switch",
	audit.OriginatingSessionEnded:  "Chat session ended",
	audit.ApprovalRequestCreated:   "Request opened",
	audit.ApprovalRequestApproved:  "Request approved",
	audit.ApprovalRequestDenied:    "Request denied",
	audit.ApprovalRequestCancelled: "Request cancelled",
	audit.ApprovalRequestExpired:   "Request expired",
	audit.DecisionRecorded:         "Decision recorded",
	audit.GrantIssued:              "Grant issued",
	audit.GrantConsumed:            "Grant consumed",
	audit.GrantRevoked:             "Grant revoked",
	audit.GrantExpired:             "Grant expired",
	audit.AuthorizationAllowed:     "Authorization allowed",
	audit.AuthorizationDenied:      "Authorization denied",
	audit.ApprovalRequestRefused:   "Request refused",
	audit.DecisionRefused:          "Decision refused",
	audit.DispatchClaimed:          "Dispatch claimed",
	audit.DispatchExpired:          "Dispatch expired",
	audit.DispatchCancelled:        "Dispatch cancelled before execution",
	audit.OutcomeReported:          "Outcome reported",
	audit.OutcomeTimedOut:          "Outcome unknown",
	audit.OutcomeSettled:           "Outcome settled",
}

func (r activityRow) Label() string {
	if r.Type == audit.OutcomeReported && r.Data["outcome"] == "unknown" {
		return "Outcome unknown"
	}
	if r.Type == audit.AuthorizationAllowed && r.Data["source"] != "" {
		return ""
	}
	return activityLabels[r.Type]
}

func (r activityRow) Authority() string {
	if r.AuthorizationID == nil {
		return ""
	}
	// Older reviewed events carry only the Grant ID.
	if r.GrantID != nil {
		return "grant"
	}
	if r.Data["source"] == "policy" {
		return "policy"
	}
	return ""
}

func (s *server) activityRows(r *http.Request, v *viewer, admin bool, entries []audit.Entry) ([]activityRow, error) {
	var ids []uuid.UUID
	for i, e := range entries {
		// A Person refused a Decision on a request may have been refused
		// because they may not see it; the event, recorded for the trail,
		// names what the request was. They see that they were refused,
		// and nothing of the request.
		if !admin && e.Type == audit.DecisionRefused && e.RepresentedUser != v.person.Handle {
			entries[i].Requester, entries[i].RepresentedUser, entries[i].Integration = "", "", ""
			entries[i].Scope, entries[i].Digest, entries[i].ApprovalRequestID = nil, nil, nil
			entries[i].Data, entries[i].GrantID, entries[i].AuthorizationID = nil, nil, nil
			continue
		}
		if e.ApprovalRequestID != nil {
			ids = append(ids, *e.ApprovalRequestID)
		}
	}
	kept, err := db.New(s.Pool).KeptRequests(r.Context(), db.KeptRequestsParams{Tenant: v.tenant.Slug, Ids: ids})
	if err != nil {
		return nil, err
	}
	rows := make([]activityRow, len(entries))
	for i, e := range entries {
		rows[i].Entry = e
		if e.ApprovalRequestID != nil && slices.Contains(kept, *e.ApprovalRequestID) {
			rows[i].Request = e.ApprovalRequestID.String()
		}
	}
	return rows, nil
}

// withChosen is the options, with the chosen one added if it isn't there.
func withChosen(options []string, chosen string) []string {
	if chosen == "" || slices.Contains(options, chosen) {
		return options
	}
	return append(options, chosen)
}

// activityFilter is an admin's filter as given, and as understood.
type activityFilter struct {
	audit.Filter
	From, To string
}

// query is the filter as the page's query string.
func (f activityFilter) query() url.Values {
	q := url.Values{}
	for k, v := range map[string]string{
		"from": f.From, "to": f.To, "type": string(f.Type), "runtime": f.Runtime, "person": f.Person,
	} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return q
}

// parseFilter reads a filter from the query string: from and to are UTC
// dates, to included.
func (s *server) parseFilter(w http.ResponseWriter, r *http.Request) (activityFilter, bool) {
	q := r.URL.Query()
	f := activityFilter{From: q.Get("from"), To: q.Get("to")}
	f.Type, f.Runtime, f.Person = audit.EventType(q.Get("type")), q.Get("runtime"), q.Get("person")
	for _, d := range []struct {
		value string
		set   func(time.Time)
	}{
		{f.From, func(t time.Time) { f.Since = t }},
		{f.To, func(t time.Time) { f.Until = t.AddDate(0, 0, 1) }},
	} {
		if d.value == "" {
			continue
		}
		t, err := time.Parse(time.DateOnly, d.value)
		if err != nil {
			s.problem(w, http.StatusBadRequest, "bad-date", "That isn't a date", fmt.Sprintf("Dates look like 2026-03-02, not %q.", d.value))
			return f, false
		}
		d.set(t)
	}
	return f, true
}

// activityView is the Activity page.
type activityView struct {
	shellPage
	ExportLag *int64
	Admin     bool
	Filter    activityFilter
	Events    []activityRow
	Older     string
	Export    string
	Types     []audit.EventType
	People    []string
	Runtimes  []string
}
