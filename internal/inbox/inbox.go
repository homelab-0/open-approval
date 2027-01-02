// Package inbox is the web app where People sign in through the
// deployment's OIDC issuer and see the Approval Requests they may see. It
// uses no JavaScript: every action is a POST form, and every POST is checked
// by net/http's cross-origin protection.
package inbox

import (
	"embed"
	"errors"
	"fmt"
	"hash/fnv"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/linking"
	"github.com/homelab-0/open-approval/internal/policy"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Deps are what the inbox needs.
type Deps struct {
	Policies    *policy.Live
	Service     *approval.Service
	Pool        *pgxpool.Pool
	Clock       clock.Clock
	PublicURL   *url.URL
	OIDC        config.OIDC
	Sessions    config.Sessions
	Log         *slog.Logger
	AuditStdout bool
	// Channels are the Channels a Person may link an account on.
	Channels []channel.Channel
	Linking  *linking.Service
}

type server struct {
	Deps
	identity *identity
	pages    map[string]*template.Template
	csp      string
}

// NewHandler returns the inbox.
func NewHandler(d Deps) (http.Handler, error) {
	s := &server{
		Deps: d,
		identity: &identity{
			issuer: d.OIDC.Issuer, clientID: d.OIDC.ClientID, clientSecret: d.OIDC.ClientSecret,
			redirectURL: d.PublicURL.JoinPath("auth", "callback").String(),
		},
	}
	if err := s.parsePages(); err != nil {
		return nil, err
	}
	// Forms post to the inbox; logout's redirect continues to the issuer.
	issuer, err := url.Parse(d.OIDC.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OA_OIDC_ISSUER: %w", err)
	}
	// Starting a link redirects the form's POST on to the Channel's sign-in.
	formTargets := []string{"'self'", issuer.Scheme + "://" + issuer.Host}
	for _, ch := range d.Channels {
		u, err := url.Parse(ch.LinkURL("", "", ""))
		if err != nil {
			return nil, fmt.Errorf("%s link URL: %w", ch.Name(), err)
		}
		formTargets = append(formTargets, u.Scheme+"://"+u.Host)
	}
	s.csp = "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; " +
		"form-action " + strings.Join(formTargets, " ") + "; frame-ancestors 'none'; base-uri 'none'"

	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	files := http.StripPrefix("/static/", http.FileServerFS(static))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		httpx.RecordRoute(r)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /login", s.login)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /signed-out", func(w http.ResponseWriter, r *http.Request) {
		httpx.RecordRoute(r)
		s.render(w, "signed-out", soloPage{Title: "Signed out"})
	})
	mux.HandleFunc("GET /{$}", s.signedIn(s.inboxPage))
	mux.HandleFunc("GET /requests/{id}", s.signedIn(s.requestPage))
	mux.HandleFunc("POST /requests/{id}/decision", s.signedIn(s.decide))
	mux.HandleFunc("POST /requests/{id}/cancel", s.signedIn(s.cancel))
	mux.HandleFunc("GET /outcomes/{id}", s.signedIn(s.outcomePage))
	mux.HandleFunc("POST /outcomes/{id}/settle", s.signedIn(s.settle))
	mux.HandleFunc("GET /activity", s.signedIn(s.activityPage))
	mux.HandleFunc("GET /activity/export", s.signedIn(s.activityExport))
	mux.HandleFunc("GET /policy", s.signedIn(s.policyPage))
	mux.HandleFunc("GET /agents", s.signedIn(s.agentsPage))
	mux.HandleFunc("GET /agents/{integration}/{runtime}", s.signedIn(s.agentsPage))
	mux.HandleFunc("POST /agents/{integration}/{runtime}/{operation}", s.signedIn(s.changeAssignment))
	mux.HandleFunc("POST /agents/{integration}/{runtime}/controls/{operation}", s.signedIn(s.changeControl))
	mux.HandleFunc("GET /grants", s.signedIn(s.grantsPage))
	mux.HandleFunc("POST /grants/{id}/revoke", s.signedIn(s.revoke))
	mux.HandleFunc("POST /runtimes/{integration}/{runtime}/kill-switch", s.signedIn(s.killSwitch))
	mux.HandleFunc("GET /linked-accounts", s.signedIn(s.linkedAccountsPage))
	mux.HandleFunc("POST /linked-accounts/{channel}/link", s.signedIn(s.startLink))
	mux.HandleFunc("GET /linked-accounts/{channel}/callback", s.signedIn(s.completeLink))
	mux.HandleFunc("POST /linked-accounts/{id}/unlink", s.signedIn(s.unlink))
	return s.headers(http.NewCrossOriginProtection().Handler(mux)), nil
}

// headers sets the security headers every response carries.
func (s *server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", s.csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// shellPage is a page inside the signed-in shell.
type shellPage struct {
	Title      string
	Nav        string
	Viewer     viewerView
	NeedsCount int
	Inbox      approval.Inbox
}

type viewerView struct {
	Tenant, Name, Handle string
	Reviewer             bool
	Admin                bool
}

// PersonLabel uses only the viewer's own verified profile. A matching
// display name alone never identifies a person or changes a decision.
func (v viewerView) PersonLabel(handle string) string {
	if handle != "" && handle == v.Handle && v.Name != handle {
		return v.Name + " (you)"
	}
	return handle
}

func (v viewerView) Requirement(req policy.Requirement, represented string) string {
	return req.WordsFor(represented, v.PersonLabel)
}

// PendingRow carries the viewer-specific label into the shared row template.
func (v viewerView) PendingRow(s approval.Summary) pendingRow {
	return pendingRow{Summary: s, Person: v.PersonLabel(s.RepresentedUser)}
}

type pendingRow struct {
	approval.Summary
	Person string
}

// soloPage is a page outside the shell.
type soloPage struct {
	Title, ID, Heading, Detail string
	Issuer, Subject            string
	// Back, if set, is the request a refused Decision was for.
	Back string
}

// inboxPage is the inbox: what waits on the viewer, and the Channels that
// can't reach them.
type inboxPage struct {
	shellPage
	Unreachable []*channelView
}

func (s *server) inboxPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	in, err := s.Service.Inbox(r.Context(), v.tenant, v.person.Handle)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	unreachable, err := s.Linking.Undeliverable(r.Context(), v.tenant.Slug, v.person.Handle)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	page := inboxPage{shellPage: shellPage{
		Title: "Inbox", Nav: "inbox", Viewer: v.view(),
		NeedsCount: len(in.NeedsYou), Inbox: in,
	}}
	for _, name := range unreachable {
		if ch, ok := s.channel(name); ok {
			page.Unreachable = append(page.Unreachable, &channelView{Name: ch.Name(), Title: ch.Title()})
		}
	}
	s.render(w, "inbox", page)
}

// requestPage is the request page: what is asked, and the decision panel.
type requestPage struct {
	shellPage
	Request approval.Detail
}

func (s *server) requestPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.notFound(w)
		return
	}
	d, err := s.Service.Detail(r.Context(), v.tenant, v.person.Handle, id)
	switch {
	case errors.Is(err, approval.ErrNotFound):
		s.notFound(w)
		return
	case err != nil:
		s.unavailable(w, err)
		return
	}
	s.render(w, "request", requestPage{
		shellPage: shellPage{Title: d.Title, Nav: "inbox", Viewer: v.view(), NeedsCount: s.needsCount(r, v)},
		Request:   d,
	})
}

// policyPage shows a Tenant admin the Policy in force, read-only.
func (s *server) policyPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	if !v.tenant.IsAdmin(v.person.Handle) {
		s.problem(w, http.StatusForbidden, "not-admin", "Only admins can see the Policy", "Ask one of your Tenant's admins.")
		return
	}
	s.render(w, "policy", policyPage{
		shellPage: shellPage{Title: "Policy", Nav: "policy", Viewer: v.view(), NeedsCount: s.needsCount(r, v)},
		Policy:    v.tenant.Version(),
	})
}

// policyPage is the Policy page: the Tenant's Policy version in force.
type policyPage struct {
	shellPage
	Policy policy.Version
}

// grantsPage lists the active Grants the viewer may revoke, by Runtime.
func (s *server) grantsPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	runtimes, err := s.Service.Grants(r.Context(), v.tenant, v.person.Handle)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	s.render(w, "grants", grantsPage{
		shellPage: shellPage{Title: "Grants", Nav: "grants", Viewer: v.view(), NeedsCount: s.needsCount(r, v)},
		Runtimes:  runtimes,
	})
}

// grantsPage is the Grants page.
type grantsPage struct {
	shellPage
	Runtimes []approval.RuntimeGrants
}

// revoke revokes one Grant from its Revoke button.
func (s *server) revoke(w http.ResponseWriter, r *http.Request, v *viewer) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.noSuchGrant(w)
		return
	}
	switch err := s.Service.Revoke(r.Context(), v.tenant, v.person.Handle, id); {
	case err == nil:
		http.Redirect(w, r, "/grants", http.StatusSeeOther)
	case errors.Is(err, approval.ErrGrantNotActive):
		s.refused(w, http.StatusConflict, "not-active", "This Grant is no longer active",
			"It was already used up, revoked or expired. Nothing changed.", "/grants")
	case errors.Is(err, approval.ErrNotFound):
		s.noSuchGrant(w)
	default:
		s.unavailable(w, err)
	}
}

// killSwitch revokes every active Grant of a Runtime from its Revoke all
// button.
func (s *server) killSwitch(w http.ResponseWriter, r *http.Request, v *viewer) {
	switch err := s.Service.KillSwitch(r.Context(), v.tenant, v.person.Handle, r.PathValue("integration"), r.PathValue("runtime")); {
	case err == nil:
		http.Redirect(w, r, "/grants", http.StatusSeeOther)
	case errors.Is(err, approval.ErrNotPermitted):
		s.refused(w, http.StatusForbidden, "not-permitted", "You can't cut off this Runtime",
			"Only the person it acts for, or an admin, can revoke all of its Grants. Nothing changed.", "/grants")
	case errors.Is(err, approval.ErrNotFound):
		s.problem(w, http.StatusNotFound, "not-found", "No such Runtime", "The Policy doesn't register it.")
	default:
		s.unavailable(w, err)
	}
}

func (s *server) noSuchGrant(w http.ResponseWriter) {
	s.problem(w, http.StatusNotFound, "not-found", "No such Grant", "It doesn't exist, or it isn't yours to revoke.")
}

// decide records the viewer's Decision from the decision form. Opening the
// request page never decides anything: only this POST does.
func (s *server) decide(w http.ResponseWriter, r *http.Request, v *viewer) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.notFound(w)
		return
	}
	verdict := approval.Verdict(r.PostFormValue("verdict"))
	if verdict != approval.Approve && verdict != approval.Deny {
		s.problem(w, http.StatusBadRequest, "bad-decision", "That decision isn't possible", "Choose Approve or Deny on the request page.")
		return
	}
	back := "/requests/" + id.String()
	err = s.Service.Decide(r.Context(), v.tenant, v.person.Handle, id, verdict, choiceFrom(r))
	var late *approval.NotPendingError
	switch {
	case err == nil, errors.Is(err, approval.ErrAlreadyDecided):
		// A repeated submission changes nothing; the page shows the Decision.
		http.Redirect(w, r, back, http.StatusSeeOther) //nolint:gosec // a local path built from a parsed UUID
	case errors.As(err, &late):
		detail := "It was " + strings.ToLower(stateLabel(late.State)) + " before your Decision arrived."
		if late.Reason != "" {
			detail = strings.TrimSuffix(detail, ".") + ": " + late.Reason
		}
		s.refused(w, http.StatusConflict, "not-pending", "This request is no longer pending", detail+" Nothing was decided.", back)
	case errors.Is(err, approval.ErrNotAllowed):
		s.notAllowed(w, back)
	case errors.Is(err, approval.ErrNotEligible):
		s.refused(w, http.StatusForbidden, "not-eligible", "You can't decide this request",
			"Under the current Policy you aren't one of its Reviewers. Nothing was decided.", back)
	case errors.Is(err, approval.ErrNotFound):
		s.notFound(w)
	default:
		s.unavailable(w, err)
	}
}

// cancel cancels a pending request from an admin's Cancel button.
func (s *server) cancel(w http.ResponseWriter, r *http.Request, v *viewer) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.notFound(w)
		return
	}
	back := "/requests/" + id.String()
	err = s.Service.CancelAsAdmin(r.Context(), v.tenant, v.person.Handle, id)
	switch {
	case err == nil:
		http.Redirect(w, r, back, http.StatusSeeOther) //nolint:gosec // a local path built from a parsed UUID
	case errors.Is(err, approval.ErrNotPending):
		s.refused(w, http.StatusConflict, "not-pending", "This request is no longer pending", "It was settled before you cancelled it. Nothing changed.", back)
	case errors.Is(err, approval.ErrNotPermitted):
		s.refused(w, http.StatusForbidden, "not-admin", "Only admins can cancel a request", "Ask one of your Tenant's admins. Nothing changed.", back)
	case errors.Is(err, approval.ErrNotFound):
		s.notFound(w)
	default:
		s.unavailable(w, err)
	}
}

// outcomePage shows one Invocation whose Outcome is or was unknown, with
// its settle buttons, to someone who may settle it.
func (s *server) outcomePage(w http.ResponseWriter, r *http.Request, v *viewer) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.noSuchOutcome(w)
		return
	}
	o, err := s.Service.Outcome(r.Context(), v.tenant, v.person.Handle, id)
	switch {
	case errors.Is(err, approval.ErrNotFound):
		s.noSuchOutcome(w)
		return
	case err != nil:
		s.unavailable(w, err)
		return
	}
	s.render(w, "outcome", outcomePage{
		shellPage: shellPage{Title: "Unknown Outcome", Nav: "inbox", Viewer: v.view(), NeedsCount: s.needsCount(r, v)},
		Outcome:   o,
	})
}

// outcomePage is the page of one unknown Outcome.
type outcomePage struct {
	shellPage
	Outcome approval.OutcomePage
}

// settle records what happened in an Invocation whose Outcome is unknown,
// from its settle buttons, and shows its page.
func (s *server) settle(w http.ResponseWriter, r *http.Request, v *viewer) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.noSuchOutcome(w)
		return
	}
	outcome := approval.Outcome(r.PostFormValue("outcome"))
	if outcome != approval.Executed && outcome != approval.NotExecuted {
		s.problem(w, http.StatusBadRequest, "bad-outcome", "That answer isn't possible", "Choose It happened or It didn't happen.")
		return
	}
	err = s.Service.Settle(r.Context(), v.tenant, v.person.Handle, id, outcome)
	back := "/outcomes/" + id.String()
	switch {
	case err == nil:
		http.Redirect(w, r, back, http.StatusSeeOther) //nolint:gosec // a local path built from a UUID
	case errors.Is(err, approval.ErrOutcomeReported):
		s.refused(w, http.StatusConflict, "already-settled", "This Outcome is already known",
			"It isn't unknown: someone settled it first, or the Integration reported it. Nothing changed.", back)
	case errors.Is(err, approval.ErrNotFound):
		s.noSuchOutcome(w)
	default:
		s.unavailable(w, err)
	}
}

func (s *server) noSuchOutcome(w http.ResponseWriter) {
	s.problem(w, http.StatusNotFound, "not-found", "No such Outcome", "It doesn't exist, or it isn't yours to settle.")
}

// choiceFrom reads the Grant chosen on the decision panel: the card, its
// duration picker and, for a lease, the ceiling picker.
func choiceFrom(r *http.Request) approval.Choice {
	c := approval.Choice{Card: approval.Card(r.PostFormValue("shape"))}
	if c.Card == approval.CardLease {
		c.Ceiling = approval.Permission(r.PostFormValue("ceiling"))
	}
	if v := r.PostFormValue("lifetime-" + string(c.Card)); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			d = approval.UnreadableLifetime
		}
		c.Lifetime = d
	}
	return c
}

// notAllowed refuses a Grant wider than the Policy allows.
func (s *server) notAllowed(w http.ResponseWriter, back string) {
	s.refused(w, http.StatusUnprocessableEntity, "not-allowed", "That Grant isn't allowed",
		"The Policy doesn't allow that Grant for this request, or it wouldn't cover what was asked. Nothing was decided.", back)
}

// needsCount is the sidebar's count of requests that need the viewer.
func (s *server) needsCount(r *http.Request, v *viewer) int {
	in, err := s.Service.Inbox(r.Context(), v.tenant, v.person.Handle)
	if err != nil {
		s.Log.Warn("needs-you count failed", "error", err.Error())
		return 0
	}
	return len(in.NeedsYou)
}

func (s *server) notFound(w http.ResponseWriter) {
	s.problem(w, http.StatusNotFound, "not-found", "No such request", "It doesn't exist, or it isn't yours to see.")
}

func (v *viewer) view() viewerView {
	name := v.displayName
	if name == "" {
		name = v.person.Handle
	}
	return viewerView{Name: name, Handle: v.person.Handle, Reviewer: v.tenant.HasReviewerRole(v.person.Handle), Tenant: v.tenant.Slug, Admin: v.tenant.IsAdmin(v.person.Handle)}
}

func (s *server) problem(w http.ResponseWriter, status int, id, heading, detail string) {
	w.WriteHeader(status)
	s.render(w, "problem", soloPage{Title: heading, ID: id, Heading: heading, Detail: detail})
}

// refused answers an action that was refused, linking back to where it was
// taken.
func (s *server) refused(w http.ResponseWriter, status int, id, heading, detail, back string) {
	w.WriteHeader(status)
	s.render(w, "problem", soloPage{Title: heading, ID: id, Heading: heading, Detail: detail, Back: back})
}

func (s *server) unavailable(w http.ResponseWriter, err error) {
	s.Log.Error("inbox unavailable", "error", err.Error())
	s.problem(w, http.StatusServiceUnavailable, "unavailable", "Something went wrong", "The inbox could not load. Try again shortly.")
}

func (s *server) render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages[page].ExecuteTemplate(w, layouts[page], data); err != nil {
		s.Log.Error("render failed", "page", page, "error", err.Error())
	}
}

// layouts names the layout each page renders in.
var layouts = map[string]string{
	"inbox":           "shell",
	"request":         "shell",
	"policy":          "shell",
	"agents":          "shell",
	"grants":          "shell",
	"outcome":         "shell",
	"activity":        "shell",
	"linked-accounts": "shell",
	"not-member":      "solo",
	"signed-out":      "solo",
	"problem":         "solo",
}

func (s *server) parsePages() error {
	funcs := template.FuncMap{
		"icon":        icon,
		"initial":     initial,
		"avatarClass": avatarClass,
		"until":       func(t time.Time) string { return until(s.Clock.Now(), t) },
		"ago":         func(t time.Time) string { return ago(s.Clock.Now(), t) },
		"stateLabel":  stateLabel,
		"lifetime":    lifetime,
		"cardTitle":   cardTitle,
		"shapeLabel":  shapeLabel,
		"service":     approval.ServiceOf,
		"add1":        func(i int) int { return i + 1 },
		"backLabel":   backLabel,
	}
	s.pages = map[string]*template.Template{}
	for page := range layouts {
		t, err := template.New(page).Funcs(funcs).ParseFS(templateFS, "templates/shell.html", "templates/"+page+".html")
		if err != nil {
			return fmt.Errorf("inbox templates: %w", err)
		}
		s.pages[page] = t
	}
	return nil
}

// backLabel names the page a refusal links back to.
func backLabel(back string) string {
	switch {
	case strings.HasPrefix(back, "/agents"):
		return "Back to Agents"
	case strings.HasPrefix(back, "/grants"):
		return "Back to Grants"
	case strings.HasPrefix(back, "/linked-accounts"):
		return "Back to Linked accounts"
	case strings.HasPrefix(back, "/outcomes/"):
		return "Back to the Outcome"
	default:
		return "Back to the request"
	}
}

// until says how long until t, as "in 1 hour".
func until(now, t time.Time) string {
	d := t.Sub(now)
	if d <= 0 {
		return "expired"
	}
	return "in " + span(d)
}

// ago says how long since t, as "2 hours ago".
func ago(now, t time.Time) string {
	d := now.Sub(t)
	if d < time.Minute {
		return "just now"
	}
	return span(d) + " ago"
}

func span(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return plural(int(d/(24*time.Hour)), "day")
	case d >= time.Hour:
		return plural(int(d/time.Hour), "hour")
	case d >= time.Minute:
		return plural(int(d/time.Minute), "minute")
	default:
		return "a moment"
	}
}

// lifetime says exactly how long a Grant lasts, as "1 hour 30 minutes".
func lifetime(d time.Duration) string {
	var parts []string
	for _, u := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}, {time.Second, "second"}} {
		if n := int(d / u.size); n > 0 {
			parts = append(parts, plural(n, u.name))
			d -= time.Duration(n) * u.size
		}
	}
	return strings.Join(parts, " ")
}

// plural counts n of a unit, as "1 hour" or "3 hours".
func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// cardTitle names a decision panel card for people.
func cardTitle(c approval.Card) string {
	return map[approval.Card]string{
		approval.CardExact:         "Just this call",
		approval.CardNamedOnce:     "This action, once",
		approval.CardNamedReusable: "This action, repeatedly",
		approval.CardLease:         "A time-boxed lease",
	}[c]
}

// shapeLabel names an issued Grant's shape for people.
func shapeLabel(s approval.Shape) string {
	return map[approval.Shape]string{
		approval.ShapeExact: "just this call",
		approval.ShapeNamed: "this action",
		approval.ShapeLease: "a time-boxed lease",
	}[s]
}

// stateLabel names a request state for people.
func stateLabel(st approval.State) string {
	s := string(st)
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func initial(handle string) string {
	r, _ := utf8.DecodeRuneInString(handle)
	return strings.ToUpper(string(r))
}

// avatarClass picks one of the avatar gradients for a handle, the same one
// every time.
func avatarClass(handle string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(handle))
	return int(h.Sum32() % 5)
}

// icon returns an inline SVG icon (Lucide shapes, drawn with currentColor).
func icon(name string) template.HTML {
	paths, ok := icons[name]
	if !ok {
		return ""
	}
	return template.HTML(`<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` + paths + `</svg>`) //nolint:gosec // fixed markup from the icons table
}

var icons = map[string]string{
	"agents":   `<rect x="3" y="7" width="18" height="14" rx="4"/><path d="M12 7V3H8M8 13v2m8-2v2M1 13h2m18 0h2"/>`,
	"inbox":    `<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>`,
	"key":      `<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>`,
	"activity": `<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>`,
	"download": `<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>`,
	"link":     `<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>`,
	"shield":   `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`,
	"check":    `<path d="M20 6 9 17l-5-5"/>`,
	"x":        `<path d="M18 6 6 18"/><path d="m6 6 12 12"/>`,
	"back":     `<path d="m15 18-6-6 6-6"/>`,
	"clock":    `<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>`,
	"logout":   `<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>`,
}
