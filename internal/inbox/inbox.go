// Package inbox is the web app where People sign in through the
// deployment's OIDC issuer and see the Approval Requests they may see. It
// uses no JavaScript: every action is a POST form, and every POST is checked
// by net/http's cross-origin protection.
package inbox

import (
	"embed"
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

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/policy"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Deps are what the inbox needs.
type Deps struct {
	Policies  *policy.Set
	Service   *approval.Service
	Pool      *pgxpool.Pool
	Clock     clock.Clock
	PublicURL *url.URL
	OIDC      config.OIDC
	Sessions  config.Sessions
	Log       *slog.Logger
}

type server struct {
	policies  *policy.Set
	service   *approval.Service
	pool      *pgxpool.Pool
	clock     clock.Clock
	publicURL *url.URL
	sessions  config.Sessions
	identity  *identity
	log       *slog.Logger
	pages     map[string]*template.Template
	csp       string
}

// NewHandler returns the inbox.
func NewHandler(d Deps) (http.Handler, error) {
	s := &server{
		policies: d.Policies, service: d.Service, pool: d.Pool, clock: d.Clock,
		publicURL: d.PublicURL, sessions: d.Sessions, log: d.Log,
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
	s.csp = fmt.Sprintf("default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; "+
		"form-action 'self' %s://%s; frame-ancestors 'none'; base-uri 'none'", issuer.Scheme, issuer.Host)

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
	Handle, Tenant string
	Admin          bool
}

// soloPage is a page outside the shell.
type soloPage struct {
	Title, ID, Heading, Detail string
	Issuer, Subject            string
}

func (s *server) inboxPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	in, err := s.service.Inbox(r.Context(), v.tenant, v.person.Handle)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	s.render(w, "inbox", shellPage{
		Title: "Inbox", Nav: "inbox", Viewer: s.viewerView(v),
		NeedsCount: len(in.NeedsYou), Inbox: in,
	})
}

func (s *server) viewerView(v *viewer) viewerView {
	return viewerView{Handle: v.person.Handle, Tenant: v.tenant.Slug, Admin: v.tenant.IsAdmin(v.person.Handle)}
}

func (s *server) problem(w http.ResponseWriter, status int, id, heading, detail string) {
	w.WriteHeader(status)
	s.render(w, "problem", soloPage{Title: heading, ID: id, Heading: heading, Detail: detail})
}

func (s *server) unavailable(w http.ResponseWriter, err error) {
	s.log.Error("inbox unavailable", "error", err.Error())
	s.problem(w, http.StatusServiceUnavailable, "unavailable", "Something went wrong", "The inbox could not load. Try again shortly.")
}

func (s *server) render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages[page].ExecuteTemplate(w, layouts[page], data); err != nil {
		s.log.Error("render failed", "page", page, "error", err.Error())
	}
}

// layouts names the layout each page renders in.
var layouts = map[string]string{
	"inbox":      "shell",
	"not-member": "solo",
	"signed-out": "solo",
	"problem":    "solo",
}

func (s *server) parsePages() error {
	funcs := template.FuncMap{
		"icon":        icon,
		"initial":     initial,
		"avatarClass": avatarClass,
		"until":       func(t time.Time) string { return until(s.clock.Now(), t) },
		"ago":         func(t time.Time) string { return ago(s.clock.Now(), t) },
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
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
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
	"inbox":    `<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>`,
	"key":      `<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>`,
	"activity": `<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>`,
	"link":     `<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>`,
	"shield":   `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`,
	"check":    `<path d="M20 6 9 17l-5-5"/>`,
	"logout":   `<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>`,
}
