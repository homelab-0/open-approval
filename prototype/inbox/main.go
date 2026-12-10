// PROTOTYPE: throwaway. Lives only on the prototype/inbox branch, never on main.
//
// Question: what should the inbox and request page show a Reviewer, and how
// does a Reviewer pick a Grant shape within the bound Policy allows?
//
// Three structurally different variants on one route, switched with ?variant=A|B|C
// (floating bar at the bottom, or the arrow keys). ?as=alice|bob|sam switches the
// signed-in Person so you can see what each one is allowed to see and decide.
// All state is in memory and resets on restart.
//
// Run: go -C prototype/inbox run .   then open http://localhost:8099
package main

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

//go:embed templates/*.html
var tfs embed.FS

var start = time.Now()

// ---------- domain stubs ----------

type Person struct {
	Handle, Name string
	Admin        bool
}

type Runtime struct {
	ID, Name, Integration, Person string
	Enabled                       bool
}

type KV struct{ Label, Value string }

type Requirement struct {
	Label    string   // how Policy wrote it: "represented_user", "group:reviewers"
	Eligible []string // resolved handles
	MetBy    string
	Via      string
}

type Decision struct {
	By, Verdict, Via, Shape string
	At                      time.Time
}

type Shape struct {
	Preset   string // exact | named | lease
	Action   string // exact id or service.*
	Ceiling  string
	Reusable bool
	Life     time.Duration
}

func (s Shape) Sentence() string {
	life := dur(s.Life)
	switch s.Preset {
	case "exact":
		return fmt.Sprintf("this exact call, once, within %s", life)
	case "named":
		if s.Reusable {
			return fmt.Sprintf("%s with any input, as often as needed, for %s", s.Action, life)
		}
		return fmt.Sprintf("%s with any input, once, within %s", s.Action, life)
	default:
		return fmt.Sprintf("any %s action up to %s, for %s", s.Action, s.Ceiling, life)
	}
}

type Bound struct {
	MaxShape      string // exact < named < lease
	MaxCeiling    string
	AllowReusable bool
	MaxOneTime    time.Duration
	MaxReusable   time.Duration
	DefOneTime    time.Duration
	DefReusable   time.Duration
	ChannelOK     bool
}

type Grant struct {
	ID, ReqID, State string
	Shape            Shape
	Expires          time.Time
}

type Req struct {
	ID, Runtime, Rep             string
	Service, Action, Title, Desc string
	Conn, Account                string
	Verified                     bool
	Perm                         string
	Preview                      []KV
	Created, Expires             time.Time
	State, Reason                string
	Reqs                         []Requirement
	Suggested                    *Shape
	Bound                        Bound
	Grant                        *Grant
	Outcome, SettledBy           string
	PolicyVer                    int
	Decisions                    []Decision
	AskedAhead                   bool
	Digest                       string
}

var people = map[string]Person{
	"alice": {"alice", "Alice", false},
	"bob":   {"bob", "Bob", false},
	"sam":   {"sam", "Sam", true},
}

var runtimes = map[string]*Runtime{
	"alice-assistant": {"alice-assistant", "Alice's assistant", "tool-gateway", "alice", true},
	"bob-assistant":   {"bob-assistant", "Bob's assistant", "tool-gateway", "bob", true},
}

var reqs = map[string]*Req{}
var grants = map[string]*Grant{}
var activity []string

var levels = map[string]int{"read": 1, "write": 2, "destructive": 3}
var shapes = map[string]int{"exact": 1, "named": 2, "lease": 3}

func seed() {
	m := time.Minute
	h := time.Hour
	d := 24 * h
	crmBound := Bound{"named", "write", true, d, 7 * d, 15 * m, h, true}
	add := func(r *Req) { reqs[r.ID] = r }

	add(&Req{ID: "R-1042", Runtime: "alice-assistant", Rep: "alice", Service: "fakecrm", Action: "fakecrm.contacts.update",
		Title: "Update a contact", Desc: "Changes fields on one contact record.",
		Conn: "Work CRM", Account: "alice@example.test", Verified: true, Perm: "write",
		Preview: []KV{{"Contact", "Dana Ruiz"}, {"Field", "phone"}},
		Created: start.Add(-8 * m), Expires: start.Add(52 * m), State: "pending",
		Reqs:      []Requirement{{Label: "represented_user", Eligible: []string{"alice"}}},
		Suggested: &Shape{"lease", "fakecrm.*", "write", true, h},
		Bound:     crmBound, PolicyVer: 7, Digest: "sha256:9f2c…a41e"})

	add(&Req{ID: "R-1043", Runtime: "bob-assistant", Rep: "bob", Service: "mail", Action: "mail.messages.delete",
		Title: "Delete messages", Desc: "Permanently deletes the selected messages.",
		Conn: "Bob's mail", Account: "bob@example.test", Verified: false, Perm: "destructive",
		Preview: []KV{{"Messages", "14"}, {"Folder", "Archive/2019"}},
		Created: start.Add(-6 * m), Expires: start.Add(54 * m), State: "pending",
		Reqs: []Requirement{
			{Label: "represented_user", Eligible: []string{"bob"}, MetBy: "bob", Via: "Discord"},
			{Label: "group:reviewers", Eligible: []string{"sam"}},
		},
		Decisions: []Decision{{"bob", "approve", "Discord (DM, linked account bob_discord)", "", start.Add(-3 * m)}},
		Bound:     Bound{"exact", "destructive", false, h, 0, 15 * m, 0, true}, PolicyVer: 7, Digest: "sha256:03bd…77c0"})

	add(&Req{ID: "R-1039", Runtime: "alice-assistant", Rep: "alice", Service: "calendar", Action: "calendar.events.list",
		Title: "List calendar events", Desc: "Reads events in a date range.",
		Conn: "Family calendar", Account: "alice@example.test", Verified: true, Perm: "read",
		Created: start.Add(-40 * m), Expires: start.Add(20 * m), State: "pending", AskedAhead: true,
		Reqs:      []Requirement{{Label: "represented_user", Eligible: []string{"alice"}}},
		Suggested: &Shape{"lease", "calendar.*", "read", true, 7 * d},
		Bound:     Bound{"lease", "read", true, d, 7 * d, 15 * m, h, true}, PolicyVer: 7, Digest: "sha256:51aa…0e19"})

	add(&Req{ID: "R-1044", Runtime: "alice-assistant", Rep: "alice", Service: "fakecrm", Action: "fakecrm.deals.delete",
		Title: "Delete a deal", Desc: "Removes a deal and its history.",
		Conn: "Work CRM", Account: "alice@example.test", Verified: true, Perm: "destructive",
		Preview: []KV{{"Deal", "Q3 renewal (Ruiz)"}},
		Created: start.Add(-2 * m), Expires: start.Add(58 * m), State: "pending",
		Reqs:  []Requirement{{Label: "represented_user", Eligible: []string{"alice"}}, {Label: "group:reviewers", Eligible: []string{"sam"}}},
		Bound: Bound{"exact", "destructive", false, h, 0, 15 * m, 0, false}, PolicyVer: 7, Digest: "sha256:c7e0…19b2"})

	g1 := &Grant{"G-77", "R-1020", "active", Shape{"lease", "calendar.*", "read", true, 7 * d}, start.Add(5 * d)}
	g2 := &Grant{"G-81", "R-1031", "consumed", Shape{"exact", "fakecrm.deals.create", "write", false, 15 * m}, start.Add(-20 * m)}
	grants[g1.ID], grants[g2.ID] = g1, g2

	add(&Req{ID: "R-1031", Runtime: "alice-assistant", Rep: "alice", Service: "fakecrm", Action: "fakecrm.deals.create",
		Title: "Create a deal", Conn: "Work CRM", Account: "alice@example.test", Verified: true, Perm: "write",
		Preview: []KV{{"Deal", "Q4 upsell (Ruiz)"}},
		Created: start.Add(-50 * m), Expires: start.Add(10 * m), State: "approved", Outcome: "unknown",
		Reqs:      []Requirement{{Label: "represented_user", Eligible: []string{"alice"}, MetBy: "alice", Via: "inbox"}},
		Decisions: []Decision{{"alice", "approve", "inbox", g2.Shape.Sentence(), start.Add(-45 * m)}},
		Grant:     g2, Bound: crmBound, PolicyVer: 7, Digest: "sha256:8810…d3f4"})
	add(&Req{ID: "R-1020", Runtime: "alice-assistant", Rep: "alice", Service: "calendar", Action: "calendar.events.list",
		Title: "List calendar events", Conn: "Family calendar", Account: "alice@example.test", Verified: true, Perm: "read",
		Created: start.Add(-2*d - h), Expires: start.Add(-2 * d), State: "approved",
		Reqs:      []Requirement{{Label: "represented_user", Eligible: []string{"alice"}, MetBy: "alice", Via: "inbox"}},
		Decisions: []Decision{{"alice", "approve", "inbox", g1.Shape.Sentence(), start.Add(-2*d - 50*m)}},
		Grant:     g1, Bound: Bound{"lease", "read", true, d, 7 * d, 15 * m, h, true}, PolicyVer: 6})
	add(&Req{ID: "R-1028", Runtime: "bob-assistant", Rep: "bob", Service: "mail", Action: "mail.filters.create",
		Title: "Create a mail filter", Conn: "Bob's mail", Account: "bob@example.test", Perm: "write",
		Created: start.Add(-5 * h), Expires: start.Add(-4 * h), State: "denied",
		Reqs:      []Requirement{{Label: "represented_user", Eligible: []string{"bob"}, MetBy: "bob", Via: "inbox"}},
		Decisions: []Decision{{"bob", "deny", "inbox", "", start.Add(-4*h - 30*m)}}, PolicyVer: 7})
	add(&Req{ID: "R-1025", Runtime: "alice-assistant", Rep: "alice", Service: "fakecrm", Action: "fakecrm.contacts.merge",
		Title: "Merge contacts", Conn: "Work CRM", Account: "alice@example.test", Verified: true, Perm: "destructive",
		Created: start.Add(-26 * h), Expires: start.Add(-25 * h), State: "expired",
		Reqs: []Requirement{{Label: "group:reviewers", Eligible: []string{"sam"}}}, PolicyVer: 6})

	activity = []string{
		"3 min ago · Bob approved “Delete messages” (R-1043) from Discord (DM, linked account bob_discord)",
		"45 min ago · Alice approved “Create a deal” (R-1031) in the inbox; the result is unknown",
		"4 h ago · Bob denied “Create a mail filter” (R-1028) in the inbox",
	}
}

// ---------- rules the prototype needs ----------

func eligible(v string, r *Req, rq Requirement) bool {
	for _, h := range rq.Eligible {
		if h == v {
			return true
		}
	}
	return false
}

func canDecide(v string, r *Req) bool {
	if r.State != "pending" {
		return false
	}
	for _, d := range r.Decisions {
		if d.By == v {
			return false
		}
	}
	for _, rq := range r.Reqs {
		if rq.MetBy == "" && eligible(v, r, rq) {
			return true
		}
	}
	return false
}

func visible(v string, r *Req) bool {
	if r.Rep == v || people[v].Admin {
		return true
	}
	for _, rq := range r.Reqs {
		if eligible(v, r, rq) {
			return true
		}
	}
	return false
}

func unmet(r *Req) int {
	n := 0
	for _, rq := range r.Reqs {
		if rq.MetBy == "" {
			n++
		}
	}
	return n
}

// lastApproval: this Reviewer's approval would complete the request, so they pick the shape.
func lastApproval(v string, r *Req) bool { return canDecide(v, r) && unmet(r) == 1 }

type Option struct {
	Key      string
	Shape    Shape
	Allowed  bool
	Why      string
	Default  bool
	Suggest  bool
	Lifes    []time.Duration
	Ceilings []string
}

func lifes(max time.Duration) []time.Duration {
	var out []time.Duration
	for _, d := range []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour, 72 * time.Hour, 7 * 24 * time.Hour} {
		if d <= max {
			out = append(out, d)
		}
	}
	return out
}

func ceilings(from, max string) []string {
	var out []string
	for _, l := range []string{"read", "write", "destructive"} {
		if levels[l] >= levels[from] && levels[l] <= levels[max] {
			out = append(out, l)
		}
	}
	return out
}

func options(r *Req) []Option {
	b := r.Bound
	mk := func(key string, s Shape) Option {
		o := Option{Key: key, Shape: s, Allowed: true}
		if shapes[s.Preset] > shapes[b.MaxShape] {
			o.Allowed, o.Why = false, "Policy allows at most "+b.MaxShape
		}
		if s.Reusable && !b.AllowReusable {
			o.Allowed, o.Why = false, "Policy allows only one-time Grants here"
		}
		if s.Reusable {
			o.Lifes = lifes(b.MaxReusable)
		} else {
			o.Lifes = lifes(b.MaxOneTime)
		}
		o.Ceilings = ceilings(r.Perm, b.MaxCeiling)
		if r.Suggested != nil && r.Suggested.Preset == s.Preset && r.Suggested.Reusable == s.Reusable {
			o.Suggest = true
			o.Shape = *r.Suggested
		}
		return o
	}
	ot, ru := b.DefOneTime, b.DefReusable
	if ru == 0 {
		ru = time.Hour
	}
	opts := []Option{
		mk("exact", Shape{"exact", r.Action, r.Perm, false, ot}),
		mk("named-once", Shape{"named", r.Action, r.Perm, false, ot}),
		mk("named-reusable", Shape{"named", r.Action, r.Perm, true, ru}),
		mk("lease", Shape{"lease", r.Service + ".*", r.Perm, true, ru}),
	}
	opts[0].Default = true
	return opts
}

// ---------- pages ----------

type Page struct {
	V, As    string
	Viewer   Person
	Variants []string
	Names    map[string]string
	Flash    string
	Body     template.HTML

	NeedsMe, Waiting, Unsettled, Recent []*Req
	Grants                              []*Grant
	R                                   *Req
	Opts                                []Option
	CanDecide, Last                     bool
	Runtimes                            []*Runtime
	Activity                            []string
	Pos, Total                          int
	NextID, PrevID                      string
	cur                                 string
}

var variantNames = map[string]string{
	"A": "Table + detail page",
	"B": "Split pane",
	"C": "Focus card",
}

func (p *Page) Link(path string) string {
	u, _ := url.Parse(path)
	q := u.Query()
	q.Set("variant", p.V)
	q.Set("as", p.As)
	u.RawQuery = q.Encode()
	return u.String()
}

func (p *Page) SwitchVariant(v string) string {
	o := *p
	o.V = v
	return o.Link(p.cur)
}

func (p *Page) SwitchAs(a string) string {
	o := *p
	o.As = a
	return o.Link(p.cur)
}

func (p *Page) ReqLink(id string) string {
	if p.V == "B" {
		return p.Link("/?id=" + id)
	}
	return p.Link("/r/" + id)
}

func (p *Page) Name(h string) string {
	if h == "" {
		return "nobody"
	}
	if pp, ok := people[h]; ok {
		if h == p.As {
			return pp.Name + " (you)"
		}
		return pp.Name
	}
	return h
}

func (p *Page) RuntimeName(id string) string { return runtimes[id].Name }

// HasMore: some allowed shape besides the default and the suggestion exists.
func (p *Page) HasMore() bool {
	for _, o := range p.Opts {
		if o.Allowed && !o.Default && !o.Suggest {
			return true
		}
	}
	return false
}

// Who turns a Review Requirement into words a Reviewer understands.
func (p *Page) Who(r *Req, rq Requirement) string {
	if rq.Label == "represented_user" {
		return p.Name(r.Rep)
	}
	if strings.HasPrefix(rq.Label, "group:") {
		return "someone in " + strings.TrimPrefix(rq.Label, "group:")
	}
	return p.Name(rq.Label)
}

func (p *Page) IsMe(h string) bool { return h == p.As }

func (p *Page) CanDecideR(r *Req) bool { return canDecide(p.As, r) }

// Nav reports whether the sidebar item for path is the current page.
func (p *Page) Nav(path string) bool {
	cur := strings.SplitN(p.cur, "?", 2)[0]
	if path == "/" {
		return cur == "/" || strings.HasPrefix(cur, "/r/")
	}
	return strings.HasPrefix(cur, path)
}

// ---------- look: icons, avatars, logos ----------

var icons = map[string]string{
	"inbox":    `<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>`,
	"key":      `<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>`,
	"activity": `<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>`,
	"link":     `<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>`,
	"shield":   `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`,
	"sparkle":  `<path d="M12 3l1.9 5.8L20 10.7l-6.1 1.9L12 18.5l-1.9-5.9L4 10.7l6.1-1.9z"/>`,
	"check":    `<path d="M20 6 9 17l-5-5"/>`,
	"x":        `<path d="M18 6 6 18"/><path d="m6 6 12 12"/>`,
	"clock":    `<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>`,
	"bot":      `<rect x="3" y="11" width="18" height="10" rx="2"/><circle cx="12" cy="5" r="2"/><path d="M12 7v4"/><path d="M8 16h.01M16 16h.01"/>`,
	"user":     `<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>`,
	"plug":     `<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>`,
	"alert":    `<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>`,
	"chev":     `<path d="m9 18 6-6-6-6"/>`,
	"back":     `<path d="m15 18-6-6 6-6"/>`,
	"search":   `<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>`,
	"chat":     `<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>`,
	"hash":     `<path d="M4 9h16M4 15h16M10 3 8 21M16 3l-2 18"/>`,
	"power":    `<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>`,
	"eye":      `<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>`,
	"file":     `<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>`,
	"help":     `<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><path d="M12 17h.01"/>`,
}

func icon(name string) template.HTML {
	return template.HTML(`<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` + icons[name] + `</svg>`)
}

var gradSeq int

// mark renders one of the three logo concepts. Each call gets its own gradient id.
func mark(kind string, size int) template.HTML {
	gradSeq++
	id := fmt.Sprintf("g%d", gradSeq)
	grad := fmt.Sprintf(`<defs><linearGradient id="%s" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6366F1"/><stop offset="1" stop-color="#A855F7"/></linearGradient></defs>`, id)
	var body string
	switch kind {
	case "b": // shield check
		body = fmt.Sprintf(`<path d="M16 2.5 26.5 6.5v8.3c0 6.6-4.4 11.6-10.5 14.7C9.9 26.4 5.5 21.4 5.5 14.8V6.5Z" fill="url(#%s)"/><path d="M11.3 16.2 14.7 19.5 21 12.6" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>`, id)
	case "c": // toggle switched on
		body = fmt.Sprintf(`<rect x="2" y="8" width="28" height="16" rx="8" fill="url(#%s)"/><circle cx="22" cy="16" r="6" fill="#fff"/><path d="M19.4 16.1 21.3 18 24.6 14.4" fill="none" stroke="#6366F1" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>`, id)
	default: // open loop: a ring left open, with the check leaving through the gap
		body = fmt.Sprintf(`<rect width="32" height="32" rx="8" fill="url(#%s)"/><path d="M24.69 13.67A9 9 0 1 1 17.56 7.14" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round"/><path d="M11.2 16.4 14.7 19.9 24.6 8.2" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>`, id)
	}
	return template.HTML(fmt.Sprintf(`<svg class="mark" width="%d" height="%d" viewBox="0 0 32 32" role="img" aria-label="open-approval">%s%s</svg>`, size, size, grad, body))
}

func initial(h string) string {
	if p, ok := people[h]; ok {
		return p.Name[:1]
	}
	return strings.ToUpper(h[:1])
}

func newPage(r *http.Request) *Page {
	v := r.URL.Query().Get("variant")
	if _, ok := variantNames[v]; !ok {
		v = "A"
	}
	as := r.URL.Query().Get("as")
	if _, ok := people[as]; !ok {
		as = "alice"
	}
	p := &Page{V: v, As: as, Viewer: people[as], Variants: []string{"A", "B", "C"}, Names: variantNames,
		Flash: r.URL.Query().Get("flash")}
	p.cur = r.URL.Path
	if id := r.URL.Query().Get("id"); id != "" {
		p.cur += "?id=" + id
	}
	return p
}

func (p *Page) fill() {
	var all []*Req
	for _, r := range reqs {
		if visible(p.As, r) {
			all = append(all, r)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Created.After(all[j].Created) })
	for _, r := range all {
		switch {
		case r.State == "pending" && canDecide(p.As, r):
			p.NeedsMe = append(p.NeedsMe, r)
		case r.State == "pending":
			p.Waiting = append(p.Waiting, r)
		case r.Outcome == "unknown":
			p.Unsettled = append(p.Unsettled, r)
		default:
			p.Recent = append(p.Recent, r)
		}
	}
	for _, r := range all {
		if r.Grant != nil && r.Grant.State == "active" {
			p.Grants = append(p.Grants, r.Grant)
		}
	}
	for _, rt := range runtimes {
		if rt.Person == p.As || p.Viewer.Admin {
			p.Runtimes = append(p.Runtimes, rt)
		}
	}
	sort.Slice(p.Runtimes, func(i, j int) bool { return p.Runtimes[i].ID < p.Runtimes[j].ID })
	p.Activity = activity
}

func (p *Page) open(id string) {
	r := reqs[id]
	if r == nil || !visible(p.As, r) {
		return
	}
	p.R = r
	p.Opts = options(r)
	p.CanDecide = canDecide(p.As, r)
	p.Last = lastApproval(p.As, r)
	for i, x := range p.NeedsMe {
		if x.ID == id {
			p.Pos, p.Total = i+1, len(p.NeedsMe)
			if i+1 < len(p.NeedsMe) {
				p.NextID = p.NeedsMe[i+1].ID
			}
			if i > 0 {
				p.PrevID = p.NeedsMe[i-1].ID
			}
		}
	}
}

// ---------- templates ----------

func dur(d time.Duration) string {
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		n := int(d / (24 * time.Hour))
		if n == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", n)
	case d >= time.Hour:
		n := int(d / time.Hour)
		if n == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", n)
	default:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	}
}

func rel(t time.Time) string {
	d := time.Until(t)
	if d >= 0 {
		return "in " + dur(d.Round(time.Minute))
	}
	return dur((-d).Round(time.Minute)) + " ago"
}

var tpl *template.Template

func render(w http.ResponseWriter, name string, p *Page) {
	var b bytes.Buffer
	if err := tpl.ExecuteTemplate(&b, name, p); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	p.Body = template.HTML(b.String())
	if err := tpl.ExecuteTemplate(w, "layout", p); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func redirect(w http.ResponseWriter, r *http.Request, path, flash string) {
	p := newPage(r)
	l := p.Link(path)
	if flash != "" {
		l += "&flash=" + url.QueryEscape(flash)
	}
	http.Redirect(w, r, l, http.StatusSeeOther)
}

// ---------- handlers ----------

func main() {
	seed()
	tpl = template.Must(template.New("").Funcs(template.FuncMap{
		"rel": rel, "dur": dur, "upper": strings.ToUpper,
		"lower":   strings.ToLower,
		"list":    func(s ...string) []string { return s },
		"dict":    func(a ...any) []any { return a },
		"sub":     func(a, b int) int { return a - b },
		"icon":    icon,
		"unmetN":  unmet,
		"add":     func(a, b int) int { return a + b },
		"mark":    mark,
		"initial": initial,
	}).ParseFS(tfs, "templates/*.html"))

	http.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		p := newPage(r)
		p.fill()
		id := r.URL.Query().Get("id")
		if p.V == "B" {
			if id == "" && len(p.NeedsMe) > 0 {
				id = p.NeedsMe[0].ID
			}
			p.open(id)
		}
		if p.V == "C" && len(p.NeedsMe) > 0 {
			p.open(p.NeedsMe[0].ID)
		}
		render(w, p.V+"-inbox", p)
	})
	http.HandleFunc("GET /r/{id}", func(w http.ResponseWriter, r *http.Request) {
		p := newPage(r)
		if p.V == "B" {
			http.Redirect(w, r, p.Link("/?id="+r.PathValue("id")), http.StatusSeeOther)
			return
		}
		p.fill()
		p.open(r.PathValue("id"))
		if p.R == nil {
			http.NotFound(w, r)
			return
		}
		render(w, p.V+"-request", p)
	})
	http.HandleFunc("POST /r/{id}/decide", decide)
	http.HandleFunc("POST /r/{id}/settle", func(w http.ResponseWriter, r *http.Request) {
		p := newPage(r)
		q := reqs[r.PathValue("id")]
		q.Outcome, q.SettledBy = r.FormValue("outcome"), p.As
		activity = append([]string{fmt.Sprintf("just now · %s marked “%s” (%s) %s", p.Viewer.Name, q.Title, q.ID, q.Outcome)}, activity...)
		redirect(w, r, "/", "Marked "+q.Outcome+". A retry of the identical call is unblocked.")
	})
	http.HandleFunc("POST /g/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		g := grants[r.PathValue("id")]
		g.State = "revoked"
		redirect(w, r, r.FormValue("back"), "Grant "+g.ID+" revoked. It stops working at the next Authorization.")
	})
	http.HandleFunc("POST /runtime/{id}/kill", func(w http.ResponseWriter, r *http.Request) {
		rt := runtimes[r.PathValue("id")]
		n := 0
		for _, g := range grants {
			if g.State == "active" && reqs[g.ReqID].Runtime == rt.ID {
				g.State, n = "revoked", n+1
			}
		}
		redirect(w, r, r.FormValue("back"), fmt.Sprintf("Kill switch: revoked %d active Grants of %s.", n, rt.Name))
	})
	http.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		p := newPage(r)
		p.fill()
		render(w, "account", p)
	})
	http.HandleFunc("POST /account/{op}", func(w http.ResponseWriter, r *http.Request) {
		msg := map[string]string{
			"link":          "Prototype: this would send you to Discord to sign in (requires an inbox login within the last 15 minutes).",
			"unlink":        "Discord unlinked. Presses from that account are refused from now on.",
			"unlink-revoke": "Discord unlinked and 0 Grants decided from it revoked.",
		}[r.PathValue("op")]
		redirect(w, r, "/account", msg)
	})
	for _, pg := range []string{"grants", "activity", "brand"} {
		pg := pg
		http.HandleFunc("GET /"+pg, func(w http.ResponseWriter, r *http.Request) {
			p := newPage(r)
			p.fill()
			render(w, pg, p)
		})
	}
	http.HandleFunc("GET /logo/{k}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		k := strings.TrimSuffix(r.PathValue("k"), ".svg")
		svg := string(mark(k, 64))
		fmt.Fprint(w, strings.Replace(svg, `<svg `, `<svg xmlns="http://www.w3.org/2000/svg" `, 1))
	})
	http.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		p := newPage(r)
		p.fill()
		render(w, "admin", p)
	})

	log.Println("PROTOTYPE inbox on http://localhost:8099  (?variant=A|B|C, ?as=alice|bob|sam)")
	log.Fatal(http.ListenAndServe("localhost:8099", nil))
}

func decide(w http.ResponseWriter, r *http.Request) {
	p := newPage(r)
	q := reqs[r.PathValue("id")]
	if q == nil || !canDecide(p.As, q) {
		redirect(w, r, "/", "You can't decide that request (any more).")
		return
	}
	verdict := r.FormValue("verdict")
	if verdict == "deny" {
		q.State = "denied"
		q.Decisions = append(q.Decisions, Decision{p.As, "deny", "inbox", "", time.Now()})
		redirect(w, r, "/", fmt.Sprintf("Denied “%s”. The assistant is told not to retry before the request would have expired.", q.Title))
		return
	}
	for i := range q.Reqs {
		if q.Reqs[i].MetBy == "" && eligible(p.As, q, q.Reqs[i]) {
			q.Reqs[i].MetBy, q.Reqs[i].Via = p.As, "inbox"
			break
		}
	}
	if unmet(q) > 0 {
		q.Decisions = append(q.Decisions, Decision{p.As, "approve", "inbox", "", time.Now()})
		redirect(w, r, "/", fmt.Sprintf("Approved. “%s” still needs %d more approval(s).", q.Title, unmet(q)))
		return
	}
	var s Shape
	key := r.FormValue("shape")
	for _, o := range options(q) {
		if o.Key == key && o.Allowed {
			s = o.Shape
		}
	}
	if s.Preset == "" {
		s = options(q)[0].Shape
	}
	l := r.FormValue("life_" + key)
	if l == "" {
		l = r.FormValue("life_any")
	}
	if d, err := time.ParseDuration(l); err == nil {
		s.Life = d
	}
	max := q.Bound.MaxOneTime
	if s.Reusable {
		max = q.Bound.MaxReusable
	}
	clamped := ""
	if s.Life > max {
		s.Life, clamped = max, " (shortened to the Policy maximum)"
	}
	if c := r.FormValue("ceiling_" + key); c != "" && s.Preset == "lease" {
		s.Ceiling = c
	}
	g := &Grant{fmt.Sprintf("G-%d", 90+len(grants)), q.ID, "active", s, time.Now().Add(s.Life)}
	grants[g.ID] = g
	q.Grant, q.State = g, "approved"
	q.Decisions = append(q.Decisions, Decision{p.As, "approve", "inbox", s.Sentence(), time.Now()})
	redirect(w, r, "/", fmt.Sprintf("Approved “%s”: %s%s.", q.Title, s.Sentence(), clamped))
}
