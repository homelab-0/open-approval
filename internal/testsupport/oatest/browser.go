package oatest

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/html"
)

// Browser is a person's web browser: it keeps cookies, follows redirects,
// and submits forms with the page's Origin, as a real browser would. Pages on
// PublicURL are served by the instance's inbox listener.
type Browser struct {
	t      testing.TB
	inst   *Instance
	client *http.Client

	mu      sync.Mutex
	cookies []*http.Cookie // every cookie the inbox has set
	visited []string       // every URL requested, redirects included
}

// Browser returns a new browser with no cookies, failing t on errors.
func (i *Instance) Browser(t testing.TB) *Browser {
	b := NewBrowser(t)
	b.inst = i
	return b
}

// NewBrowser returns a new browser with no cookies for an open-approval
// reached over the network, such as the Compose stack, failing t on errors.
// Give it absolute URLs: a path is resolved against PublicURL.
func NewBrowser(t testing.TB) *Browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &Browser{t: t}
	b.client = &http.Client{Jar: jar, Transport: (*publicURLTransport)(b)}
	return b
}

// On returns the same browser, cookies included, pointed at another instance
// (for example after a Restart).
func (b *Browser) On(i *Instance) *Browser {
	nb := &Browser{t: b.t, inst: i, client: &http.Client{Jar: b.client.Jar}}
	nb.client.Transport = (*publicURLTransport)(nb)
	return nb
}

// publicURLTransport sends requests for PublicURL to the inbox listener,
// keeping the public Host header, and records the cookies the inbox sets.
type publicURLTransport Browser

func (p *publicURLTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	p.visited = append(p.visited, r.URL.String())
	p.mu.Unlock()
	public, _ := url.Parse(PublicURL)
	if p.inst == nil || r.URL.Host != public.Host {
		return http.DefaultTransport.RoundTrip(r)
	}
	inbox, _ := url.Parse(p.inst.InboxURL)
	sent := r.Clone(r.Context())
	sent.Host = public.Host
	sent.URL.Scheme, sent.URL.Host = inbox.Scheme, inbox.Host
	res, err := http.DefaultTransport.RoundTrip(sent)
	if err == nil {
		res.Request = r // the browser saw the public URL
		p.mu.Lock()
		p.cookies = append(p.cookies, res.Cookies()...)
		p.mu.Unlock()
	}
	return res, err
}

// SetCookies returns every cookie the inbox has set in this browser.
func (b *Browser) SetCookies() []*http.Cookie {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]*http.Cookie(nil), b.cookies...)
}

// Cookie returns the last value the inbox set for the named cookie, as
// someone who copied it from the browser would have it.
func (b *Browser) Cookie(name string) *http.Cookie {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.cookies) - 1; i >= 0; i-- {
		if c := b.cookies[i]; c.Name == name && c.Value != "" {
			return c
		}
	}
	return nil
}

// BrowserWithCookie returns a new browser holding one copied cookie.
func (i *Instance) BrowserWithCookie(t testing.TB, c *http.Cookie) *Browser {
	b := i.Browser(t)
	public, _ := url.Parse(PublicURL)
	b.client.Jar.SetCookies(public, []*http.Cookie{{Name: c.Name, Value: c.Value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}})
	return b
}

// Visited returns every URL the browser has requested, redirects included.
func (b *Browser) Visited() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.visited...)
}

// Get opens a path on the inbox, or an absolute URL.
func (b *Browser) Get(path string) *Page {
	b.t.Helper()
	return b.do(http.MethodGet, resolve(path), nil, "")
}

// SignIn starts the login flow and signs in at the issuer as subject. It
// returns the page the flow ends on.
func (b *Browser) SignIn(subject string) *Page {
	b.t.Helper()
	return b.SignInFrom("/login", subject)
}

// SignInFrom opens path, expects to land on the issuer's login form, and
// signs in there as subject.
func (b *Browser) SignInFrom(path, subject string) *Page {
	b.t.Helper()
	login := b.Get(path)
	form := login.Form("login")
	if form == nil {
		b.t.Fatalf("oatest: %s did not lead to the issuer's login form (%d at %s):\n%s", path, login.Status, login.URL, login.Body)
	}
	return form.Set("subject", subject).Submit()
}

// StartSignIn signs in at the issuer as subject but stops before returning
// to the inbox. It returns the callback URL the issuer sent the browser to.
func (b *Browser) StartSignIn(subject string) string {
	b.t.Helper()
	login := b.Get("/login")
	form := login.Form("login")
	if form == nil {
		b.t.Fatalf("oatest: /login did not lead to the issuer's login form (%d at %s):\n%s", login.Status, login.URL, login.Body)
	}
	action, err := login.URL.Parse(attr(form.node, "action"))
	if err != nil {
		b.t.Fatal(err)
	}
	stop := *b.client
	stop.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Path == "/auth/callback" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	page := b.doWith(&stop, http.MethodPost, action.String(), form.Set("subject", subject).values, login.Origin())
	callback, err := page.URL.Parse(page.Header.Get("Location"))
	if err != nil || callback.Path != "/auth/callback" {
		b.t.Fatalf("oatest: the issuer did not send the browser back (%d at %s)", page.Status, page.URL)
	}
	return callback.String()
}

// PostForm submits a form the way a browser would, from a page at origin.
func (b *Browser) PostForm(target string, values url.Values, origin string) *Page {
	b.t.Helper()
	return b.do(http.MethodPost, resolve(target), values, origin)
}

func (b *Browser) do(method, target string, form url.Values, origin string) *Page {
	b.t.Helper()
	return b.doWith(b.client, method, target, form, origin)
}

func (b *Browser) doWith(client *http.Client, method, target string, form url.Values, origin string) *Page {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	res, err := client.Do(req)
	if err != nil {
		b.t.Fatalf("oatest: %s %s: %v", method, target, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	p := &Page{b: b, Status: res.StatusCode, URL: res.Request.URL, Header: res.Header, Body: string(raw)}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		if p.doc, err = html.Parse(strings.NewReader(p.Body)); err != nil {
			b.t.Fatalf("oatest: parse %s: %v", p.URL, err)
		}
	}
	return p
}

func resolve(path string) string {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	return PublicURL + path
}

// Page is a loaded page.
type Page struct {
	b      *Browser
	Status int
	URL    *url.URL // where the browser ended up, after redirects
	Header http.Header
	Body   string
	doc    *html.Node
}

// Origin is the page's origin, as a browser would send it.
func (p *Page) Origin() string { return p.URL.Scheme + "://" + p.URL.Host }

// ByID returns the element with the id, or nil.
func (p *Page) ByID(id string) *html.Node {
	return find(p.doc, func(n *html.Node) bool { return attr(n, "id") == id })
}

// Has reports whether the page has an element with the id.
func (p *Page) Has(id string) bool { return p.ByID(id) != nil }

// Text returns the whitespace-normalized text of the element with the id, or
// "" when there is none.
func (p *Page) Text(id string) string {
	n := p.ByID(id)
	if n == nil {
		return ""
	}
	return Text(n)
}

// All returns every element matching the predicate, in document order.
func (p *Page) All(match func(*html.Node) bool) []*html.Node {
	var out []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n == nil {
			return
		}
		if n.Type == html.ElementNode && match(n) {
			out = append(out, n)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(p.doc)
	return out
}

// RowIDs returns the ids of the rows in the table with the id.
func (p *Page) RowIDs(tableID string) []string {
	var ids []string
	for _, tr := range (&Page{doc: p.ByID(tableID)}).All(func(n *html.Node) bool { return n.Data == "tr" && attr(n, "id") != "" }) {
		ids = append(ids, attr(tr, "id"))
	}
	return ids
}

// HasAttr reports whether the element with the id has the attribute.
func (p *Page) HasAttr(id, key string) bool {
	n := p.ByID(id)
	return n != nil && hasAttr(n, key)
}

// Attr returns the attribute of the element with the id, or "" when there
// is no such element or attribute.
func (p *Page) Attr(id, key string) string {
	n := p.ByID(id)
	if n == nil {
		return ""
	}
	return attr(n, key)
}

// Options lists the values of the select with the id, and the value a
// browser would submit: the selected option's, or else the first's. ok is
// false when there is no such select.
func (p *Page) Options(id string) (values []string, selected string, ok bool) {
	n := p.ByID(id)
	if n == nil || n.Data != "select" {
		return nil, "", false
	}
	return selectValues(n)
}

func selectValues(sel *html.Node) (values []string, selected string, ok bool) {
	for _, o := range (&Page{doc: sel}).All(func(n *html.Node) bool { return n.Data == "option" }) {
		values = append(values, attr(o, "value"))
		if hasAttr(o, "selected") {
			selected = attr(o, "value")
		}
	}
	if selected == "" && len(values) > 0 {
		selected = values[0]
	}
	return values, selected, true
}

// Form returns the form with the id, ready to fill in, or nil.
func (p *Page) Form(id string) *Form {
	n := p.ByID(id)
	if n == nil || n.Data != "form" {
		return nil
	}
	f := &Form{page: p, node: n, values: url.Values{}}
	for _, in := range (&Page{doc: n}).All(func(n *html.Node) bool { return n.Data == "input" || n.Data == "select" || n.Data == "textarea" }) {
		name := attr(in, "name")
		if name == "" || attr(in, "type") == "submit" {
			continue
		}
		if t := attr(in, "type"); (t == "radio" || t == "checkbox") && !hasAttr(in, "checked") {
			continue
		}
		value := attr(in, "value")
		if in.Data == "select" {
			_, value, _ = selectValues(in)
		}
		f.values.Set(name, value)
	}
	return f
}

// Form is a form being filled in.
type Form struct {
	page   *Page
	node   *html.Node
	values url.Values
}

// Set fills in one field.
func (f *Form) Set(name, value string) *Form {
	f.values.Set(name, value)
	return f
}

// Submit submits the form as a browser would: to its action, resolved
// against the page, with the page's Origin.
func (f *Form) Submit() *Page {
	f.page.b.t.Helper()
	action, err := f.page.URL.Parse(attr(f.node, "action"))
	if err != nil {
		f.page.b.t.Fatal(err)
	}
	if strings.EqualFold(attr(f.node, "method"), "post") {
		return f.page.b.do(http.MethodPost, action.String(), f.values, f.page.Origin())
	}
	action.RawQuery = f.values.Encode()
	return f.page.b.do(http.MethodGet, action.String(), nil, "")
}

// Action is where the form submits to, resolved against its page.
func (f *Form) Action() string {
	f.page.b.t.Helper()
	action, err := f.page.URL.Parse(attr(f.node, "action"))
	if err != nil {
		f.page.b.t.Fatal(err)
	}
	return action.String()
}

// SubmitUntil submits a POST form but stops following redirects when one
// leads to path, and returns that URL, unvisited. It fails the test if no
// redirect does.
func (f *Form) SubmitUntil(path string) string {
	b := f.page.b
	b.t.Helper()
	action := f.Action()
	stop := *b.client
	stop.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Path == path {
			return http.ErrUseLastResponse
		}
		return nil
	}
	page := b.doWith(&stop, http.MethodPost, action, f.values, f.page.Origin())
	to, err := page.URL.Parse(page.Header.Get("Location"))
	if err != nil || to.Path != path {
		b.t.Fatalf("oatest: submitting %s led to %d at %s, not %s", action, page.Status, page.URL, path)
	}
	return to.String()
}

// Text returns the whitespace-normalized text inside n.
func Text(n *html.Node) string {
	var sb strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			sb.WriteString(n.Data)
			sb.WriteByte(' ')
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return strings.Join(strings.Fields(sb.String()), " ")
}

func find(n *html.Node, match func(*html.Node) bool) *html.Node {
	if n == nil {
		return nil
	}
	if n.Type == html.ElementNode && match(n) {
		return n
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if found := find(c, match); found != nil {
			return found
		}
	}
	return nil
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func hasAttr(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	return false
}
