// Package oidctest is a small OpenID Connect issuer for tests. Like a real
// IdP it serves discovery, a JWKS, an authorization endpoint with a login
// form and a token endpoint that checks the client secret and PKCE. The test
// signs in by submitting the form with a subject, so no test can skip the
// browser's side of the flow.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Issuer is a running test issuer.
type Issuer struct {
	URL          string
	ClientID     string
	ClientSecret string
	additional   map[string]string

	now func() time.Time
	key *rsa.PrivateKey

	mu          sync.Mutex
	codes       map[string]grant
	tokenIssuer string // overrides the iss claim when set
	endSessions []url.Values
	endSession  bool
	held        map[string]chan struct{} // endpoints that stall until released
	requests    map[string]int           // requests seen, by path
	authorizes  []url.Values             // the query of each sign-in started

	// firstAuth is when each subject first signed in, for an issuer that
	// keeps one session and ignores max_age.
	firstAuth  map[string]time.Time
	ignoreAge  bool
	noAuthTime bool
	profiles   map[string]map[string]any
}

type grant struct {
	client                                 string
	subject, nonce, challenge, redirectURI string
	authTime                               time.Time
}

// Option adjusts an Issuer.
type Option func(*Issuer)

// WithoutEndSession stops the issuer from advertising an end-session endpoint.
func WithoutEndSession() Option { return func(i *Issuer) { i.endSession = false } }

// IgnoringMaxAge makes the issuer keep one session per subject and ignore a
// client's max_age: every ID token carries the subject's first sign-in as its
// auth_time, however long ago that was.
func IgnoringMaxAge() Option { return func(i *Issuer) { i.ignoreAge = true } }

// WithoutAuthTime makes the issuer leave auth_time out of its ID tokens.
func WithoutAuthTime() Option { return func(i *Issuer) { i.noAuthTime = true } }

// WithApplication adds a second relying party to the disposable issuer.
func WithApplication(id, secret string) Option {
	return func(i *Issuer) { i.additional = map[string]string{id: secret} }
}

// Start runs an issuer whose tokens are dated by now, and stops it when the
// test ends.
func Start(t testing.TB, now func() time.Time, opts ...Option) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &Issuer{
		ClientID: "open-approval", ClientSecret: randomString(),
		now: now, key: key, codes: map[string]grant{}, endSession: true,
		held: map[string]chan struct{}{}, requests: map[string]int{},
		firstAuth: map[string]time.Time{},
	}
	for _, o := range opts {
		o(i)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("GET /keys", i.keys)
	mux.HandleFunc("GET /authorize", i.loginForm)
	mux.HandleFunc("POST /authorize", i.authorize)
	mux.HandleFunc("POST /token", i.token)
	mux.HandleFunc("GET /end-session", i.endSessionHandler)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.arrive(r)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	i.URL = srv.URL
	return i
}

// IssueTokensAs makes the issuer sign ID tokens with another iss claim, as a
// token minted by a different issuer would carry.
func (i *Issuer) IssueTokensAs(issuer string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.tokenIssuer = issuer
}

// Hold stalls every request to the endpoint at path, such as "/token" or
// "/.well-known/openid-configuration", until release is called or the client
// gives up, as an issuer that accepts connections but never answers would.
func (i *Issuer) Hold(path string) (release func()) {
	ch := make(chan struct{})
	i.mu.Lock()
	i.held[path] = ch
	i.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			i.mu.Lock()
			delete(i.held, path)
			i.mu.Unlock()
			close(ch)
		})
	}
}

// Resume answers new requests to the endpoint at path again, but leaves any
// request already held stalled until its client gives up.
func (i *Issuer) Resume(path string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	delete(i.held, path)
}

// Requests returns how many requests the endpoint at path has received,
// held ones included.
func (i *Issuer) Requests(path string) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.requests[path]
}

func (i *Issuer) arrive(r *http.Request) {
	i.mu.Lock()
	i.requests[r.URL.Path]++
	held := i.held[r.URL.Path]
	i.mu.Unlock()
	if held != nil {
		select {
		case <-held:
		case <-r.Context().Done():
		}
	}
}

// Authorizations returns the query of every sign-in started at the
// authorization endpoint, oldest first.
func (i *Issuer) Authorizations() []url.Values {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]url.Values(nil), i.authorizes...)
}

// EndSessions returns the query of every request to the end-session endpoint.
func (i *Issuer) EndSessions() []url.Values {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]url.Values(nil), i.endSessions...)
}

func (i *Issuer) discovery(w http.ResponseWriter, _ *http.Request) {
	doc := map[string]any{
		"issuer":                                i.URL,
		"authorization_endpoint":                i.URL + "/authorize",
		"token_endpoint":                        i.URL + "/token",
		"jwks_uri":                              i.URL + "/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	}
	if i.endSession {
		doc["end_session_endpoint"] = i.URL + "/end-session"
	}
	writeJSON(w, doc)
}

func (i *Issuer) keys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<title>Test issuer</title>
<form id="login" method="post" action="/authorize">
{{range $k, $v := .}}<input type="hidden" name="{{$k}}" value="{{index $v 0}}">{{end}}
<input name="subject">
<button type="submit">Sign in</button>
</form>`))

func (i *Issuer) loginForm(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch {
	case q.Get("client_id") != i.ClientID && i.additional[q.Get("client_id")] == "":
		http.Error(w, "unknown client", http.StatusBadRequest)
	case q.Get("response_type") != "code":
		http.Error(w, "response_type must be code", http.StatusBadRequest)
	case q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "":
		http.Error(w, "PKCE with S256 is required", http.StatusBadRequest)
	case q.Get("state") == "" || q.Get("nonce") == "":
		http.Error(w, "state and nonce are required", http.StatusBadRequest)
	default:
		i.mu.Lock()
		i.authorizes = append(i.authorizes, q)
		i.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = loginPage.Execute(w, q)
	}
}

func (i *Issuer) authorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.PostForm.Get("subject") == "" {
		http.Error(w, "subject is required", http.StatusBadRequest)
		return
	}
	f := r.PostForm
	code := randomString()
	i.mu.Lock()
	authTime := i.now()
	if first, ok := i.firstAuth[f.Get("subject")]; ok && i.ignoreAge {
		authTime = first
	} else if !ok {
		i.firstAuth[f.Get("subject")] = authTime
	}
	i.codes[code] = grant{
		client: f.Get("client_id"), subject: f.Get("subject"), nonce: f.Get("nonce"), challenge: f.Get("code_challenge"), redirectURI: f.Get("redirect_uri"),
		authTime: authTime,
	}
	i.mu.Unlock()
	to, err := url.Parse(f.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	q := to.Query()
	q.Set("code", code)
	q.Set("state", f.Get("state"))
	to.RawQuery = q.Encode()
	http.Redirect(w, r, to.String(), http.StatusSeeOther) //nolint:gosec // a test issuer; the redirect is what the client under test asked for
}

func (i *Issuer) SetProfile(subject string, claims map[string]any) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.profiles == nil {
		i.profiles = make(map[string]map[string]any)
	}
	i.profiles[subject] = claims
}

func (i *Issuer) token(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	expected := i.ClientSecret
	if id != i.ClientID {
		expected = i.additional[id]
	}
	if !ok || expected == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(expected)) != 1 {
		tokenError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "authorization_code" {
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	i.mu.Lock()
	g, found := i.codes[r.PostForm.Get("code")]
	delete(i.codes, r.PostForm.Get("code")) // codes are single use
	iss := i.tokenIssuer
	profile := i.profiles[g.subject]
	noAuthTime := i.noAuthTime
	i.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case !found, g.client != id, g.redirectURI != r.PostForm.Get("redirect_uri"),
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge:
		tokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if iss == "" {
		iss = i.URL
	}
	now := i.now()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: i.key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error")
		return
	}
	extra := map[string]any{"nonce": g.nonce}
	for key, value := range profile {
		extra[key] = value
	}
	if !noAuthTime {
		extra["auth_time"] = g.authTime.Unix()
	}
	idToken, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: iss, Subject: g.subject, Audience: jwt.Audience{id},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
	}).Claims(extra).Serialize()
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error")
		return
	}
	writeJSON(w, map[string]any{"access_token": randomString(), "token_type": "Bearer", "expires_in": 3600, "id_token": idToken})
}

func (i *Issuer) endSessionHandler(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	i.endSessions = append(i.endSessions, r.URL.Query())
	i.mu.Unlock()
	if to := r.URL.Query().Get("post_logout_redirect_uri"); to != "" {
		http.Redirect(w, r, to, http.StatusSeeOther) //nolint:gosec // a test issuer; the redirect is what the client under test asked for
		return
	}
	_, _ = w.Write([]byte("signed out"))
}

func tokenError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func randomString() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
