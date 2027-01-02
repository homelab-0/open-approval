package inbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const (
	cookieName = "oa_session"
	// signInWindow is how long a sign-in may take at the issuer.
	signInWindow = 10 * time.Minute
	// recentAuth is how recently a Person must have authenticated at the
	// issuer to link an account.
	recentAuth = policy.RecentAuthentication
	// issuerTimeout bounds each call to the issuer: discovery, the code
	// exchange and fetching its keys.
	issuerTimeout = 10 * time.Second
)

// issuerClient makes every request to the issuer, including the key fetches
// go-oidc runs in the background, where no request's deadline reaches.
var issuerClient = &http.Client{Timeout: issuerTimeout}

// loginState is what a sign-in in progress keeps in its session.
type loginState struct {
	Epoch    int64  `json:"epoch"`
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Next     string `json:"next"`
}

// viewer is the signed-in Person behind a request.
type viewer struct {
	displayName string
	tenant      *policy.Tenant
	person      policy.Person
	tokenHash   []byte
	// authTime is when they last authenticated at the issuer; nil if
	// unknown.
	authTime *time.Time
}

// authenticatedSince says whether the viewer authenticated at the issuer at
// or after t.
func (v *viewer) authenticatedSince(t time.Time) bool {
	return v.authTime != nil && !v.authTime.Before(t)
}

// identity is the OIDC side of the inbox: the deployment's one issuer,
// discovered on first use so an unreachable issuer never stops the service
// from starting.
type identity struct {
	issuer, clientID, clientSecret string
	redirectURL                    string

	mu       sync.Mutex
	provider *oidc.Provider
	pending  *discovery // the discovery in flight, if any
}

// discovery is one attempt to discover the issuer, shared by every request
// that arrives while it runs.
type discovery struct {
	done     chan struct{}
	provider *oidc.Provider
	err      error
}

// discover returns the issuer's provider, discovering it on first use. A
// request joins any discovery already in flight, and stops waiting when it
// ends itself, so a stalled issuer never queues sign-ins behind each other.
func (id *identity) discover(ctx context.Context) (*oidc.Provider, error) {
	id.mu.Lock()
	if p := id.provider; p != nil {
		id.mu.Unlock()
		return p, nil
	}
	d := id.pending
	if d == nil {
		d = &discovery{done: make(chan struct{})}
		id.pending = d
		go id.run(context.WithoutCancel(ctx), d)
	}
	id.mu.Unlock()
	select {
	case <-d.done:
		return d.provider, d.err
	case <-ctx.Done():
		return nil, fmt.Errorf("discover the OIDC issuer: %w", ctx.Err())
	}
}

func (id *identity) run(ctx context.Context, d *discovery) {
	ctx, cancel := context.WithTimeout(ctx, issuerTimeout)
	defer cancel()
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, issuerClient), id.issuer)
	if err != nil {
		err = fmt.Errorf("discover the OIDC issuer: %w", err)
	}
	id.mu.Lock()
	if err == nil {
		id.provider = p
	}
	id.pending = nil
	id.mu.Unlock()
	d.provider, d.err = p, err
	close(d.done)
}

func (id *identity) oauth(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: id.clientID, ClientSecret: id.clientSecret,
		Endpoint: p.Endpoint(), RedirectURL: id.redirectURL,
		Scopes: []string{oidc.ScopeOpenID, "profile"},
	}
}

// endSessionURL is the issuer's RP-initiated logout endpoint, or "" when it
// advertises none.
func (id *identity) endSessionURL(p *oidc.Provider, after string) string {
	var claims struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := p.Claims(&claims); err != nil || claims.EndSession == "" {
		return ""
	}
	u, err := url.Parse(claims.EndSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", id.clientID)
	q.Set("post_logout_redirect_uri", after)
	u.RawQuery = q.Encode()
	return u.String()
}

// login starts the authorization-code flow with PKCE. The state, nonce and
// verifier live server-side in a fresh session; the cookie only names it.
func (s *server) login(w http.ResponseWriter, r *http.Request) {
	httpx.RecordRoute(r)
	p, err := s.identity.discover(r.Context())
	if err != nil {
		s.signInUnavailable(w, err)
		return
	}
	next := safeNext(r.URL.Query().Get("next"))
	// Someone already signed in goes straight on: a link to /login must not
	// be a way to sign a Person out from another site.
	if _, ok := s.viewer(r.Context(), r); ok {
		http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // safeNext allows only a local path
		return
	}
	s.beginSignIn(w, r, p, next, 0)
}

// beginSignIn replaces the request's session with a sign-in in progress and
// sends the browser to the issuer, to come back to next. A maxAge above zero
// asks the issuer to authenticate the Person again unless they did within
// it.
func (s *server) beginSignIn(w http.ResponseWriter, r *http.Request, p *oidc.Provider, next string, maxAge time.Duration) {
	ctx := r.Context()
	now := s.Clock.Now()
	q := db.New(s.Pool)
	// A sign-in left unfinished, and any other ended session, is swept here,
	// so abandoned sign-ins can't pile up.
	if err := q.DeleteEndedSessions(ctx, db.DeleteEndedSessionsParams{Now: now, IdleSince: now.Add(-s.Sessions.IdleTimeout)}); err != nil {
		s.unavailable(w, err)
		return
	}
	s.endSession(ctx, r)
	epoch, err := q.LoginEpoch(ctx)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	ls := loginState{Epoch: epoch,
		State: randomToken(), Nonce: randomToken(), Verifier: oauth2.GenerateVerifier(),
		Next: next,
	}
	raw, _ := json.Marshal(ls)
	token, hash := newSessionToken()
	if err := q.InsertSession(ctx, db.InsertSessionParams{
		TokenHash: hash, Login: raw, CreatedAt: now, ExpiresAt: now.Add(signInWindow),
	}); err != nil {
		s.unavailable(w, err)
		return
	}
	s.setCookie(w, token)
	opts := []oauth2.AuthCodeOption{oidc.Nonce(ls.Nonce), oauth2.S256ChallengeOption(ls.Verifier)}
	if maxAge > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", strconv.Itoa(int(maxAge/time.Second))))
	}
	to := s.identity.oauth(p).AuthCodeURL(ls.State, opts...)
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// callback finishes a sign-in: it takes the sign-in in progress, checks the
// state, redeems the code with the PKCE verifier, verifies the ID token and
// its nonce, and resolves the Person from Policy.
func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	httpx.RecordRoute(r)
	ctx := r.Context()
	taken := false
	failed := func(reason string) {
		s.Log.Warn("sign-in failed", "reason", reason)
		if taken {
			s.clearCookie(w)
		}
		s.problem(w, http.StatusBadRequest, "sign-in-failed", "Sign-in failed", "The sign-in could not be completed. Start again.")
	}
	// Taking the sign-in ends it, so a callback completes at most once. Only a
	// sign-in in progress is taken: a stray callback link signs no one out.
	var raw []byte
	if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
		raw, err = db.New(s.Pool).ConsumeLogin(ctx, db.ConsumeLoginParams{TokenHash: hashToken(c.Value), Now: s.Clock.Now()})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			s.unavailable(w, err)
			return
		}
		taken = err == nil
	}
	if !taken {
		failed("no sign-in in progress")
		return
	}
	var ls loginState
	if err := json.Unmarshal(raw, &ls); err != nil {
		failed("unreadable sign-in state")
		return
	}
	q := r.URL.Query()
	switch {
	case q.Get("state") != ls.State:
		failed("state mismatch")
		return
	case q.Get("error") != "":
		failed("the issuer returned " + q.Get("error"))
		return
	}
	p, err := s.identity.discover(ctx)
	if err != nil {
		failed(err.Error())
		return
	}
	issuerCtx, cancel := context.WithTimeout(oidc.ClientContext(ctx, issuerClient), issuerTimeout)
	defer cancel()
	tok, err := s.identity.oauth(p).Exchange(issuerCtx, q.Get("code"), oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		failed("code exchange: " + err.Error())
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: s.identity.clientID, Now: s.Clock.Now}).Verify(issuerCtx, rawID)
	if err != nil {
		failed("ID token: " + err.Error())
		return
	}
	if idt.Nonce != ls.Nonce {
		failed("nonce mismatch")
		return
	}

	now := s.Clock.Now()
	authTime, err := authTimeOf(idt)
	if err != nil {
		failed("ID token: " + err.Error())
		return
	}
	tenant, person, known := s.Policies.Current().PersonBySubject(idt.Issuer, idt.Subject)
	token, hash := newSessionToken()
	var reviewer bool
	err = store.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		var personID uuid.UUID
		if known {
			// Policy reload holds the Runtime set exclusively while updating
			// People, the role source and the Audit Trail. Wait for it before
			// locking a Person or role source that the reload may still need.
			if _, err := q.ShareRuntimeSet(ctx, tenant.Slug); err != nil {
				return err
			}
			var err error
			personID, known, err = tenant.CurrentPerson(ctx, q, person.Handle)
			if err == nil && known {
				known, err = q.LoginFresh(ctx, db.LoginFreshParams{PersonID: personID, LoginEpoch: ls.Epoch})
			}
			if err != nil {
				return err
			}
		}
		if !known {
			return audit.Append(ctx, q, audit.Event{
				Tenant: audit.DeploymentChain, Type: audit.SessionLoginRefused, OccurredAt: now,
				Actor: audit.Actor{Kind: audit.ActorOIDCSubject, ID: "unrecognized"}, Code: "not_in_policy",
			})
		}
		epoch, err := q.LockRoleLogin(ctx, tenant.Slug)
		if err != nil {
			return err
		}
		if epoch != tenant.RoleEpoch {
			return errors.New("role source changed during login")
		}
		session := db.InsertSessionParams{
			RoleEpoch: epoch, TokenHash: hash, PersonID: &personID, Issuer: &idt.Issuer, Subject: &idt.Subject,
			CreatedAt: now, ExpiresAt: now.Add(s.Sessions.AbsoluteTimeout), AuthTime: authTime,
		}
		if tenant.OIDCRoles {
			session.RoleClient = s.identity.clientID
		}
		if err := applyProfile(ctx, q, idt, &session); err != nil {
			return err
		}
		reviewer = session.IsReviewer
		if err := q.InsertSession(ctx, session); err != nil {
			return err
		}
		return audit.Append(ctx, q, audit.Event{
			Tenant: tenant.Slug, Type: audit.SessionLogin, OccurredAt: now,
			Actor: audit.Actor{Kind: audit.ActorPerson, ID: person.Handle},
		})
	})
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if !known {
		s.clearCookie(w)
		w.WriteHeader(http.StatusForbidden)
		s.render(w, "not-member", soloPage{Title: "Not a member", Issuer: idt.Issuer, Subject: idt.Subject})
		return
	}
	if reviewer {
		// A renewed Reviewer session may complete a pending quorum.
		if err := s.Service.Recheck(ctx, tenant); err != nil {
			s.Log.Error("rechecking pending requests after sign-in failed", "tenant", tenant.Slug, "error", err.Error())
		}
	}
	s.setCookie(w, token)
	http.Redirect(w, r, ls.Next, http.StatusSeeOther)
}

func (s *server) signInUnavailable(w http.ResponseWriter, err error) {
	s.Log.Warn("sign-in unavailable", "error", err.Error())
	s.problem(w, http.StatusServiceUnavailable, "sign-in-unavailable", "Sign-in is unavailable", "The identity provider could not be reached. Try again shortly.")
}

// authTimeOf is when the ID token says the Person authenticated at the
// issuer, or nil if it doesn't say. Issuing a token proves no recent
// sign-in, as the issuer may have reused an old session, so a token without
// auth_time leaves it unknown.
func authTimeOf(idt *oidc.IDToken) (*time.Time, error) {
	var claims struct {
		AuthTime *json.Number `json:"auth_time"`
	}
	if err := idt.Claims(&claims); err != nil {
		return nil, err
	}
	if claims.AuthTime == nil {
		return nil, nil
	}
	secs, err := claims.AuthTime.Int64()
	if err != nil {
		return nil, fmt.Errorf("auth_time: %w", err)
	}
	t := time.Unix(secs, 0).UTC()
	return &t, nil
}

// logout ends the session here, then at the issuer when it advertises an
// end-session endpoint.
func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	httpx.RecordRoute(r)
	ctx := r.Context()
	if v, ok := s.viewer(ctx, r); ok {
		err := store.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			if err := q.DeleteSession(ctx, v.tokenHash); err != nil {
				return err
			}
			return audit.Append(ctx, q, audit.Event{
				Tenant: v.tenant.Slug, Type: audit.SessionLogout, OccurredAt: s.Clock.Now(),
				Actor: audit.Actor{Kind: audit.ActorPerson, ID: v.person.Handle},
			})
		})
		if err != nil {
			s.unavailable(w, err)
			return
		}
	} else {
		s.endSession(ctx, r)
	}
	s.clearCookie(w)
	after := s.PublicURL.JoinPath("signed-out").String()
	if p, err := s.identity.discover(ctx); err == nil {
		if to := s.identity.endSessionURL(p, after); to != "" {
			after = to
		}
	}
	http.Redirect(w, r, after, http.StatusSeeOther)
}

// session returns the session the request's cookie names, if it has not
// ended. A sign-in in progress ends after signInWindow; a signed-in session
// after its idle or absolute timeout.
func (s *server) session(ctx context.Context, r *http.Request) (db.Session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return db.Session{}, false
	}
	sess, err := db.New(s.Pool).GetSession(ctx, hashToken(c.Value))
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.Log.Warn("session lookup failed", "error", err.Error())
		}
		return db.Session{}, false
	}
	now := s.Clock.Now()
	idle := sess.Login == nil && !now.Before(sess.LastSeenAt.Add(s.Sessions.IdleTimeout))
	if !now.Before(sess.ExpiresAt) || idle {
		return db.Session{}, false
	}
	return sess, true
}

// viewer resolves the signed-in Person behind the request against the
// current Policy. A session whose Person Policy no longer names is ended.
func (s *server) viewer(ctx context.Context, r *http.Request) (*viewer, bool) {
	sess, ok := s.session(ctx, r)
	if !ok || sess.Subject == nil {
		return nil, false
	}
	tenant, person, ok := s.Policies.Current().PersonBySubject(*sess.Issuer, *sess.Subject)
	if ok && (sess.RoleEpoch != tenant.RoleEpoch || tenant.OIDCRoles && sess.RoleClient != s.identity.clientID || !tenant.OIDCRoles && sess.RoleClient != "") {
		ok = false
	}
	if ok && sess.PersonID != nil {
		id, active, err := tenant.CurrentPerson(ctx, db.New(s.Pool), person.Handle)
		if err != nil {
			return nil, false
		}
		ok = active && id == *sess.PersonID
	} else {
		ok = false
	}
	if !ok {
		s.endSession(ctx, r)
		return nil, false
	}
	if tenant.OIDCRoles {
		resolved, err := tenant.ResolveRoles(ctx, db.New(s.Pool))
		if err != nil || resolved.IsAdmin(person.Handle) != sess.IsAdmin || resolved.HasReviewerRole(person.Handle) != sess.IsReviewer {
			return nil, false
		}
		tenant = resolved
	}
	if err := db.New(s.Pool).TouchSession(ctx, db.TouchSessionParams{TokenHash: sess.TokenHash, Now: s.Clock.Now()}); err != nil {
		s.Log.Warn("session touch failed", "error", err.Error())
	}
	return &viewer{displayName: sess.DisplayName, tenant: tenant, person: person, tokenHash: sess.TokenHash, authTime: sess.AuthTime}, true
}

// signedIn wraps a page that needs a signed-in Person, sending anyone else
// to sign in and back.
func (s *server) signedIn(page func(http.ResponseWriter, *http.Request, *viewer)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		httpx.RecordRoute(r)
		v, ok := s.viewer(r.Context(), r)
		if !ok {
			s.clearCookie(w)
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		page(w, r, v)
	}
}

// endSession deletes the session the request's cookie names, if any.
func (s *server) endSession(ctx context.Context, r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return
	}
	if err := db.New(s.Pool).DeleteSession(ctx, hashToken(c.Value)); err != nil {
		s.Log.Warn("session delete failed", "error", err.Error())
	}
}

func (s *server) setCookie(w http.ResponseWriter, token string) { sessionCookie(w, token, 0) }

func (s *server) clearCookie(w http.ResponseWriter) { sessionCookie(w, "", -1) }

// sessionCookie sets the session cookie: Secure, HttpOnly and SameSite=Lax,
// lasting the browser session unless maxAge clears it.
func sessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// safeNext keeps only a local path to return to after sign-in, so the flow
// can never redirect off the inbox.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, `/\`) {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return u.RequestURI()
}

func newSessionToken() (token string, hash []byte) {
	token = randomToken()
	return token, hashToken(token)
}

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
