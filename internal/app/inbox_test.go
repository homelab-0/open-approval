package app_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/oidctest"
)

func rowID(ref *gen.ApprovalRequestRef) string { return "request-" + ref.Id.String() }

// Acceptance: each user sees only the requests they're authorized to see.
func TestAcceptance_EachPersonSeesOnlyTheRequestsTheyMaySee(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithPolicyFile("neighbours.yaml", neighbours))
	alices := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "a", "k1"))
	bobs := pendingRef(t, authorize(oa.Integration(gatewayToken), "bob-assistant", "b", "k2"))
	carols := pendingRef(t, authorize(oa.Integration(otherToken), "carol-assistant", "c", "k3"))

	for _, tc := range []struct {
		subject       string
		needs, others []string
	}{
		// Alice reviews her own Runtime's requests and, as admin, sees Bob's.
		{"alice-subject", []string{rowID(alices)}, []string{rowID(bobs)}},
		{"bob-subject", []string{rowID(bobs)}, nil},
		{"sam-subject", nil, nil},
		{"carol-subject", []string{rowID(carols)}, nil},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			page := oa.Browser(t).SignIn(tc.subject)
			if page.Status != http.StatusOK || page.URL.Path != "/" {
				t.Fatalf("signed in to %d %s:\n%s", page.Status, page.URL, page.Body)
			}
			if got := page.RowIDs("needs"); !slices.Equal(got, tc.needs) {
				t.Errorf("needs your decision = %v, want %v", got, tc.needs)
			}
			if got := page.RowIDs("waiting"); !slices.Equal(got, tc.others) {
				t.Errorf("waiting on others = %v, want %v", got, tc.others)
			}
			wantCount := ""
			if len(tc.needs) > 0 {
				wantCount = "1"
			}
			if got := page.Text("needs-count"); got != wantCount {
				t.Errorf("needs-you count = %q, want %q", got, wantCount)
			}
			if caughtUp := page.Has("caught-up"); caughtUp != (len(tc.needs) == 0) {
				t.Errorf("caught-up state shown = %v with %d requests needing a decision", caughtUp, len(tc.needs))
			}
		})
	}
}

func TestInbox_RowsShowWhatIsAsked(t *testing.T) {
	oa := oatest.Start(t, household)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "a", "k1"))

	row := oa.Browser(t).SignIn("alice-subject").Text(rowID(ref))
	for _, want := range []string{"Update a contact", "alice-assistant", "alice", "fakecrm.contacts.update", "Household CRM", "write", "0/1", "in 1 hour"} {
		if !strings.Contains(row, want) {
			t.Errorf("row %q lacks %q", row, want)
		}
	}
	if strings.Contains(row, "Dana") {
		t.Error("the inbox list shows the input preview")
	}
}

func TestInbox_ShellAndDesignSystem(t *testing.T) {
	oa := oatest.Start(t, household)

	admin := oa.Browser(t).SignIn("alice-subject")
	for _, id := range []string{"nav-inbox", "nav-grants", "nav-activity", "nav-linked-accounts", "nav-policy"} {
		if !admin.Has(id) {
			t.Errorf("admin shell lacks #%s", id)
		}
	}
	if me := admin.Text("me"); !strings.Contains(me, "alice") || !strings.Contains(me, "Admin") {
		t.Errorf("signed-in Person = %q", me)
	}
	person := oa.Browser(t).SignIn("bob-subject")
	if person.Has("nav-policy") {
		t.Error("a non-admin sees the Policy page link")
	}
	for _, banned := range []string{"<script", "https://fonts.", "//cdn"} {
		if strings.Contains(person.Body, banned) {
			t.Errorf("the inbox page contains %q", banned)
		}
	}
	for _, asset := range []string{"/static/app.css", "/static/InterVariable.woff2", "/static/mark.svg"} {
		if res := oa.Browser(t).Get(asset); res.Status != http.StatusOK {
			t.Errorf("GET %s = %d", asset, res.Status)
		}
	}
	if css := oa.Browser(t).Get("/static/app.css").Body; !strings.Contains(css, "prefers-color-scheme: dark") {
		t.Error("the stylesheet has no dark mode")
	}
}

// signedOut reports whether the browser has no session: opening the inbox
// sends it to the issuer's login form.
func signedOut(t *testing.T, b *oatest.Browser) bool {
	t.Helper()
	return b.Get("/").Has("login")
}

func TestSignIn_AStrangerSeesTheNotAMemberPage(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)

	page := b.SignIn("stranger-subject")
	if page.Status != http.StatusForbidden || !page.Has("not-a-member") ||
		page.Text("issuer") != oa.Issuer.URL || page.Text("subject") != "stranger-subject" {
		t.Fatalf("got %d at %s:\n%s", page.Status, page.URL, page.Body)
	}
	if !signedOut(t, b) {
		t.Error("a non-member kept a session")
	}
	refused := eventsOfType(oa.AuditEvents(), "session.login_refused")
	if len(refused) != 1 || refused[0]["code"] != "not_in_policy" || refused[0]["tenant"] != "_deployment" {
		t.Fatalf("session.login_refused = %v", refused)
	}
	if actor, _ := refused[0]["actor"].(map[string]any); actor["kind"] != "oidc_subject" || actor["id"] != "unrecognized" {
		t.Errorf("actor = %v", refused[0]["actor"])
	}
}

func TestSignIn_OnlyTheDeploymentsIssuerIsTrusted(t *testing.T) {
	t.Run("a token from another issuer", func(t *testing.T) {
		oa := oatest.Start(t, household)
		oa.Issuer.IssueTokensAs("https://other-issuer.example")
		b := oa.Browser(t)
		page := b.SignIn("alice-subject")
		if page.Status != http.StatusBadRequest || !page.Has("sign-in-failed") {
			t.Fatalf("got %d at %s:\n%s", page.Status, page.URL, page.Body)
		}
		if !signedOut(t, b) {
			t.Error("a token from another issuer opened a session")
		}
	})
	t.Run("a Person Policy places at another issuer", func(t *testing.T) {
		elsewhere := strings.Replace(household, "  sam:\n    subject: sam-subject", "  sam:\n    issuer: https://other-issuer.example\n    subject: sam-subject", 1)
		oa := oatest.Start(t, elsewhere)
		if page := oa.Browser(t).SignIn("sam-subject"); !page.Has("not-a-member") {
			t.Fatalf("got %d at %s:\n%s", page.Status, page.URL, page.Body)
		}
	})
}

func TestSignIn_ALinkToLoginCannotSignAPersonOut(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	// As a link on another site would: a plain top-level GET.
	if page := b.Get("/login?next=/"); page.URL.Path != "/" || page.Status != http.StatusOK {
		t.Fatalf("/login while signed in ended at %d %s", page.Status, page.URL)
	}
	if signedOut(t, b) {
		t.Fatal("opening /login signed the Person out")
	}
	if n := len(eventsOfType(oa.AuditEvents(), "session.login")); n != 1 {
		t.Fatalf("%d session.login events, want 1", n)
	}
}

func TestSignIn_RecordsSessionEvents(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	page := b.SignIn("bob-subject")
	page.Form("logout").Submit()

	var got []string
	for _, e := range withoutPolicyEvents(oa.AuditEvents()) {
		actor, _ := e["actor"].(map[string]any)
		got = append(got, fmt.Sprintf("%s %s %s:%s", e["tenant"], e["type"], actor["kind"], actor["id"]))
	}
	want := []string{"household session.login person:bob", "household session.logout person:bob"}
	if !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

func TestSignIn_AfterSignInReturnsOnlyToALocalPath(t *testing.T) {
	oa := oatest.Start(t, household)
	for next, want := range map[string]string{
		"/?view=needs":               "/?view=needs",
		"https://evil.example/phish": "/",
		"//evil.example/phish":       "/",
		`/\evil.example`:             "/",
		"javascript:alert(1)":        "/",
	} {
		page := oa.Browser(t).SignInFrom("/login?next="+url.QueryEscape(next), "alice-subject")
		if page.URL.Host != "approvals.example.test" || page.URL.RequestURI() != want {
			t.Errorf("next=%q ended at %s, want %s", next, page.URL, want)
		}
	}
	// A deep link opened while signed out comes back after sign-in.
	page := oa.Browser(t).SignInFrom("/?view=needs", "alice-subject")
	if page.URL.RequestURI() != "/?view=needs" || page.Status != http.StatusOK {
		t.Errorf("deep link ended at %d %s", page.Status, page.URL)
	}
}

func TestSignIn_RedirectURIComesOnlyFromThePublicURL(t *testing.T) {
	oa := oatest.Start(t, household)
	req, _ := http.NewRequest(http.MethodGet, oa.InboxURL+"/login", nil)
	req.Host = "evil.example"
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	to, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := to.Query()
	if got := q.Get("redirect_uri"); got != oatest.PublicURL+"/auth/callback" {
		t.Errorf("redirect_uri = %q", got)
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Errorf("authorization request lacks PKCE, state or nonce: %s", to)
	}
}

func TestSignIn_CallbackRefusesAForgedOrReplayedResponse(t *testing.T) {
	oa := oatest.Start(t, household)

	t.Run("wrong state", func(t *testing.T) {
		b := oa.Browser(t)
		b.Get("/login") // a sign-in in progress
		if page := b.Get("/auth/callback?code=x&state=forged"); page.Status != http.StatusBadRequest || !page.Has("sign-in-failed") {
			t.Fatalf("got %d:\n%s", page.Status, page.Body)
		}
		if !signedOut(t, b) {
			t.Error("a forged callback opened a session")
		}
	})
	t.Run("no sign-in in progress", func(t *testing.T) {
		b := oa.Browser(t)
		if page := b.Get("/auth/callback?code=x&state=y"); page.Status != http.StatusBadRequest {
			t.Fatalf("got %d:\n%s", page.Status, page.Body)
		}
	})
	t.Run("replayed callback", func(t *testing.T) {
		b := oa.Browser(t)
		b.SignIn("alice-subject")
		i := slices.IndexFunc(b.Visited(), func(u string) bool { return strings.Contains(u, "/auth/callback?") })
		callback := b.Visited()[i]

		// Another browser, mid sign-in, can't use it: its state differs.
		attacker := oa.Browser(t)
		attacker.Get("/login")
		if page := attacker.Get(callback); page.Status != http.StatusBadRequest || !signedOut(t, attacker) {
			t.Fatalf("a replayed callback signed in another browser: %d", page.Status)
		}
		// Nor can a fresh one, and the browser that signed in stays signed in.
		if page := oa.Browser(t).Get(callback); page.Status != http.StatusBadRequest {
			t.Fatalf("a replayed callback: %d", page.Status)
		}
		if page := b.Get(callback); page.Status != http.StatusBadRequest || signedOut(t, b) {
			t.Fatalf("replaying the callback in the signed-in browser: %d, signed out %v", page.Status, signedOut(t, b))
		}
	})
}

func TestSignIn_ACallbackSignsInOnlyOnce(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	callback := b.StartSignIn("alice-subject")
	release := oa.Issuer.Hold("/token")
	t.Cleanup(release)

	// The same callback, twice at once: the second arrives while the first
	// is still redeeming the code.
	first := make(chan *oatest.Page, 1)
	go func() { first <- b.Get(callback) }()
	waitFor(t, func() bool { return oa.Issuer.Requests("/token") == 1 })
	second := b.Get(callback)
	release()
	won := <-first

	if second.Status != http.StatusBadRequest {
		t.Errorf("the second use of a callback: %d", second.Status)
	}
	if won.Status != http.StatusOK || !won.Has("me") {
		t.Errorf("the first use of a callback: %d at %s", won.Status, won.URL)
	}
	if n := oa.Issuer.Requests("/token"); n != 1 {
		t.Errorf("the code was redeemed %d times", n)
	}
	if signedOut(t, b) {
		t.Error("the refused second use signed the browser out")
	}
}

func TestSignIn_ASlowSignInOutlastsTheIdleTimeout(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_SESSION_IDLE_TIMEOUT", "1m"))
	slow := oa.Browser(t)
	callback := slow.StartSignIn("alice-subject")
	oa.Clock.Advance(2 * time.Minute)
	oa.Browser(t).Get("/login") // another sign-in sweeps ended sessions

	if page := slow.Get(callback); page.Status != http.StatusOK || !page.Has("me") {
		t.Fatalf("a sign-in inside its 10 minutes was refused: %d\n%s", page.Status, page.Body)
	}
}

func TestSignIn_AStalledIssuerFailsEverySignInWithinItsTimeout(t *testing.T) {
	t.Parallel()
	oa := oatest.Start(t, household)
	release := oa.Issuer.Hold("/.well-known/openid-configuration")
	t.Cleanup(release)

	start := time.Now()
	statuses := make([]int, 3)
	var wg sync.WaitGroup
	for n := range statuses {
		wg.Go(func() { statuses[n] = oa.Browser(t).Get("/login").Status })
	}
	wg.Wait()
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("three sign-ins against a stalled issuer took %s; they queued", took.Round(time.Second))
	}
	for _, s := range statuses {
		if s != http.StatusServiceUnavailable {
			t.Errorf("sign-in against a stalled issuer: %d", s)
		}
	}

	release()
	if page := oa.Browser(t).SignIn("alice-subject"); !page.Has("me") {
		t.Fatalf("sign-in did not recover once the issuer answered: %d", page.Status)
	}
}

func TestSignIn_AStalledTokenEndpointFailsTheSignIn(t *testing.T) {
	t.Parallel()
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	callback := b.StartSignIn("alice-subject")
	t.Cleanup(oa.Issuer.Hold("/token"))

	start := time.Now()
	if page := b.Get(callback); page.Status != http.StatusBadRequest {
		t.Errorf("a stalled code exchange: %d", page.Status)
	}
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("a stalled code exchange took %s", took.Round(time.Second))
	}
}

func TestSignIn_RecoversFromAStalledKeyFetch(t *testing.T) {
	t.Parallel()
	oa := oatest.Start(t, household)
	t.Cleanup(oa.Issuer.Hold("/keys"))
	if page := oa.Browser(t).SignIn("alice-subject"); page.Status != http.StatusBadRequest {
		t.Fatalf("sign-in with the issuer's keys stalled: %d", page.Status)
	}

	// The issuer answers again, but the stalled key fetch never returns.
	oa.Issuer.Resume("/keys")
	deadline := time.Now().Add(30 * time.Second)
	for !oa.Browser(t).SignIn("alice-subject").Has("me") {
		if time.Now().After(deadline) {
			t.Fatal("sign-in never recovered from a key fetch that stalled")
		}
		time.Sleep(time.Second)
	}
}

// waitFor polls until cond holds, failing the test after five seconds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting")
		}
	}
}

func TestSession_CookieIsSecureHTTPOnlyAndLax(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	cookies := b.SetCookies()
	if len(cookies) == 0 {
		t.Fatal("no cookie was set")
	}
	for _, c := range cookies {
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			t.Errorf("cookie %s: Secure=%v HttpOnly=%v SameSite=%v", c.Name, c.Secure, c.HttpOnly, c.SameSite)
		}
	}
}

func TestSession_EndsWhenIdleOrTooOld(t *testing.T) {
	t.Run("idle for 8 hours", func(t *testing.T) {
		oa := oatest.Start(t, household)
		b := oa.Browser(t)
		b.SignIn("alice-subject")
		oa.Clock.Advance(7*time.Hour + 59*time.Minute)
		if signedOut(t, b) {
			t.Fatal("the session ended before 8 idle hours")
		}
		oa.Clock.Advance(8 * time.Hour)
		if !signedOut(t, b) {
			t.Fatal("the session outlived 8 idle hours")
		}
	})
	t.Run("busy for 24 hours", func(t *testing.T) {
		oa := oatest.Start(t, household)
		b := oa.Browser(t)
		b.SignIn("alice-subject")
		for range 3 { // 21 hours of steady use
			oa.Clock.Advance(7 * time.Hour)
			if signedOut(t, b) {
				t.Fatal("a session in use ended before 24 hours")
			}
		}
		oa.Clock.Advance(3 * time.Hour)
		if !signedOut(t, b) {
			t.Fatal("the session outlived 24 hours")
		}
	})
	t.Run("configurable", func(t *testing.T) {
		oa := oatest.Start(t, household, oatest.WithEnv("OA_SESSION_IDLE_TIMEOUT", "30m"))
		b := oa.Browser(t)
		b.SignIn("alice-subject")
		oa.Clock.Advance(31 * time.Minute)
		if !signedOut(t, b) {
			t.Fatal("OA_SESSION_IDLE_TIMEOUT was ignored")
		}
	})
}

func TestSession_EndsWhenPolicyNoLongerNamesThePerson(t *testing.T) {
	oa := oatest.Start(t, household)
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	copied := bob.Cookie("oa_session")
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")

	withoutBob := strings.Replace(household, "  bob:\n    subject: bob-subject\n", "", 1)
	withoutBob = revision(withoutBob[:strings.Index(withoutBob, "    bob-assistant:")]+withoutBob[strings.Index(withoutBob, "rules:"):], 2)
	oa = oa.Restart(withoutBob)
	if !signedOut(t, bob.On(oa)) {
		t.Error("bob's session survived his removal from Policy")
	}
	if signedOut(t, alice.On(oa)) {
		t.Error("alice lost her session too")
	}
	// Removal ends the session for good: putting bob back does not revive
	// it, even for someone holding a copy of the cookie.
	oa = oa.Restart(strings.Replace(withoutBob, "admins:", "  bob: {subject: bob-subject}\nadmins:", 1))
	if !signedOut(t, oa.BrowserWithCookie(t, copied)) {
		t.Error("bob's ended session came back")
	}
}

func TestLogout_EndsTheSessionHereAndAtTheIssuer(t *testing.T) {
	t.Run("issuer with end-session", func(t *testing.T) {
		oa := oatest.Start(t, household)
		b := oa.Browser(t)
		signedIn := b.SignIn("alice-subject")
		copied := b.Cookie("oa_session")
		page := signedIn.Form("logout").Submit()
		if !page.Has("signed-out") {
			t.Fatalf("logout ended at %d %s", page.Status, page.URL)
		}
		if !signedOut(t, oa.BrowserWithCookie(t, copied)) {
			t.Error("logout left the session usable with a copied cookie")
		}
		calls := oa.Issuer.EndSessions()
		if len(calls) != 1 || calls[0].Get("client_id") != oa.Issuer.ClientID ||
			calls[0].Get("post_logout_redirect_uri") != oatest.PublicURL+"/signed-out" {
			t.Fatalf("end-session calls = %v", calls)
		}
		if !signedOut(t, b) {
			t.Error("the session survived logout")
		}
	})
	t.Run("issuer without end-session", func(t *testing.T) {
		oa := oatest.Start(t, household, oatest.WithIssuerOptions(oidctest.WithoutEndSession()))
		b := oa.Browser(t)
		page := b.SignIn("alice-subject").Form("logout").Submit()
		if !page.Has("signed-out") || page.URL.Host != "approvals.example.test" {
			t.Fatalf("logout ended at %d %s", page.Status, page.URL)
		}
		if !signedOut(t, b) {
			t.Error("the session survived logout")
		}
	})
}

func TestInbox_RefusesCrossOriginPosts(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	if page := b.PostForm("/logout", url.Values{}, "https://evil.example"); page.Status != http.StatusForbidden {
		t.Fatalf("cross-origin logout: %d", page.Status)
	}
	if signedOut(t, b) {
		t.Fatal("a cross-origin POST ended the session")
	}
}

// Each defence of the sign-in is tested alone: the authorization request is
// tampered with at the issuer, so only that one check stands in the way.
func TestSignIn_RefusesATamperedAuthorizationRequest(t *testing.T) {
	oa := oatest.Start(t, household)
	for _, field := range []string{"state", "nonce", "code_challenge"} {
		t.Run(field, func(t *testing.T) {
			b := oa.Browser(t)
			form := b.Get("/login").Form("login")
			page := form.Set(field, "tampered-"+field).Set("subject", "alice-subject").Submit()
			if page.Status != http.StatusBadRequest || !page.Has("sign-in-failed") {
				t.Fatalf("got %d at %s", page.Status, page.URL)
			}
			if !signedOut(t, b) {
				t.Fatalf("a sign-in with a tampered %s opened a session", field)
			}
		})
	}
}
