package inbox

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/linking"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// linkWindow is how long a Person may take at a Channel's sign-in.
const linkWindow = 10 * time.Minute

// linkedAccountsPage is the Linked accounts page: each Channel, with the
// viewer's account on it or a way to link one.
type linkedAccountsPage struct {
	shellPage
	Channels []*channelView
	// Others are other People's accounts, for an admin to unlink.
	Others []othersAccount
	// Continue is the Channel whose linking resumes after signing in again.
	Continue string
	// ReauthIgnored says the issuer kept an old sign-in when asked for a new
	// one, so linking can't resume.
	ReauthIgnored bool
}

// othersAccount is another Person's Linked Account.
type othersAccount struct {
	linking.LinkedAccount
	ChannelTitle string
}

// channelView is a Channel the deployment offers, or one it no longer
// offers on which the viewer has an account, kept so they can see and
// unlink it.
type channelView struct {
	Name, Title string
	// Linked is the viewer's account on the Channel, if any.
	Linked *linking.LinkedAccount
}

func (s *server) linkedAccountsPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	accounts, err := s.Linking.Accounts(r.Context(), v.tenant.Slug)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	page := linkedAccountsPage{
		shellPage: shellPage{Title: "Linked accounts", Nav: "linked-accounts", Viewer: v.view(), NeedsCount: s.needsCount(r, v)},
	}
	views := map[string]*channelView{}
	for _, ch := range s.Channels {
		views[ch.Name()] = &channelView{Name: ch.Name(), Title: ch.Title()}
		page.Channels = append(page.Channels, views[ch.Name()])
	}
	for _, a := range accounts {
		cv, ok := views[a.Channel]
		if !ok {
			cv = &channelView{Name: a.Channel, Title: channelTitle(a.Channel)}
			views[a.Channel] = cv
		}
		switch {
		case a.Person == v.person.Handle:
			cv.Linked = &a
			if !ok {
				page.Channels = append(page.Channels, cv)
			}
		case v.tenant.IsAdmin(v.person.Handle):
			page.Others = append(page.Others, othersAccount{LinkedAccount: a, ChannelTitle: cv.Title})
		}
	}
	if ch, ok := s.channel(r.URL.Query().Get("continue")); ok {
		if s.recentlyAuthenticated(v) {
			page.Continue = ch.Name()
		} else {
			page.ReauthIgnored = true
		}
	}
	s.render(w, "linked-accounts", page)
}

// startLink sends the viewer to the Channel's sign-in, with a state bound
// to their session and a PKCE verifier kept here.
func (s *server) startLink(w http.ResponseWriter, r *http.Request, v *viewer) {
	ch, ok := s.channel(r.PathValue("channel"))
	if !ok {
		s.noSuchChannel(w)
		return
	}
	// An old session may be a hijacked one: the Person signs in again
	// first, then continues from the Linked accounts page.
	if !s.recentlyAuthenticated(v) {
		p, err := s.identity.discover(r.Context())
		if err != nil {
			s.signInUnavailable(w, err)
			return
		}
		s.beginSignIn(w, r, p, "/linked-accounts?continue="+url.QueryEscape(ch.Name()), recentAuth)
		return
	}
	ctx := r.Context()
	now := s.Clock.Now()
	q := db.New(s.Pool)
	if err := q.DeleteEndedPendingLinks(ctx, now); err != nil {
		s.unavailable(w, err)
		return
	}
	state, verifier := randomToken(), oauth2.GenerateVerifier()
	if err := q.InsertPendingLink(ctx, db.InsertPendingLinkParams{
		State: state, SessionHash: v.tokenHash, Channel: ch.Name(), Verifier: verifier, ExpiresAt: now.Add(linkWindow),
	}); err != nil {
		s.unavailable(w, err)
		return
	}
	http.Redirect(w, r, ch.LinkURL(state, verifier, s.linkRedirect(ch)), http.StatusSeeOther)
}

// completeLink finishes a link the viewer started: it takes the link in
// progress, redeems the code with its verifier, and links the account the
// Channel proved.
func (s *server) completeLink(w http.ResponseWriter, r *http.Request, v *viewer) {
	ch, ok := s.channel(r.PathValue("channel"))
	if !ok {
		s.noSuchChannel(w)
		return
	}
	if !s.recentlyAuthenticated(v) {
		s.linkFailed(w, ch, "the sign-in is no longer recent")
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	verifier, err := db.New(s.Pool).ConsumePendingLink(ctx, db.ConsumePendingLinkParams{
		State: q.Get("state"), SessionHash: v.tokenHash, Channel: ch.Name(), Now: s.Clock.Now(),
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		s.linkFailed(w, ch, "no link in progress")
		return
	case err != nil:
		s.unavailable(w, err)
		return
	case q.Get("error") != "":
		s.linkFailed(w, ch, ch.Title()+" returned "+q.Get("error"))
		return
	}
	cctx, cancel := context.WithTimeout(ctx, issuerTimeout)
	defer cancel()
	acct, err := ch.CompleteLink(cctx, q.Get("code"), verifier, s.linkRedirect(ch))
	if err != nil {
		s.linkFailed(w, ch, "code exchange: "+err.Error())
		return
	}
	switch err := s.Linking.Link(ctx, v.tenant.Slug, v.person.Handle, ch, acct); {
	case errors.Is(err, linking.ErrMFARequired):
		s.refused(w, http.StatusForbidden, "mfa-required", "Turn on multi-factor authentication first",
			"This "+ch.Title()+" account has no multi-factor authentication, and only accounts with it can be linked. "+
				"Turn it on in "+ch.Title()+"'s settings, then link again. Nothing was linked.", "/linked-accounts")
		return
	case errors.Is(err, linking.ErrAccountTaken):
		s.refused(w, http.StatusConflict, "account-taken", "This account is linked to someone else",
			"A "+ch.Title()+" account links to one person only. Sign in to "+ch.Title()+" with your own account, then link again. Nothing was linked.", "/linked-accounts")
		return
	case errors.Is(err, linking.ErrUndeliverable):
		s.refused(w, http.StatusConflict, "dm-undeliverable", ch.Title()+" wouldn't deliver the confirmation",
			"Linking finishes with a message to the account, and "+ch.Title()+" refused to deliver it. "+
				"Share a server with the open-approval bot and allow direct messages from its members in your privacy settings, then link again. Nothing was linked.",
			"/linked-accounts")
		return
	case errors.Is(err, linking.ErrDeliveryFailed):
		s.Log.Warn("link confirmation failed", "channel", ch.Name(), "error", err.Error())
		s.refused(w, http.StatusServiceUnavailable, "dm-failed", ch.Title()+" couldn't be reached",
			"Linking finishes with a message to the account, and it couldn't be sent. Try again shortly. Nothing was linked.",
			"/linked-accounts")
		return
	case errors.Is(err, linking.ErrAlreadyLinked):
		s.refused(w, http.StatusConflict, "already-linked", "You already have a linked "+ch.Title()+" account",
			"You can link one "+ch.Title()+" account. Unlink it first to link another. Nothing changed.", "/linked-accounts")
		return
	case err != nil:
		s.unavailable(w, err)
		return
	}
	http.Redirect(w, r, "/linked-accounts", http.StatusSeeOther)
}

// unlink ends a Linked Account from its Unlink button.
func (s *server) unlink(w http.ResponseWriter, r *http.Request, v *viewer) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.noSuchAccount(w)
		return
	}
	var hook linking.UnlinkHook
	if r.PostFormValue("revoke") == "grants" {
		hook = func(ctx context.Context, q *db.Queries, linkedAccountID uuid.UUID) error {
			return s.Service.RevokeDecidedFrom(ctx, q, v.tenant, v.person.Handle, linkedAccountID)
		}
	}
	switch err := s.Linking.Unlink(r.Context(), v.tenant, v.person.Handle, id, hook); {
	case err == nil:
		http.Redirect(w, r, "/linked-accounts", http.StatusSeeOther)
	case errors.Is(err, linking.ErrNotLinked):
		s.refused(w, http.StatusConflict, "not-linked", "This account is no longer linked",
			"It was unlinked already. Nothing changed.", "/linked-accounts")
	case errors.Is(err, linking.ErrNotFound):
		s.noSuchAccount(w)
	default:
		s.unavailable(w, err)
	}
}

func (s *server) noSuchAccount(w http.ResponseWriter) {
	s.problem(w, http.StatusNotFound, "not-found", "No such linked account", "It doesn't exist, or it isn't yours to unlink.")
}

// linkFailed answers a link that could not complete: nothing was linked.
func (s *server) linkFailed(w http.ResponseWriter, ch channel.Channel, reason string) {
	s.Log.Warn("link failed", "channel", ch.Name(), "reason", reason)
	s.refused(w, http.StatusBadRequest, "link-failed", "Linking didn't finish",
		ch.Title()+" didn't confirm the account. Nothing was linked. Start again.", "/linked-accounts")
}

func (s *server) noSuchChannel(w http.ResponseWriter) {
	s.problem(w, http.StatusNotFound, "not-found", "No such Channel", "This deployment doesn't offer it.")
}

// channelTitle names a Channel the deployment no longer offers, from its
// name, as "Discord" for "discord".
func channelTitle(name string) string {
	if name == "" {
		return ""
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

// recentlyAuthenticated says whether the viewer authenticated at the issuer
// recently enough to link an account.
func (s *server) recentlyAuthenticated(v *viewer) bool {
	return v.authenticatedSince(s.Clock.Now().Add(-recentAuth))
}

// channel returns the Channel named name, if the deployment offers it.
func (s *server) channel(name string) (channel.Channel, bool) {
	for _, ch := range s.Channels {
		if ch.Name() == name {
			return ch, true
		}
	}
	return nil, false
}

// linkRedirect is where a Channel's sign-in returns to.
func (s *server) linkRedirect(ch channel.Channel) string {
	return s.PublicURL.JoinPath("linked-accounts", ch.Name(), "callback").String() //nolint:gosec // a Channel's fixed name, not input
}
