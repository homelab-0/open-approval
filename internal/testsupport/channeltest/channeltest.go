// Package channeltest is a fake Channel for in-process tests. It stands in
// for Discord: its sign-in sends the browser straight back with a code for
// whichever account the test chose, checking PKCE as Discord would, and it
// records the direct messages it is asked to send, as they are edited.
package channeltest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/homelab-0/open-approval/internal/channel"
)

// Fake is a running fake Channel.
type Fake struct {
	URL string

	mu            sync.Mutex
	next          channel.Account
	codes         map[string]consent
	dms           map[string][]sent
	undeliverable map[string]bool
	broken        map[string]bool
	sent          int
	attempts      map[string]int
	nonces        map[string]channel.MessageRef
	hold          chan struct{} // closed to release held messages
	held          int           // messages waiting on hold
}

// sent is a direct message as it now reads.
type sent struct {
	ref channel.MessageRef
	msg channel.Message
}

type consent struct {
	account                channel.Account
	challenge, redirectURI string
}

var _ channel.Channel = (*Fake)(nil)

// DefaultAccount is the platform account the fake's sign-in proves, with
// MFA, until told otherwise.
const DefaultAccount = "100000000000000001"

// Start runs a fake Channel until the test ends. Its sign-in proves
// DefaultAccount until told otherwise.
func Start(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{
		next:  channel.Account{PlatformUserID: DefaultAccount, MFA: true},
		codes: map[string]consent{}, dms: map[string][]sent{}, undeliverable: map[string]bool{}, broken: map[string]bool{}, attempts: map[string]int{}, nonces: map[string]channel.MessageRef{},
	}
	srv := httptest.NewServer(http.HandlerFunc(f.authorize))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// SignInAs makes the next sign-in prove the account.
func (f *Fake) SignInAs(a channel.Account) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next = a
}

// RefuseMessagesTo makes direct messages to the account fail, as when it
// accepts none from the Channel, until accept is called.
func (f *Fake) RefuseMessagesTo(platformUserID string) (accept func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.undeliverable[platformUserID] = true
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.undeliverable, platformUserID)
	}
}

// FailMessagesTo makes every message to the account, and every edit, fail
// to send, as when the platform can't be reached, until restore is called.
func (f *Fake) FailMessagesTo(platformUserID string) (restore func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broken[platformUserID] = true
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.broken, platformUserID)
	}
}

// Attempts returns how many times the fake was asked to message the
// account or edit a message to it, whether or not that worked.
func (f *Fake) Attempts(platformUserID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts[platformUserID]
}

// Messages returns the direct messages delivered to the account, in order,
// as they now read.
func (f *Fake) Messages(platformUserID string) []channel.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []channel.Message
	for _, s := range f.dms[platformUserID] {
		out = append(out, s.msg)
	}
	return out
}

// Name implements channel.Channel. The fake stands in for Discord.
func (f *Fake) Name() string { return "discord" }

// Title implements channel.Channel.
func (f *Fake) Title() string { return "Discord" }

// LinkURL implements channel.Channel.
func (f *Fake) LinkURL(state, verifier, redirectURL string) string {
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"state": {state}, "redirect_uri": {redirectURL},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	return f.URL + "/authorize?" + q.Encode()
}

// authorize is the platform's sign-in: it consents at once, as the chosen
// account.
func (f *Fake) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("state") == "" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "state and PKCE are required", http.StatusBadRequest)
		return
	}
	to, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	code := random()
	f.mu.Lock()
	f.codes[code] = consent{account: f.next, challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri")}
	f.mu.Unlock()
	back := to.Query()
	back.Set("code", code)
	back.Set("state", q.Get("state"))
	to.RawQuery = back.Encode()
	http.Redirect(w, r, to.String(), http.StatusSeeOther) //nolint:gosec // a fake; the redirect is what the service under test asked for
}

// CompleteLink implements channel.Channel: each code works once, with the
// verifier and redirect URL it was issued for.
func (f *Fake) CompleteLink(_ context.Context, code, verifier, redirectURL string) (channel.Account, error) {
	f.mu.Lock()
	c, ok := f.codes[code]
	delete(f.codes, code)
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(verifier))
	if !ok || c.redirectURI != redirectURL || c.challenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
		return channel.Account{}, errors.New("channeltest: invalid_grant")
	}
	return c.account, nil
}

// HoldMessages stalls every message sent until release is called or its
// sender gives up, as a slow platform would.
func (f *Fake) HoldMessages() (release func()) {
	ch := make(chan struct{})
	f.mu.Lock()
	f.hold = ch
	f.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			f.mu.Lock()
			f.hold = nil
			f.mu.Unlock()
			close(ch)
		})
	}
}

// Held returns how many messages are stalled by HoldMessages.
func (f *Fake) Held() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held
}

// DirectMessage implements channel.Channel. A message with a Nonce already
// sent returns the message sent, as Discord's enforced nonces do.
func (f *Fake) DirectMessage(ctx context.Context, platformUserID string, m channel.Message) (channel.MessageRef, error) {
	if err := f.lockWhenReleased(ctx); err != nil {
		return channel.MessageRef{}, err
	}
	defer f.mu.Unlock()
	f.attempts[platformUserID]++
	if f.undeliverable[platformUserID] {
		return channel.MessageRef{}, channel.ErrUndeliverable
	}
	if f.broken[platformUserID] {
		return channel.MessageRef{}, errUnreachable
	}
	if ref, ok := f.nonces[m.Nonce]; ok && m.Nonce != "" {
		return ref, nil // as Discord does, the message already sent
	}
	f.sent++
	ref := channel.MessageRef{ConversationID: conversationPrefix + platformUserID, MessageID: strconv.Itoa(f.sent)}
	f.dms[platformUserID] = append(f.dms[platformUserID], sent{ref: ref, msg: m})
	if m.Nonce != "" {
		f.nonces[m.Nonce] = ref
	}
	return ref, nil
}

// UpdateMessage implements channel.Channel: it edits a direct message the
// fake sent.
func (f *Fake) UpdateMessage(ctx context.Context, ref channel.MessageRef, m channel.Message) error {
	if err := f.lockWhenReleased(ctx); err != nil {
		return err
	}
	defer f.mu.Unlock()
	platformUserID, ok := strings.CutPrefix(ref.ConversationID, conversationPrefix)
	f.attempts[platformUserID]++
	if f.broken[platformUserID] {
		return errUnreachable
	}
	for i, s := range f.dms[platformUserID] {
		if ok && s.ref == ref {
			f.dms[platformUserID][i].msg = m
			return nil
		}
	}
	return fmt.Errorf("channeltest: no message %+v", ref)
}

// conversationPrefix and the account's id make the conversation id of its
// direct messages.
const conversationPrefix = "dm-"

// errUnreachable is how a message fails while FailMessagesTo holds.
var errUnreachable = errors.New("channeltest: the platform can't be reached")

// lockWhenReleased locks the fake once HoldMessages releases messages, or
// fails when ctx ends first.
func (f *Fake) lockWhenReleased(ctx context.Context) error {
	f.mu.Lock()
	if hold := f.hold; hold != nil {
		f.held++
		f.mu.Unlock()
		select {
		case <-hold:
		case <-ctx.Done():
		}
		f.mu.Lock()
		f.held--
		if err := ctx.Err(); err != nil {
			f.mu.Unlock()
			return err
		}
	}
	return nil
}

// Run implements channel.Channel: the fake has no presses yet.
func (f *Fake) Run(ctx context.Context, _ func(context.Context, channel.Press)) error {
	<-ctx.Done()
	return nil
}

// Acknowledge implements channel.Channel.
func (f *Fake) Acknowledge(context.Context, channel.Press) error {
	return fmt.Errorf("channeltest: %w", errors.ErrUnsupported)
}

// Reply implements channel.Channel.
func (f *Fake) Reply(context.Context, channel.Press, channel.Message) error {
	return fmt.Errorf("channeltest: %w", errors.ErrUnsupported)
}

func random() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
