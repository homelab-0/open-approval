// Package channeltest is a fake Channel for in-process tests. It stands in
// for Discord: its sign-in sends the browser straight back with a code for
// whichever account the test chose, checking PKCE as Discord would, and it
// records the direct messages it is asked to send, as they are edited. A
// test presses the buttons it sent, as a Gateway would deliver the press to
// the replica running the Channel, and reads the private replies.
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
	"time"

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
	runners       []func(context.Context, channel.Press)
	presses       int
	acks          map[string]int
	ackFails      bool
	replies       map[string]chan channel.Message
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
		acks: map[string]int{}, replies: map[string]chan channel.Message{},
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

// Run implements channel.Channel: until ctx ends, presses go to handle.
func (f *Fake) Run(ctx context.Context, handle func(context.Context, channel.Press)) error {
	f.mu.Lock()
	f.runners = append(f.runners, handle)
	i := len(f.runners) - 1
	f.mu.Unlock()
	<-ctx.Done()
	f.mu.Lock()
	f.runners[i] = nil
	f.mu.Unlock()
	return nil
}

// Runners returns how many replicas are running the fake now.
func (f *Fake) Runners() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.runners {
		if r != nil {
			n++
		}
	}
	return n
}

// NewPress is a press, by the account's user, of a button carrying handle
// in their direct messages, with an interaction id of its own.
func (f *Fake) NewPress(platformUserID, handle string) channel.Press {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.presses++
	id := fmt.Sprintf("interaction-%d", f.presses)
	return channel.Press{
		Channel: f.Name(), EventID: id, PlatformUserID: platformUserID,
		ConversationID: conversationPrefix + platformUserID, Handle: handle, ReplyToken: id,
	}
}

// pressWait bounds how long Deliver waits for a replica to run the fake,
// and then for its reply.
const pressWait = 5 * time.Second

// Deliver hands the press to the replica running the fake, as the
// platform delivers each press once, and returns the private reply to it.
// Delivering the same press again is the platform delivering it twice.
func (f *Fake) Deliver(p channel.Press) (channel.Message, error) {
	f.mu.Lock()
	reply, ok := f.replies[p.ReplyToken]
	if !ok {
		reply = make(chan channel.Message, 1)
		f.replies[p.ReplyToken] = reply
	}
	f.mu.Unlock()
	if err := f.Send(p); err != nil {
		return channel.Message{}, err
	}
	select {
	case m := <-reply:
		return m, nil
	case <-time.After(pressWait):
		return channel.Message{}, fmt.Errorf("channeltest: no reply to %s", p.EventID)
	}
}

// Send hands the press to the replica running the fake without waiting
// for a reply.
func (f *Fake) Send(p channel.Press) error {
	deadline := time.Now().Add(pressWait)
	for {
		f.mu.Lock()
		var handle func(context.Context, channel.Press)
		for _, r := range f.runners {
			if r != nil {
				handle = r
			}
		}
		if _, ok := f.replies[p.ReplyToken]; !ok {
			f.replies[p.ReplyToken] = make(chan channel.Message, 1)
		}
		f.mu.Unlock()
		if handle != nil {
			go handle(context.Background(), p)
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("channeltest: no replica runs the Channel")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Acknowledged reports whether the press was acknowledged.
func (f *Fake) Acknowledged(eventID string) bool { return f.Acknowledgements(eventID) > 0 }

// Acknowledgements returns how many times the press was acknowledged.
func (f *Fake) Acknowledgements(eventID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.acks[eventID]
}

// FailAcknowledgements makes acknowledging presses fail, as when the
// platform has given up on them, until restore is called.
func (f *Fake) FailAcknowledgements() (restore func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ackFails = true
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.ackFails = false
	}
}

// Acknowledge implements channel.Channel.
func (f *Fake) Acknowledge(_ context.Context, p channel.Press) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ackFails {
		return errors.New("channeltest: the interaction has expired")
	}
	f.acks[p.ReplyToken]++
	return nil
}

// Reply implements channel.Channel: the press's reply, once acknowledged.
func (f *Fake) Reply(_ context.Context, p channel.Press, m channel.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply, ok := f.replies[p.ReplyToken]
	if !ok || f.acks[p.ReplyToken] == 0 {
		return fmt.Errorf("channeltest: a reply to %s, which wasn't acknowledged", p.EventID)
	}
	select {
	case reply <- m:
	default:
		return fmt.Errorf("channeltest: a second reply to %s", p.EventID)
	}
	return nil
}

func random() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
