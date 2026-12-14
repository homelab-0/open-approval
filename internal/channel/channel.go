// Package channel is what open-approval needs of a Channel: an external
// messaging surface, such as Discord, where Approval Requests are announced
// to Reviewers and a Reviewer with a Linked Account may record a Decision.
//
// A Channel links a platform account to a Person, sends that account direct
// messages and edits them, and, while it runs, delivers the presses of the
// buttons it showed, normalized, for open-approval to authorize. Linked
// Accounts are stored generically, as (channel, platform user id) → Person,
// so every Channel shares the inbox's linking and unlinking.
package channel

import (
	"context"
	"errors"
)

// Channel is one messaging surface.
type Channel interface {
	// Name is the Channel's id in Linked Accounts, audit events and URLs,
	// such as "discord".
	Name() string
	// Title is how the inbox names it, such as "Discord".
	Title() string

	// LinkURL is where a Person goes to prove they hold a platform account:
	// the platform's own sign-in, which returns to redirectURL with a code
	// and the state, bound to the verifier by PKCE.
	LinkURL(state, verifier, redirectURL string) string
	// CompleteLink redeems the code from LinkURL's sign-in and returns the
	// account it proves. Nothing else from the platform is kept.
	CompleteLink(ctx context.Context, code, verifier, redirectURL string) (Account, error)

	// DirectMessage sends a private message to a platform account and says
	// where it landed, so it can be updated. ErrUndeliverable means the
	// platform refused it: the account doesn't accept the Channel's
	// messages.
	DirectMessage(ctx context.Context, platformUserID string, m Message) (MessageRef, error)
	// UpdateMessage edits a message sent before.
	UpdateMessage(ctx context.Context, ref MessageRef, m Message) error

	// Run connects to the platform and, until ctx ends, passes each press
	// of a button the Channel showed to handle, once authenticated as the
	// platform's and normalized. One replica runs it at a time.
	Run(ctx context.Context, handle func(context.Context, Press)) error
	// Acknowledge tells the platform a press is being handled, before
	// handling it.
	Acknowledge(ctx context.Context, p Press) error
	// Reply answers a press privately, to the presser alone.
	Reply(ctx context.Context, p Press, m Message) error
}

// Account is a platform account as linking proved it.
type Account struct {
	// PlatformUserID is the platform's stable id for the account, such as a
	// Discord user's numeric id.
	PlatformUserID string
	// MFA is whether the account had multi-factor authentication on when it
	// was linked.
	MFA bool
}

// Message is what a Channel shows a Person.
type Message struct {
	Text string
	// Buttons are offered beneath the text, in order.
	Buttons []Button
	// Nonce, if set, names a direct message across retries: sending again
	// with the same Nonce within minutes returns the message already sent
	// instead of sending a second. At most 25 characters.
	Nonce string
}

// Button is either a link, opened in the browser, or an action whose press
// comes back through Run carrying Handle.
type Button struct {
	Label string
	// URL makes the button a link.
	URL string
	// Handle is opaque to the platform: what a press of the button resolves
	// to is looked up from it.
	Handle string
}

// MessageRef identifies a message a Channel sent.
type MessageRef struct {
	ConversationID string
	MessageID      string
}

// Press is a press of a button, normalized.
type Press struct {
	Channel string
	// EventID is the platform's id for this press, for deduplication.
	EventID        string
	PlatformUserID string
	ConversationID string
	// Handle is the pressed button's.
	Handle string
	// ReplyToken carries what the platform needs to acknowledge and answer the
	// press, opaque to everything but the Channel.
	ReplyToken string
}

// ErrUndeliverable means the platform refused a direct message.
var ErrUndeliverable = errors.New("the platform refused the message")
