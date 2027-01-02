package announce

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/channel"
)

// whenLayout writes times in messages, which can't show them relative to
// when they are read.
const whenLayout = "2006-01-02 15:04 UTC"

// pastTense says what a Decision did.
var pastTense = map[approval.Verdict]string{approval.Approve: "approved", approval.Deny: "denied"}

// finalWords say how a request that is no longer pending ended, unless it
// was cancelled, which says why.
var finalWords = map[approval.State]string{
	approval.StateApproved: "Approved.",
	approval.StateDenied:   "Denied.",
	approval.StateExpired:  "Expired.",
}

// requestMessage is the message to the Person, a Reviewer, about a request:
// its metadata, never its preview, how it has been decided, a link to its
// page and, given their handles by verdict, Approve and Deny buttons.
func requestMessage(a approval.Announcement, person string, buttonHandles map[approval.Verdict]string, publicURL *url.URL) channel.Message {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n", a.Title)
	who := a.RuntimeID
	if a.RepresentedUser != "" {
		who += ", for " + a.RepresentedUser + ","
	}
	fmt.Fprintf(&b, "%s asks to run %s on %s.\n", who, a.ActionID, a.ConnectionLabel)
	fmt.Fprintf(&b, "Permission: %s\n", a.Permission)
	for _, d := range a.Decisions {
		who := d.Reviewer
		if who == person {
			who = "You"
		}
		fmt.Fprintf(&b, "%s %s it.\n", who, pastTense[d.Verdict])
	}
	switch a.State {
	case approval.StatePending:
		if len(a.Waiting) > 0 {
			fmt.Fprintf(&b, "Waiting on: %s\n", strings.Join(a.Waiting, "; "))
		}
		fmt.Fprintf(&b, "Expires %s", a.ExpiresAt.UTC().Format(whenLayout))
	case approval.StateCancelled:
		if a.Reason != "" {
			fmt.Fprintf(&b, "Cancelled: %s", a.Reason)
		} else {
			b.WriteString("Cancelled.")
		}
	default:
		b.WriteString(finalWords[a.State])
	}
	buttons := []channel.Button{{Label: "Open the request", URL: publicURL.JoinPath("requests", a.ID.String()).String()}} //nolint:gosec // a UUID has no path separators
	if h, ok := buttonHandles[approval.Approve]; ok {
		buttons = append(buttons, channel.Button{Label: "Approve", Handle: h})
	}
	if h, ok := buttonHandles[approval.Deny]; ok {
		buttons = append(buttons, channel.Button{Label: "Deny", Handle: h})
	}
	return channel.Message{Text: strings.TrimSpace(b.String()), Buttons: buttons}
}

// decisionMessage confirms to a Linked Account a Decision recorded from it,
// with a link to where its owner can unlink it should they not have made
// it.
func decisionMessage(a approval.Announcement, verdict approval.Verdict, publicURL *url.URL) channel.Message {
	var b strings.Builder
	fmt.Fprintf(&b, "You %s **%s** from this account", pastTense[verdict], a.Title)
	if verdict == approval.Approve {
		b.WriteString(", for just this call")
	}
	b.WriteString(".\n")
	who := a.RuntimeID
	if a.RepresentedUser != "" {
		who += ", for " + a.RepresentedUser + ","
	}
	fmt.Fprintf(&b, "%s asked to run %s on %s.\n", who, a.ActionID, a.ConnectionLabel)
	b.WriteString("If it wasn't you, unlink this account on the Linked accounts page, and revoke the Grants decided from it.")
	return channel.Message{
		Text:    b.String(),
		Buttons: []channel.Button{{Label: "Linked accounts", URL: publicURL.JoinPath("linked-accounts").String()}},
	}
}

// outcomeMessage is the message to a Represented User about an Invocation
// whose Outcome is unknown, and a link to where it is settled.
func outcomeMessage(o approval.OutcomePage, publicURL *url.URL) channel.Message {
	var b strings.Builder
	if o.Unsettled {
		fmt.Fprintf(&b, "**No one knows whether this ran · %s**\n", o.ActionID)
	} else {
		fmt.Fprintf(&b, "**Outcome settled · %s**\n", o.ActionID)
	}
	source := "Grant"
	if o.Source == "policy" {
		source = "Policy"
	}
	fmt.Fprintf(&b, "Allowed by %s · %s requested %s on %s at %s.\n", source, o.RuntimeID, o.ActionID, o.ConnectionLabel, o.AuthorizedAt.UTC().Format(whenLayout))
	fmt.Fprintf(&b, "Permission: %s\n", o.Permission)
	switch {
	case o.Unsettled:
		b.WriteString("The same call is refused until someone settles whether it happened.")
	case o.Outcome == approval.Executed:
		b.WriteString("Settled: it happened.")
	default:
		b.WriteString("Settled: it didn't happen.")
	}
	return channel.Message{
		Text:    b.String(),
		Buttons: []channel.Button{{Label: "Open the Outcome", URL: publicURL.JoinPath("outcomes", o.AuthorizationID.String()).String()}}, //nolint:gosec // a UUID has no path separators
	}
}
