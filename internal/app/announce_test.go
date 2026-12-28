package app_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// bobsDiscord is the Discord account bob links, where he does.
const bobsDiscord = "100000000000000002"

// linkAs links the Person's Discord account from the inbox.
func linkAs(t *testing.T, oa *oatest.Instance, subject, platformUserID string) {
	t.Helper()
	oa.Channel.SignInAs(channel.Account{PlatformUserID: platformUserID, MFA: true})
	if got := linkDiscord(t, linkedAccountsPage(t, oa, subject)).Text("discord-account"); got != platformUserID {
		t.Fatalf("linking %s as %s: linked %q", subject, platformUserID, got)
	}
}

// about reports whether a message is about the request: it links to its
// page.
func about(m channel.Message, ref *gen.ApprovalRequestRef) bool {
	for _, b := range m.Buttons {
		if b.URL == oatest.PublicURL+requestPath(ref) {
			return true
		}
	}
	return false
}

// dmsAbout are the messages to the account about the request, as they now
// read.
func dmsAbout(oa *oatest.Instance, platformUserID string, ref *gen.ApprovalRequestRef) []channel.Message {
	var out []channel.Message
	for _, m := range oa.Channel.Messages(platformUserID) {
		if about(m, ref) {
			out = append(out, m)
		}
	}
	return out
}

// announcement waits for the one DM to the account about the request, and
// for its buttons to work, as they do by the time a person could press one.
func announcement(t *testing.T, oa *oatest.Instance, platformUserID string, ref *gen.ApprovalRequestRef) channel.Message {
	t.Helper()
	waitFor(t, func() bool {
		dms := dmsAbout(oa, platformUserID, ref)
		if len(dms) == 0 {
			return false
		}
		var handles []string
		for _, h := range verdictButtons(dms[len(dms)-1]) {
			handles = append(handles, h)
		}
		return oa.ButtonsLive(handles...)
	})
	dms := dmsAbout(oa, platformUserID, ref)
	if len(dms) != 1 {
		t.Fatalf("%d DMs about the request: %+v", len(dms), dms)
	}
	return dms[0]
}

func TestAcceptance_AnEligibleReviewerWithALinkedAccountGetsADMWithMetadataOnly(t *testing.T) {
	oa := oatest.Start(t, household)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	linkAs(t, oa, "bob-subject", bobsDiscord)
	gw := oa.Integration(gatewayToken)
	alices := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	bobs := pendingRef(t, authorize(gw, "bob-assistant", "dana-phone", "k2"))

	dm := announcement(t, oa, oatest.DiscordID, alices)
	for _, want := range []string{
		"Update a contact", "alice-assistant", "alice", "fakecrm.contacts.update", "Household CRM", "write",
		"alice, the Represented User", "2026-03-02 10:00 UTC",
	} {
		if !strings.Contains(dm.Text, want) {
			t.Errorf("the DM doesn't say %q:\n%s", want, dm.Text)
		}
	}
	if strings.Contains(dm.Text, "Dana") || strings.Contains(dm.Text, "Contact") {
		t.Errorf("the DM shows the preview:\n%s", dm.Text)
	}
	// Policy sets no channel_decisions, so the DM only links to the request.
	if len(dm.Buttons) != 1 || dm.Buttons[0].URL != oatest.PublicURL+requestPath(alices) || dm.Buttons[0].Handle != "" {
		t.Errorf("buttons = %+v", dm.Buttons)
	}

	// Each Reviewer hears only of what they may review.
	announcement(t, oa, bobsDiscord, bobs)
	if n := len(dmsAbout(oa, bobsDiscord, alices)); n != 0 {
		t.Errorf("bob, who can't review alice's request, got %d DMs about it", n)
	}
	if n := len(dmsAbout(oa, oatest.DiscordID, bobs)); n != 0 {
		t.Errorf("alice got %d DMs about bob's request", n)
	}
}

// verdictButtons are the message's Approve and Deny buttons, by label.
func verdictButtons(m channel.Message) map[string]string {
	out := map[string]string{}
	for _, b := range m.Buttons {
		if b.Handle != "" {
			out[b.Label] = b.Handle
		}
	}
	return out
}

func TestAcceptance_ApproveAndDenyAppearOnlyWhereEveryMatchingRuleAllowsChannelDecisions(t *testing.T) {
	for name, tc := range map[string]struct {
		policy  string
		buttons bool
	}{
		"the matching rule allows them": {withRule("    channel_decisions: true\n"), true},
		"no rule says":                  {household, false},
		"one of two matching rules doesn't": {replaceRules(`  - match: {action: "fakecrm.*"}
    channel_decisions: true
    requirements:
      - [represented_user]
  - match: {connection: conn-household-crm}
    requirements:
      - [represented_user]
`), false},
		"every matching rule allows them": {replaceRules(`  - match: {action: "fakecrm.*"}
    channel_decisions: true
    requirements:
      - [represented_user]
  - match: {connection: conn-household-crm}
    channel_decisions: true
    requirements:
      - [represented_user]
`), true},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, tc.policy)
			linkAs(t, oa, "alice-subject", oatest.DiscordID)
			ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
			dm := announcement(t, oa, oatest.DiscordID, ref)
			got := verdictButtons(dm)
			if !tc.buttons {
				if len(got) != 0 {
					t.Fatalf("buttons where Policy doesn't allow them: %+v", dm.Buttons)
				}
				return
			}
			if len(got) != 2 || got["Approve"] == "" || got["Deny"] == "" || got["Approve"] == got["Deny"] {
				t.Fatalf("buttons = %+v", dm.Buttons)
			}
			if !about(dm, ref) {
				t.Errorf("the link to the request is gone: %+v", dm.Buttons)
			}
		})
	}
}

// aliceAndBob need both alice, the Represented User, and bob, and let them
// decide in Discord.
var aliceAndBob = replaceRules(`  - match: {action: "fakecrm.*"}
    channel_decisions: true
    requirements:
      - [represented_user]
      - [bob]
`)

// editedTo waits for the one DM to the account about the request to say
// want, and returns it.
func editedTo(t *testing.T, oa *oatest.Instance, platformUserID string, ref *gen.ApprovalRequestRef, want string) channel.Message {
	t.Helper()
	waitFor(t, func() bool {
		dms := dmsAbout(oa, platformUserID, ref)
		return len(dms) > 0 && strings.Contains(dms[len(dms)-1].Text, want)
	})
	return announcement(t, oa, platformUserID, ref)
}

func TestAcceptance_EveryDMAboutARequestIsEditedAsItIsDecided(t *testing.T) {
	oa := oatest.Start(t, aliceAndBob)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	linkAs(t, oa, "bob-subject", bobsDiscord)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	for _, id := range []string{oatest.DiscordID, bobsDiscord} {
		if got := verdictButtons(announcement(t, oa, id, ref)); len(got) != 2 {
			t.Fatalf("%s's DM has buttons %+v", id, got)
		}
	}

	// alice's approval meets her requirement: she can't act again, and bob
	// is all it waits on.
	decide(t, oa, "alice-subject", ref, "approve")
	alices := editedTo(t, oa, oatest.DiscordID, ref, "You approved it.")
	if got := verdictButtons(alices); len(got) != 0 {
		t.Errorf("alice, who has decided, still has buttons %+v", got)
	}
	bobs := editedTo(t, oa, bobsDiscord, ref, "alice approved it.")
	if strings.Contains(bobs.Text, "alice, the Represented User") {
		t.Errorf("bob's DM still waits on alice:\n%s", bobs.Text)
	}
	if got := verdictButtons(bobs); len(got) != 2 {
		t.Errorf("bob, who may still decide, has buttons %+v", got)
	}

	decide(t, oa, "bob-subject", ref, "deny")
	for _, id := range []string{oatest.DiscordID, bobsDiscord} {
		dm := editedTo(t, oa, id, ref, "Denied.")
		if got := verdictButtons(dm); len(got) != 0 {
			t.Errorf("%s's DM about a denied request has buttons %+v", id, got)
		}
		if strings.Contains(dm.Text, "Waiting on") || strings.Contains(dm.Text, "Expires") {
			t.Errorf("%s's DM about a denied request:\n%s", id, dm.Text)
		}
		if !about(dm, ref) {
			t.Errorf("%s's DM lost its link: %+v", id, dm.Buttons)
		}
	}
}

func TestAcceptance_EveryDMAboutARequestIsEditedWhenItExpiresOrIsCancelled(t *testing.T) {
	for name, tc := range map[string]struct {
		end  func(t *testing.T, oa *oatest.Instance, gw *oatest.Client, ref *gen.ApprovalRequestRef)
		says string
	}{
		"expired": {func(t *testing.T, oa *oatest.Instance, _ *oatest.Client, _ *gen.ApprovalRequestRef) {
			oa.Clock.Advance(time.Hour)
		}, "Expired."},
		"cancelled": {func(t *testing.T, _ *oatest.Instance, gw *oatest.Client, ref *gen.ApprovalRequestRef) {
			if res := cancelAsIntegration(gw, ref.Id.String(), "c1"); res.Status != http.StatusOK {
				t.Fatalf("cancelling: %d %s", res.Status, res.Body)
			}
		}, "Cancelled: Cancelled by the Integration."},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, withRule("    channel_decisions: true\n"), sweeping())
			linkAs(t, oa, "alice-subject", oatest.DiscordID)
			gw := oa.Integration(gatewayToken)
			ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
			announcement(t, oa, oatest.DiscordID, ref)

			tc.end(t, oa, gw, ref)
			dm := editedTo(t, oa, oatest.DiscordID, ref, tc.says)
			if got := verdictButtons(dm); len(got) != 0 {
				t.Errorf("buttons left on a request that can't be decided: %+v", got)
			}
		})
	}
}

// attemptsReach waits for the fake to have been asked n times to message
// the account.
func attemptsReach(t *testing.T, oa *oatest.Instance, platformUserID string, n int) {
	t.Helper()
	waitFor(t, func() bool { return oa.Channel.Attempts(platformUserID) >= n })
	if got := oa.Channel.Attempts(platformUserID); got != n {
		t.Fatalf("%d attempts to message %s, want %d", got, platformUserID, n)
	}
}

// quietFor checks that nothing more is sent to the account for a while.
func quietFor(t *testing.T, oa *oatest.Instance, platformUserID string, attempts int) {
	t.Helper()
	time.Sleep(600 * time.Millisecond) // a few of the announcer's polls
	if got := oa.Channel.Attempts(platformUserID); got != attempts {
		t.Fatalf("%d attempts to message %s, want still %d", got, platformUserID, attempts)
	}
}

func TestAcceptance_ADiscordOutageDelaysAnnouncementsWithBackoffAndNeverChangesARequest(t *testing.T) {
	oa := oatest.Start(t, household)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	sent := oa.Channel.Attempts(oatest.DiscordID) // the link's confirmation
	restore := oa.Channel.FailMessagesTo(oatest.DiscordID)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))

	// The first try fails; the next waits 5 seconds, the one after 10.
	attemptsReach(t, oa, oatest.DiscordID, sent+1)
	oa.Clock.Advance(4 * time.Second)
	quietFor(t, oa, oatest.DiscordID, sent+1)
	oa.Clock.Advance(time.Second)
	attemptsReach(t, oa, oatest.DiscordID, sent+2)
	assertPending(t, gw, ref)
	// An outage is not alice refusing DMs.
	if inboxPage(t, oa, "alice-subject").Has("channel-unreachable-discord") {
		t.Error("an outage says Discord can't reach alice")
	}

	// What happens to the request meanwhile doesn't hurry the next try.
	linkAs(t, oa, "bob-subject", bobsDiscord)
	quietFor(t, oa, oatest.DiscordID, sent+2)

	restore()
	oa.Clock.Advance(9 * time.Second)
	quietFor(t, oa, oatest.DiscordID, sent+2)
	oa.Clock.Advance(time.Second)
	announcement(t, oa, oatest.DiscordID, ref)
	assertPending(t, gw, ref)
	if !strings.Contains(oa.Logs(), "channel message failed") {
		t.Error("the failures aren't logged")
	}
}

func TestAcceptance_ARequestSettledWhileDiscordIsDownIsNeverAnnounced(t *testing.T) {
	oa := oatest.Start(t, household)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	sent := oa.Channel.Attempts(oatest.DiscordID)
	restore := oa.Channel.FailMessagesTo(oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	attemptsReach(t, oa, oatest.DiscordID, sent+1)

	// alice decides in the inbox while Discord is down.
	decide(t, oa, "alice-subject", ref, "approve")
	restore()
	oa.Clock.Advance(10 * time.Minute)
	quietFor(t, oa, oatest.DiscordID, sent+1)
	if n := len(dmsAbout(oa, oatest.DiscordID, ref)); n != 0 {
		t.Errorf("%d DMs about a request settled before Discord came back", n)
	}
}

// outcomeDMs are the messages to the account about the claim's Outcome, as
// they now read.
func outcomeDMs(oa *oatest.Instance, platformUserID string, claim gen.Authorization) []channel.Message {
	var out []channel.Message
	for _, m := range oa.Channel.Messages(platformUserID) {
		for _, b := range m.Buttons {
			if b.URL == oatest.PublicURL+"/outcomes/"+claim.Id.String() {
				out = append(out, m)
			}
		}
	}
	return out
}

func TestAcceptance_TheRepresentedUserIsToldInDiscordOfAnUnknownOutcome(t *testing.T) {
	for name, unknown := range map[string]func(t *testing.T, oa *oatest.Instance, gw *oatest.Client, claim gen.Authorization){
		"reported unknown": func(t *testing.T, _ *oatest.Instance, gw *oatest.Client, claim gen.Authorization) {
			if res := reportOutcome(gw, claim, "unknown", "o1"); res.Status != http.StatusOK {
				t.Fatalf("reporting unknown: %d %s", res.Status, res.Body)
			}
		},
		"never reported": func(t *testing.T, oa *oatest.Instance, _ *oatest.Client, _ gen.Authorization) {
			oa.Clock.Advance(5 * time.Minute)
		},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, household, sweeping())
			linkAs(t, oa, "alice-subject", oatest.DiscordID)
			linkAs(t, oa, "bob-subject", bobsDiscord)
			gw := oa.Integration(gatewayToken)
			ref := reusableRequest(t, oa, gw)
			claim := allowed(t, authorize(gw, "alice-assistant", "doubtful", "k1"))

			unknown(t, oa, gw, claim)
			waitFor(t, func() bool { return len(outcomeDMs(oa, oatest.DiscordID, claim)) > 0 })
			dm := outcomeDMs(oa, oatest.DiscordID, claim)[0]
			for _, want := range []string{"alice-assistant", "fakecrm.contacts.update", "Household CRM", "write"} {
				if !strings.Contains(dm.Text, want) {
					t.Errorf("the DM doesn't say %q:\n%s", want, dm.Text)
				}
			}
			if strings.Contains(dm.Text, "Dana") || strings.Contains(dm.Text, "Contact") {
				t.Errorf("the DM shows the preview:\n%s", dm.Text)
			}
			if len(dm.Buttons) != 1 {
				t.Errorf("buttons = %+v", dm.Buttons)
			}

			// Settling it edits the DM; it is sent once, and only to alice.
			settleFrom(t, oa, "alice-subject", ref, claim, "executed")
			waitFor(t, func() bool {
				dms := outcomeDMs(oa, oatest.DiscordID, claim)
				return len(dms) == 1 && strings.Contains(dms[0].Text, "Settled: it happened.")
			})
			if n := len(outcomeDMs(oa, bobsDiscord, claim)); n != 0 {
				t.Errorf("bob got %d DMs about alice's Outcome", n)
			}
		})
	}
}

func TestAcceptance_APersonDiscordCantReachIsToldInTheInbox(t *testing.T) {
	oa := oatest.Start(t, household)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	sent := oa.Channel.Attempts(oatest.DiscordID)
	if p := inboxPage(t, oa, "alice-subject"); p.Has("channel-unreachable-discord") {
		t.Fatalf("a notice before anything failed:\n%s", p.Text("channel-unreachable-discord"))
	}

	// alice stops taking DMs from the bot after linking.
	accept := oa.Channel.RefuseMessagesTo(oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	attemptsReach(t, oa, oatest.DiscordID, sent+1)
	waitFor(t, func() bool { return inboxPage(t, oa, "alice-subject").Has("channel-unreachable-discord") })
	for path, page := range map[string]*oatest.Page{"/": inboxPage(t, oa, "alice-subject"), "/linked-accounts": linkedAccountsPage(t, oa, "alice-subject")} {
		if got := page.Text("channel-unreachable-discord"); !strings.Contains(got, "Discord can't reach you") || !strings.Contains(got, "direct messages") {
			t.Errorf("%s: the notice says %q", path, got)
		}
	}
	if p := inboxPage(t, oa, "bob-subject"); p.Has("channel-unreachable-discord") {
		t.Error("bob is told alice's Discord can't be reached")
	}

	// Once she takes DMs again, the retry reaches her and the notice goes.
	accept()
	oa.Clock.Advance(5 * time.Second)
	announcement(t, oa, oatest.DiscordID, ref)
	waitFor(t, func() bool { return !inboxPage(t, oa, "alice-subject").Has("channel-unreachable-discord") })
	if linkedAccountsPage(t, oa, "alice-subject").Has("channel-unreachable-discord") {
		t.Error("the Linked accounts page still says Discord can't reach alice")
	}
}

func TestAcceptance_AnEditAboutAFinalRequestIsRetriedForAboutAnHour(t *testing.T) {
	oa := oatest.Start(t, withRule("    channel_decisions: true\n"))
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	announcement(t, oa, oatest.DiscordID, ref)
	sent := oa.Channel.Attempts(oatest.DiscordID)

	// Discord goes down as alice decides in the inbox: the edit is tried
	// for about an hour, then left; the press-time check guards what it
	// shows.
	restore := oa.Channel.FailMessagesTo(oatest.DiscordID)
	decide(t, oa, "alice-subject", ref, "deny")
	const tries = 16
	for n := 1; n <= tries; n++ {
		attemptsReach(t, oa, oatest.DiscordID, sent+n)
		oa.Clock.Advance(5 * time.Minute)
	}
	quietFor(t, oa, oatest.DiscordID, sent+tries)
	restore()
	oa.Clock.Advance(time.Hour)
	quietFor(t, oa, oatest.DiscordID, sent+tries)
}

func TestConcurrent_ReplicasSendAndEditEachDMOnce(t *testing.T) {
	oa := oatest.Start(t, withRule("    channel_decisions: true\n"))
	replica := oa.Replica()
	linkAs(t, oa, "alice-subject", oatest.DiscordID)

	// While one replica's send is in flight, the other polls and finds it
	// taken.
	release := oa.Channel.HoldMessages()
	ref := pendingRef(t, authorize(replica.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	waitFor(t, func() bool { return oa.Channel.Held() == 1 })
	time.Sleep(600 * time.Millisecond) // a few polls of each replica
	if n := oa.Channel.Held(); n != 1 {
		t.Errorf("%d sends of one message in flight", n)
	}
	release()
	announcement(t, oa, oatest.DiscordID, ref)

	// The same holds for edits.
	release = oa.Channel.HoldMessages()
	decide(t, oa, "alice-subject", ref, "deny")
	waitFor(t, func() bool { return oa.Channel.Held() == 1 })
	time.Sleep(600 * time.Millisecond)
	if n := oa.Channel.Held(); n != 1 {
		t.Errorf("%d edits of one message in flight", n)
	}
	release()
	editedTo(t, oa, oatest.DiscordID, ref, "Denied.")
	if got := oa.Channel.Attempts(oatest.DiscordID); got != 3 {
		t.Errorf("%d attempts, want the link's confirmation, the DM and its edit", got)
	}
}

func TestAcceptance_DMsFollowLinkingUnlinkingAndThePolicy(t *testing.T) {
	oa := oatest.Start(t, withRule("    channel_decisions: true\n"), reloading())
	linkAs(t, oa, "bob-subject", bobsDiscord)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))

	// alice links after the request arrives, and is told of it.
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	if got := verdictButtons(announcement(t, oa, oatest.DiscordID, ref)); len(got) != 2 {
		t.Fatalf("alice's buttons = %+v", got)
	}
	if n := len(dmsAbout(oa, bobsDiscord, ref)); n != 0 {
		t.Fatalf("bob, no Reviewer yet, got %d DMs", n)
	}

	// The Policy makes bob a Reviewer too.
	writePolicy(t, oa, "tenant.yaml", aliceAndBob)
	if got := verdictButtons(announcement(t, oa, bobsDiscord, ref)); len(got) != 2 {
		t.Errorf("bob's buttons = %+v", got)
	}

	// A Policy without channel_decisions takes the buttons away, and one
	// with it gives them back.
	writePolicy(t, oa, "tenant.yaml", strings.Replace(aliceAndBob, "    channel_decisions: true\n", "", 1))
	waitFor(t, func() bool { return len(verdictButtons(announcement(t, oa, bobsDiscord, ref))) == 0 })
	writePolicy(t, oa, "tenant.yaml", aliceAndBob)
	waitFor(t, func() bool { return len(verdictButtons(announcement(t, oa, bobsDiscord, ref))) == 2 })

	// Once alice unlinks, her account can't act, so it loses its buttons.
	linkedAccountsPage(t, oa, "alice-subject").Form("unlink-discord").Submit()
	waitFor(t, func() bool { return len(verdictButtons(announcement(t, oa, oatest.DiscordID, ref))) == 0 })
	if !about(announcement(t, oa, oatest.DiscordID, ref), ref) {
		t.Error("alice's DM lost its link")
	}
}

func TestAcceptance_AnOutcomeSettledWhileDiscordIsDownIsNeverAnnounced(t *testing.T) {
	// bob reviews alice's requests, so alice hears only of the Outcome.
	oa := oatest.Start(t, replaceRules("  - match: {action: \"fakecrm.*\"}\n    requirements:\n      - [bob]\n"))
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "ask", "ask"))
	decideAs(t, oa, "bob-subject", ref, "approve", map[string]string{"shape": "named-reusable"})
	claim := allowed(t, authorize(gw, "alice-assistant", "doubtful", "k1"))
	sent := oa.Channel.Attempts(oatest.DiscordID)

	restore := oa.Channel.FailMessagesTo(oatest.DiscordID)
	reportOutcome(gw, claim, "unknown", "o1")
	attemptsReach(t, oa, oatest.DiscordID, sent+1)
	settleFrom(t, oa, "alice-subject", ref, claim, "not-executed")
	restore()
	oa.Clock.Advance(10 * time.Minute)
	quietFor(t, oa, oatest.DiscordID, sent+1)
	if n := len(outcomeDMs(oa, oatest.DiscordID, claim)); n != 0 {
		t.Errorf("%d DMs about an Outcome settled before Discord came back", n)
	}
}

func TestAcceptance_AFirstDMGoesOnlyToSomeoneStillAReviewer(t *testing.T) {
	oa := oatest.Start(t, aliceAndBob, reloading())
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	linkAs(t, oa, "bob-subject", bobsDiscord)
	sent := oa.Channel.Attempts(bobsDiscord)
	restore := oa.Channel.FailMessagesTo(bobsDiscord)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	attemptsReach(t, oa, bobsDiscord, sent+1)

	// While bob's first DM waits to be retried, the Policy stops making him a
	// Reviewer.
	writePolicy(t, oa, "tenant.yaml", withRule("    channel_decisions: true\n"))
	waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 2 })
	restore()
	oa.Clock.Advance(10 * time.Minute)
	quietFor(t, oa, bobsDiscord, sent+1)
	if n := len(dmsAbout(oa, bobsDiscord, ref)); n != 0 {
		t.Errorf("bob, no longer a Reviewer, got %d DMs about the request", n)
	}
}

// failingToRecordSends makes every record of a sent message fail, as a
// dropped database connection would after the Channel took the message,
// until the returned func is called.
func failingToRecordSends(t *testing.T, oa *oatest.Instance) (recover func()) {
	t.Helper()
	if err := oa.AsDatabaseAdmin(`
CREATE FUNCTION test_fail_record() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$;
CREATE TRIGGER test_fail_record BEFORE UPDATE OF sent_version ON channel_messages FOR EACH ROW EXECUTE FUNCTION test_fail_record();`); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := oa.AsDatabaseAdmin(`DROP TRIGGER test_fail_record ON channel_messages; DROP FUNCTION test_fail_record();`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAcceptance_ARetryAfterTheChannelTookTheDMSendsNoSecond(t *testing.T) {
	oa := oatest.Start(t, withRule("    channel_decisions: true\n"))
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	sent := oa.Channel.Attempts(oatest.DiscordID)
	recover := failingToRecordSends(t, oa)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	waitFor(t, func() bool { return oa.Channel.Attempts(oatest.DiscordID) >= sent+2 }) // taken, not recorded, tried again
	recover()

	// The next try is recorded, and finds the message Discord already took.
	tried := oa.Channel.Attempts(oatest.DiscordID)
	waitFor(t, func() bool { return oa.Channel.Attempts(oatest.DiscordID) > tried })
	announcement(t, oa, oatest.DiscordID, ref)
	decide(t, oa, "alice-subject", ref, "deny")
	editedTo(t, oa, oatest.DiscordID, ref, "Denied.")
}

func TestAcceptance_AnnouncingSkipsWhatRetentionHasDeleted(t *testing.T) {
	oa := oatest.Start(t, household, sweeping(), retaining())
	linkAs(t, oa, "alice-subject", oatest.DiscordID)

	// The deployment runs without Discord for a while, so nothing reads its
	// trail, and retention deletes a settled Outcome's claim.
	off := oa.RestartWithoutChannel()
	gw := off.Integration(gatewayToken)
	ref := reusableRequest(t, off, gw)
	claim := allowed(t, authorize(gw, "alice-assistant", "doubtful", "k1"))
	reportOutcome(gw, claim, "unknown", "o1")
	settleFrom(t, off, "alice-subject", ref, claim, "executed")
	off.Clock.Advance(100 * 24 * time.Hour)
	waitFor(t, func() bool { return gw.Get("/v1/approval-requests/"+ref.Id.String()).Status == http.StatusNotFound })

	// With Discord back, reading those events doesn't stop what follows.
	on := oa.Restart("")
	fresh := pendingRef(t, authorize(on.Integration(gatewayToken), "alice-assistant", "fresh", "k2"))
	announcement(t, on, oatest.DiscordID, fresh)
	if n := len(outcomeDMs(on, oatest.DiscordID, claim)); n != 0 {
		t.Errorf("%d DMs about a deleted Outcome", n)
	}
}

func TestAcceptance_AnnouncingWorksWithASingleDatabaseConnection(t *testing.T) {
	base := oatest.Start(t, household, oatest.WithoutChannel())
	sep := "?"
	if strings.Contains(base.DatabaseURL, "?") {
		sep = "&"
	}
	oa := oatest.Start(t, household, oatest.WithIssuer(base.Issuer), oatest.WithDatabase(base.DatabaseURL+sep+"pool_max_conns=1"))
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	announcement(t, oa, oatest.DiscordID, ref)
}

func TestAnnouncement_CreationAfterReconciliationDoesNotEditTheMessage(t *testing.T) {
	oa := oatest.Start(t, withRule("    channel_decisions: true\n"))
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "contact", "k1"))
	announcement(t, oa, oatest.DiscordID, ref)
	// A link or Reviewer change can reconcile the row before the event
	// reader reaches its creation. Reproduce that ordering deterministically.
	if err := oa.AsDatabaseAdmin(`UPDATE channel_cursors SET seq = (
		SELECT seq - 1 FROM audit_events WHERE type = 'approval_request.created' AND approval_request_id = $1
	) WHERE tenant = 'household'`, ref.Id); err != nil {
		t.Fatal(err)
	}
	quietFor(t, oa, oatest.DiscordID, 2)
}
