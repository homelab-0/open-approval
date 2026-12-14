package app_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// pressAs presses a button the account was sent, as its user would in
// Discord, and returns the press and the private reply it gets.
func pressAs(t *testing.T, oa *oatest.Instance, platformUserID, handle string) (channel.Press, channel.Message) {
	t.Helper()
	p := oa.Channel.NewPress(platformUserID, handle)
	reply, err := oa.Channel.Deliver(p)
	if err != nil {
		t.Fatalf("pressing %q as %s: %v", handle, platformUserID, err)
	}
	return p, reply
}

// mustJSON is v as JSON, to compare decoded events.
func mustJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

// channelDecisions lets the household decide its fake-CRM calls in Discord.
var channelDecisions = withRule("    channel_decisions: true\n")

func TestAcceptance_AReviewerApprovesJustThisCallFromDiscord(t *testing.T) {
	oa := oatest.Start(t, channelDecisions)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	dm := announcement(t, oa, oatest.DiscordID, ref)

	p, reply := pressAs(t, oa, oatest.DiscordID, verdictButtons(dm)["Approve"])
	if !strings.Contains(reply.Text, "Approved") || !strings.Contains(reply.Text, "just this call") {
		t.Errorf("the reply says %q", reply.Text)
	}
	if !oa.Channel.Acknowledged(p.EventID) {
		t.Error("the press wasn't acknowledged")
	}

	// It issued exact per-call, for the default 15 minutes, used once.
	issued := eventsOfType(oa.AuditEvents(), "grant.issued")
	if len(issued) != 1 {
		t.Fatalf("%d grant.issued events", len(issued))
	}
	data := issued[0]["data"].(map[string]any)
	if data["shape"] != "exact" || data["one_time"] != "true" || data["expires_at"] != oatest.Epoch.Add(15*time.Minute).Format(time.RFC3339) {
		t.Errorf("grant.issued data = %v", data)
	}
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))

	// The Decision says where it came from.
	recorded := eventsOfType(oa.AuditEvents(), "decision.recorded")
	linked := eventsOfType(oa.AuditEvents(), "linked_account.linked")
	if len(recorded) != 1 || len(linked) != 1 {
		t.Fatalf("%d decision.recorded and %d linked_account.linked events", len(recorded), len(linked))
	}
	want := map[string]any{
		"via": "discord", "platform_user_id": oatest.DiscordID, "interaction_id": p.EventID,
		"conversation_id": p.ConversationID, "linked_account_id": linked[0]["data"].(map[string]any)["linked_account_id"],
	}
	if got := recorded[0]["provenance"].(map[string]any); mustJSON(got) != mustJSON(want) {
		t.Errorf("provenance = %v, want %v", got, want)
	}
	if !strings.Contains(requestPage(t, oa, "alice-subject", ref).Body, "via discord") {
		t.Error("the request page doesn't say the Decision came from Discord")
	}
	editedTo(t, oa, oatest.DiscordID, ref, "You approved it.")
}

func TestAcceptance_AReviewerDeniesFromDiscord(t *testing.T) {
	oa := oatest.Start(t, channelDecisions)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	dm := announcement(t, oa, oatest.DiscordID, ref)

	if _, reply := pressAs(t, oa, oatest.DiscordID, verdictButtons(dm)["Deny"]); reply.Text != "Denied." {
		t.Errorf("the reply says %q", reply.Text)
	}
	if s := status(t, gw, ref); s.State != gen.Denied {
		t.Errorf("the request is %s", s.State)
	}
	editedTo(t, oa, oatest.DiscordID, ref, "You denied it.")
}

func TestAcceptance_AnApprovalFromDiscordThatOthersMustJoinSaysWhatItWaitsOn(t *testing.T) {
	oa := oatest.Start(t, aliceAndBob)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	dm := announcement(t, oa, oatest.DiscordID, ref)
	if _, reply := pressAs(t, oa, oatest.DiscordID, verdictButtons(dm)["Approve"]); !strings.Contains(reply.Text, "still waits on: bob") {
		t.Errorf("the reply says %q", reply.Text)
	}
}

func TestAcceptance_APressThatCantDecideIsRefusedAndDecidesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		policy string
		// before happens between the DM and the press. The DM's edits fail
		// from then on, so the button pressed is the one first shown.
		before func(t *testing.T, oa *oatest.Instance, ref *gen.ApprovalRequestRef)
		// presser presses the button; alice's account unless set.
		presser string
		says    string
		// refused is the decision.refused code recorded; none if empty.
		refused string
	}{
		"the button is out of date": {aliceAndBob, func(t *testing.T, oa *oatest.Instance, ref *gen.ApprovalRequestRef) {
			decide(t, oa, "bob-subject", ref, "approve")
			editedTo(t, oa, oatest.DiscordID, ref, "bob approved it.")
		}, "", "out of date", ""},
		"another account presses it": {channelDecisions, func(t *testing.T, oa *oatest.Instance, _ *gen.ApprovalRequestRef) {
			linkAs(t, oa, "bob-subject", bobsDiscord)
		}, bobsDiscord, "isn't the linked account", "not_linked"},
		"alice has unlinked the account": {channelDecisions, func(t *testing.T, oa *oatest.Instance, _ *gen.ApprovalRequestRef) {
			oa.Channel.FailMessagesTo(oatest.DiscordID)
			linkedAccountsPage(t, oa, "alice-subject").Form("unlink-discord").Submit()
		}, "", "isn't the linked account", "not_linked"},
		"the Policy changed since": {channelDecisions, func(t *testing.T, oa *oatest.Instance, _ *gen.ApprovalRequestRef) {
			oa.Channel.FailMessagesTo(oatest.DiscordID)
			writePolicy(t, oa, "tenant.yaml", withRule("    channel_decisions: true\n    pending_lifetime: 2h\n"))
			waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "policy.loaded")) == 2 })
		}, "", "changed since", "changed"},
		"the request expired": {channelDecisions, func(t *testing.T, oa *oatest.Instance, ref *gen.ApprovalRequestRef) {
			oa.Channel.FailMessagesTo(oatest.DiscordID)
			oa.Clock.Advance(time.Hour)
			waitFor(t, func() bool { return len(eventsOfType(oa.AuditEvents(), "approval_request.expired")) == 1 })
		}, "", "no longer pending. It was expired.", "not_pending"},
		"alice has decided in the inbox": {aliceAndBob, func(t *testing.T, oa *oatest.Instance, ref *gen.ApprovalRequestRef) {
			oa.Channel.FailMessagesTo(oatest.DiscordID)
			decide(t, oa, "alice-subject", ref, "approve")
		}, "", "already decided", ""},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, tc.policy, reloading(), sweeping())
			linkAs(t, oa, "alice-subject", oatest.DiscordID)
			gw := oa.Integration(gatewayToken)
			ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
			approve := verdictButtons(announcement(t, oa, oatest.DiscordID, ref))["Approve"]
			tc.before(t, oa, ref)
			decided := len(eventsOfType(oa.AuditEvents(), "decision.recorded"))
			refusals := len(eventsOfType(oa.AuditEvents(), "decision.refused"))

			presser := tc.presser
			if presser == "" {
				presser = oatest.DiscordID
			}
			p, reply := pressAs(t, oa, presser, approve)
			if !strings.Contains(reply.Text, tc.says) {
				t.Errorf("the reply says %q, want it to say %q", reply.Text, tc.says)
			}
			if n := len(eventsOfType(oa.AuditEvents(), "decision.recorded")); n != decided {
				t.Errorf("%d Decisions recorded, want %d", n, decided)
			}

			// The refusal is on the record, saying where the press came from.
			refused := eventsOfType(oa.AuditEvents(), "decision.refused")[refusals:]
			if tc.refused == "" {
				if len(refused) != 0 {
					t.Errorf("refusals recorded: %v", refused)
				}
				return
			}
			if len(refused) != 1 || refused[0]["code"] != tc.refused {
				t.Fatalf("refusals recorded: %v, want one %s", refused, tc.refused)
			}
			prov, _ := refused[0]["provenance"].(map[string]any)
			if prov["via"] != "discord" || prov["platform_user_id"] != presser || prov["interaction_id"] != p.EventID {
				t.Errorf("the refusal's provenance = %v", prov)
			}
		})
	}
}

func TestAcceptance_APressDeliveredTwiceIsHandledOnce(t *testing.T) {
	oa := oatest.Start(t, aliceAndBob)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	p, _ := pressAs(t, oa, oatest.DiscordID, verdictButtons(announcement(t, oa, oatest.DiscordID, ref))["Approve"])

	if err := oa.Channel.Send(p); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := oa.Channel.Acknowledgements(p.EventID); n != 1 {
		t.Errorf("the press was handled %d times", n)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "decision.recorded")); n != 1 {
		t.Errorf("%d Decisions recorded", n)
	}
}

func TestAcceptance_APressThatCantBeAcknowledgedDecidesNothing(t *testing.T) {
	oa := oatest.Start(t, channelDecisions)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))
	approve := verdictButtons(announcement(t, oa, oatest.DiscordID, ref))["Approve"]

	// Discord has told alice the press failed, so it mustn't count.
	restore := oa.Channel.FailAcknowledgements()
	if err := oa.Channel.Send(oa.Channel.NewPress(oatest.DiscordID, approve)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return strings.Contains(oa.Logs(), "acknowledging a press failed") })
	time.Sleep(300 * time.Millisecond) // for anything the press would go on to do
	if n := len(eventsOfType(oa.AuditEvents(), "decision.recorded")); n != 0 {
		t.Fatalf("%d Decisions recorded from a press that failed", n)
	}

	// She presses again.
	restore()
	approveFromDiscord(t, oa, oatest.DiscordID, ref)
}

// confirmations are the DMs to the account confirming Decisions recorded
// from it: they link to the Linked accounts page.
func confirmations(oa *oatest.Instance, platformUserID string) []channel.Message {
	var out []channel.Message
	for _, m := range oa.Channel.Messages(platformUserID) {
		for _, b := range m.Buttons {
			if b.URL == oatest.PublicURL+"/linked-accounts" {
				out = append(out, m)
			}
		}
	}
	return out
}

func TestAcceptance_EachDecisionFromAnAccountIsConfirmedByDM(t *testing.T) {
	oa := oatest.Start(t, channelDecisions)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	gw := oa.Integration(gatewayToken)
	fromDiscord := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	inInbox := pendingRef(t, authorize(gw, "alice-assistant", "sam-phone", "k2"))
	pressAs(t, oa, oatest.DiscordID, verdictButtons(announcement(t, oa, oatest.DiscordID, fromDiscord))["Deny"])
	decide(t, oa, "alice-subject", inInbox, "deny")

	waitFor(t, func() bool { return len(confirmations(oa, oatest.DiscordID)) > 0 })
	quietFor(t, oa, oatest.DiscordID, oa.Channel.Attempts(oatest.DiscordID))
	got := confirmations(oa, oatest.DiscordID)
	if len(got) != 1 {
		t.Fatalf("%d confirmations, want one, for the Decision from Discord", len(got))
	}
	for _, want := range []string{"You denied", "Update a contact", "alice-assistant", "If it wasn't you", "unlink"} {
		if !strings.Contains(got[0].Text, want) {
			t.Errorf("the confirmation doesn't say %q:\n%s", want, got[0].Text)
		}
	}
}

// approveFromDiscord approves the request from the account's DM about it.
func approveFromDiscord(t *testing.T, oa *oatest.Instance, platformUserID string, ref *gen.ApprovalRequestRef) {
	t.Helper()
	if _, reply := pressAs(t, oa, platformUserID, verdictButtons(announcement(t, oa, platformUserID, ref))["Approve"]); !strings.Contains(reply.Text, "Approved") {
		t.Fatalf("approving from Discord: %q", reply.Text)
	}
}

func TestAcceptance_UnlinkingCanRevokeEveryGrantDecidedFromTheAccount(t *testing.T) {
	for name, tc := range map[string]struct{ subject, form string }{
		"alice herself":       {"alice-subject", "unlink-revoke-discord"},
		"bob, a Tenant admin": {"bob-subject", "unlink-revoke-person-alice-discord"},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, strings.Replace(channelDecisions, "admins: [alice]", "admins: [alice, bob]", 1))
			linkAs(t, oa, "alice-subject", oatest.DiscordID)
			gw := oa.Integration(gatewayToken)
			fromDiscord := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
			approveFromDiscord(t, oa, oatest.DiscordID, fromDiscord)
			inInbox := pendingRef(t, authorize(gw, "alice-assistant", "sam-phone", "k2"))
			decide(t, oa, "alice-subject", inInbox, "approve")

			page := linkedAccountsPage(t, oa, tc.subject).Form(tc.form).Submit()
			if page.URL.Path != "/linked-accounts" {
				t.Fatalf("after unlinking and revoking: %d at %s\n%s", page.Status, page.URL, page.Body)
			}
			if linkedAccountsPage(t, oa, "alice-subject").Has("discord-account") {
				t.Error("the account is still linked")
			}
			revoked := eventsOfType(oa.AuditEvents(), "grant.revoked")
			if len(revoked) != 1 || revoked[0]["approval_request_id"] != fromDiscord.Id.String() {
				t.Fatalf("grant.revoked events = %v", revoked)
			}
			// The Grant from Discord no longer allows its call; the inbox's
			// still does.
			pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k3"))
			allowed(t, authorize(gw, "alice-assistant", "sam-phone", "k4"))
		})
	}
}

func TestAcceptance_PlainUnlinkingRevokesNothing(t *testing.T) {
	oa := oatest.Start(t, channelDecisions)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	gw := oa.Integration(gatewayToken)
	approveFromDiscord(t, oa, oatest.DiscordID, pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1")))

	linkedAccountsPage(t, oa, "alice-subject").Form("unlink-discord").Submit()
	if n := len(eventsOfType(oa.AuditEvents(), "grant.revoked")); n != 0 {
		t.Errorf("%d Grants revoked by a plain unlink", n)
	}
	allowed(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
}

func TestConcurrent_AnApprovalPressedWhileTheAccountIsUnlinkedAndRevokedLeavesNoGrant(t *testing.T) {
	oa := oatest.Start(t, channelDecisions)
	linkAs(t, oa, "alice-subject", oatest.DiscordID)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k1"))
	approve := verdictButtons(announcement(t, oa, oatest.DiscordID, ref))["Approve"]
	unlink := linkedAccountsPage(t, oa, "alice-subject").Form("unlink-revoke-discord")

	pressed := make(chan error, 1)
	go func() {
		_, err := oa.Channel.Deliver(oa.Channel.NewPress(oatest.DiscordID, approve))
		pressed <- err
	}()
	unlink.Submit()
	if err := <-pressed; err != nil {
		t.Fatal(err)
	}

	// Whichever went first, no Grant decided from the account survives.
	pendingRef(t, authorize(gw, "alice-assistant", "dana-phone", "k2"))
}

// runsTheChannel reports whether the instance has said it runs Discord.
func runsTheChannel(oa *oatest.Instance) bool {
	return strings.Contains(oa.Logs(), `"msg":"running the channel","channel":"discord"`)
}

func TestConcurrent_OneReplicaRunsTheChannelAndAnotherTakesOver(t *testing.T) {
	oa := oatest.Start(t, channelDecisions)
	replica := oa.Replica()
	waitFor(t, func() bool { return oa.Channel.Runners() == 1 })
	time.Sleep(500 * time.Millisecond)
	if n := oa.Channel.Runners(); n != 1 {
		t.Fatalf("%d replicas run the Channel", n)
	}
	leader, other := oa, replica
	if !runsTheChannel(oa) {
		leader, other = replica, oa
	}
	if !runsTheChannel(leader) || runsTheChannel(other) {
		t.Fatal("the logs don't say which replica runs the Channel")
	}

	// The leader goes away for an update; the other takes over, and presses
	// reach it.
	leader.Stop()
	waitFor(t, func() bool { return runsTheChannel(other) && oa.Channel.Runners() == 1 })
	linkAs(t, other, "alice-subject", oatest.DiscordID)
	approveFromDiscord(t, other, oatest.DiscordID, pendingRef(t, authorize(other.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1")))
}
