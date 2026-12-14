package app_test

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/oidctest"
)

// linkedAccountsPage signs subject in and opens the Linked accounts page.
func linkedAccountsPage(t *testing.T, oa *oatest.Instance, subject string) *oatest.Page {
	t.Helper()
	b := oa.Browser(t)
	b.SignIn(subject)
	return b.Get("/linked-accounts")
}

// linkDiscord presses "Link Discord" on the page and follows the flow back.
func linkDiscord(t *testing.T, page *oatest.Page) *oatest.Page {
	t.Helper()
	form := page.Form("link-discord")
	if form == nil {
		t.Fatalf("no Link Discord form: %d\n%s", page.Status, page.Body)
	}
	return form.Submit()
}

func TestAcceptance_APersonLinksDiscordFromTheInbox(t *testing.T) {
	oa := oatest.Start(t, household)
	page := linkDiscord(t, linkedAccountsPage(t, oa, "alice-subject"))

	const id = oatest.DiscordID
	if page.Status != http.StatusOK || page.URL.Path != "/linked-accounts" {
		t.Fatalf("after linking: %d at %s\n%s", page.Status, page.URL, page.Body)
	}
	if got := page.Text("discord-account"); got != id {
		t.Errorf("linked account = %q, want %s", got, id)
	}
	if got := page.Text("discord-mfa"); got != "On" {
		t.Errorf("MFA = %q", got)
	}
	if page.Has("link-discord") || !page.Has("unlink-discord") {
		t.Error("a linked account still offers linking, or no unlinking")
	}
	// The confirmation reached the account before the link was made.
	if dms := oa.Channel.Messages(id); len(dms) != 1 || !strings.Contains(dms[0].Text, "alice") ||
		!strings.Contains(dms[0].Text, oatest.PublicURL+"/linked-accounts") {
		t.Errorf("confirmation DMs = %+v", dms)
	}
	linked := eventsOfType(oa.AuditEvents(), "linked_account.linked")
	if len(linked) != 1 {
		t.Fatalf("linked_account.linked events = %v", linked)
	}
	ev := linked[0]
	data := ev["data"].(map[string]any)
	if ev["actor"].(map[string]any)["id"] != "alice" || data["channel"] != "discord" || data["platform_user_id"] != id ||
		data["mfa"] != "true" || data["person"] != "alice" {
		t.Errorf("linked_account.linked = %v", ev)
	}
}

func TestAcceptance_LinkingAfterAnOldSignInAsksForAFreshOneFirst(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	oa.Clock.Advance(16 * time.Minute)

	// Pressing Link Discord goes back to the issuer, asking it to sign the
	// Person in again unless it did so in the last 15 minutes.
	login := b.Get("/linked-accounts").Form("link-discord").Submit()
	if login.Form("login") == nil {
		t.Fatalf("linking after an old sign-in didn't ask for a new one: %d at %s\n%s", login.Status, login.URL, login.Body)
	}
	starts := oa.Issuer.Authorizations()
	if got := starts[len(starts)-1].Get("max_age"); got != "900" {
		t.Errorf("max_age = %q, want 900", got)
	}
	if dms := oa.Channel.Messages(oatest.DiscordID); len(dms) != 0 {
		t.Errorf("DMs before the fresh sign-in = %+v", dms)
	}

	back := login.Form("login").Set("subject", "alice-subject").Submit()
	if back.URL.Path != "/linked-accounts" || !back.Has("continue-discord") {
		t.Fatalf("after signing in again: %d at %s\n%s", back.Status, back.URL, back.Body)
	}
	page := back.Form("continue-discord").Submit()
	if got := page.Text("discord-account"); got != oatest.DiscordID {
		t.Fatalf("after continuing, linked account = %q\n%s", got, page.Body)
	}
}

func TestAcceptance_LinkingIsRefusedWhenTheIssuerWontSignThePersonInAgain(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithIssuerOptions(oidctest.IgnoringMaxAge()))
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	oa.Clock.Advance(16 * time.Minute)

	login := b.Get("/linked-accounts").Form("link-discord").Submit()
	back := login.Form("login").Set("subject", "alice-subject").Submit()
	if back.URL.Path != "/linked-accounts" || !back.Has("reauth-ignored") || back.Has("continue-discord") {
		t.Fatalf("after an issuer kept the old sign-in: %d at %s\n%s", back.Status, back.URL, back.Body)
	}
	// Linking again still finds the sign-in old.
	if again := back.Form("link-discord").Submit(); again.Form("login") == nil {
		t.Errorf("linking with an old sign-in went on: %d at %s", again.Status, again.URL)
	}
	if dms := oa.Channel.Messages(oatest.DiscordID); len(dms) != 0 {
		t.Errorf("DMs = %+v", dms)
	}
}

// Acceptance: a token without auth_time doesn't prove a recent sign-in,
// since the issuer may have reused an old session. Linking asks for one with
// max_age, which obliges the issuer to say when; one that still won't can't
// link.
func TestAcceptance_AnIssuerThatGivesNoAuthTimeCantVouchForARecentSignIn(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithIssuerOptions(oidctest.WithoutAuthTime()))
	b := oa.Browser(t)
	b.SignIn("alice-subject")

	login := b.Get("/linked-accounts").Form("link-discord").Submit()
	if login.Form("login") == nil {
		t.Fatalf("linking right after a sign-in with no auth_time didn't ask for a new one: %d at %s\n%s", login.Status, login.URL, login.Body)
	}
	starts := oa.Issuer.Authorizations()
	if got := starts[len(starts)-1].Get("max_age"); got != "900" {
		t.Errorf("max_age = %q, want 900", got)
	}
	back := login.Form("login").Set("subject", "alice-subject").Submit()
	if back.URL.Path != "/linked-accounts" || !back.Has("reauth-ignored") || back.Has("continue-discord") {
		t.Fatalf("after a re-auth with no auth_time: %d at %s\n%s", back.Status, back.URL, back.Body)
	}
	if dms := oa.Channel.Messages(oatest.DiscordID); len(dms) != 0 {
		t.Errorf("DMs = %+v", dms)
	}
}

func TestAcceptance_LinkingRefusesAnAccountWithoutMFA(t *testing.T) {
	oa := oatest.Start(t, household)
	oa.Channel.SignInAs(channel.Account{PlatformUserID: oatest.DiscordID, MFA: false})
	page := linkDiscord(t, linkedAccountsPage(t, oa, "alice-subject"))

	if page.Status != http.StatusForbidden || !page.Has("mfa-required") {
		t.Fatalf("linking an account without MFA: %d\n%s", page.Status, page.Body)
	}
	if dms := oa.Channel.Messages(oatest.DiscordID); len(dms) != 0 {
		t.Errorf("DMs to a refused account = %+v", dms)
	}
	refused := eventsOfType(oa.AuditEvents(), "linked_account.link_refused")
	if len(refused) != 1 || refused[0]["code"] != "mfa_required" ||
		refused[0]["data"].(map[string]any)["platform_user_id"] != oatest.DiscordID {
		t.Fatalf("link_refused events = %v", refused)
	}
	if len(eventsOfType(oa.AuditEvents(), "linked_account.linked")) != 0 {
		t.Error("an account without MFA was linked")
	}
	if p := linkedAccountsPage(t, oa, "alice-subject"); !p.Has("link-discord") {
		t.Errorf("after the refusal the page offers no Link Discord:\n%s", p.Body)
	}
}

func TestAcceptance_AnOperatorCanAllowAccountsWithoutMFA(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_DISCORD_REQUIRE_MFA", "false"))
	oa.Channel.SignInAs(channel.Account{PlatformUserID: oatest.DiscordID, MFA: false})
	page := linkDiscord(t, linkedAccountsPage(t, oa, "alice-subject"))
	if page.Text("discord-account") != oatest.DiscordID || page.Text("discord-mfa") != "Off" {
		t.Fatalf("linking without MFA when allowed: %d\n%s", page.Status, page.Body)
	}
	ev := eventsOfType(oa.AuditEvents(), "linked_account.linked")
	if len(ev) != 1 || ev[0]["data"].(map[string]any)["mfa"] != "false" {
		t.Errorf("linked events = %v", ev)
	}
}

func TestAcceptance_ADiscordAccountLinksToOnePersonOnly(t *testing.T) {
	oa := oatest.Start(t, household)
	linkDiscord(t, linkedAccountsPage(t, oa, "alice-subject"))

	page := linkDiscord(t, linkedAccountsPage(t, oa, "bob-subject"))
	if page.Status != http.StatusConflict || !page.Has("account-taken") {
		t.Fatalf("linking an account linked to someone else: %d\n%s", page.Status, page.Body)
	}
	if strings.Contains(page.Body, "alice") {
		t.Error("the refusal says whose account it is")
	}
	if dms := oa.Channel.Messages(oatest.DiscordID); len(dms) != 1 {
		t.Errorf("DMs = %+v, want alice's confirmation only", dms)
	}
	refused := eventsOfType(oa.AuditEvents(), "linked_account.link_refused")
	if len(refused) != 1 || refused[0]["code"] != "account_taken" || refused[0]["actor"].(map[string]any)["id"] != "bob" {
		t.Fatalf("link_refused events = %v", refused)
	}
	if got := linkedAccountsPage(t, oa, "alice-subject").Text("discord-account"); got != oatest.DiscordID {
		t.Errorf("alice's link after bob's attempt = %q", got)
	}
}

func TestAcceptance_APersonLinksOneAccountPerChannel(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	linkDiscord(t, b.Get("/linked-accounts"))

	// The page no longer offers linking; a hand-made request is refused.
	const second = "100000000000000002"
	oa.Channel.SignInAs(channel.Account{PlatformUserID: second, MFA: true})
	page := b.PostForm("/linked-accounts/discord/link", url.Values{}, oatest.PublicURL)
	if page.Status != http.StatusConflict || !page.Has("already-linked") {
		t.Fatalf("linking a second Discord account: %d\n%s", page.Status, page.Body)
	}
	if dms := oa.Channel.Messages(second); len(dms) != 0 {
		t.Errorf("DMs to the second account = %+v", dms)
	}
	refused := eventsOfType(oa.AuditEvents(), "linked_account.link_refused")
	if len(refused) != 1 || refused[0]["code"] != "already_linked" {
		t.Fatalf("link_refused events = %v", refused)
	}
	if got := b.Get("/linked-accounts").Text("discord-account"); got != oatest.DiscordID {
		t.Errorf("linked account = %q", got)
	}
}

func TestAcceptance_LinkingTheSameAccountAgainIsAlreadyLinked(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	linkDiscord(t, b.Get("/linked-accounts"))
	page := b.PostForm("/linked-accounts/discord/link", url.Values{}, oatest.PublicURL)
	if page.Status != http.StatusConflict || !page.Has("already-linked") {
		t.Fatalf("linking her own account again: %d\n%s", page.Status, page.Body)
	}
}

// Acceptance: two People linking the same Discord account at once end with
// one link. Alice's link waits on its confirmation while Bob's, past the
// checks, waits on hers to commit; then hers completes and his is refused.
func TestAcceptance_ConcurrentLinksOfOneAccountLinkOnce(t *testing.T) {
	oa := oatest.Start(t, household)
	var callbacks []string
	var browsers []*oatest.Browser
	for _, subject := range []string{"alice-subject", "bob-subject"} {
		b := oa.Browser(t)
		b.SignIn(subject)
		browsers = append(browsers, b)
		callbacks = append(callbacks, b.Get("/linked-accounts").Form("link-discord").SubmitUntil("/linked-accounts/discord/callback"))
	}
	release := oa.Channel.HoldMessages()
	defer release()
	pages := make([]*oatest.Page, 2)
	var wg sync.WaitGroup
	wg.Go(func() { pages[0] = browsers[0].Get(callbacks[0]) })
	waitFor(t, func() bool { return oa.Channel.Held() == 1 })
	wg.Go(func() { pages[1] = browsers[1].Get(callbacks[1]) })
	waitFor(t, func() bool { return oa.AsDatabaseAdmin(waitingOnALock) == nil })
	release()
	wg.Wait()

	if pages[0].Text("discord-account") != oatest.DiscordID {
		t.Errorf("alice's link ended at %d:\n%s", pages[0].Status, pages[0].Body)
	}
	if pages[1].Status != http.StatusConflict || !pages[1].Has("account-taken") {
		t.Errorf("bob's link ended at %d:\n%s", pages[1].Status, pages[1].Body)
	}
	events := oa.AuditEvents()
	if linked, refused := eventsOfType(events, "linked_account.linked"), eventsOfType(events, "linked_account.link_refused"); len(linked) != 1 ||
		len(refused) != 1 || refused[0]["code"] != "account_taken" {
		t.Fatalf("linked %v, refused %v", linked, refused)
	}
	if dms := oa.Channel.Messages(oatest.DiscordID); len(dms) != 1 {
		t.Errorf("DMs = %+v", dms)
	}
}

// waitingOnALock fails unless some session is waiting on a lock.
const waitingOnALock = `DO $$ BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock') THEN RAISE EXCEPTION 'none waiting'; END IF;
END $$`

func TestAcceptance_LinkingFinishesOnlyOnceTheConfirmationArrives(t *testing.T) {
	oa := oatest.Start(t, household)
	oa.Channel.RefuseMessagesTo(oatest.DiscordID)
	page := linkDiscord(t, linkedAccountsPage(t, oa, "alice-subject"))

	if page.Status != http.StatusConflict || !page.Has("dm-undeliverable") || !strings.Contains(page.Text("dm-undeliverable"), "direct messages") {
		t.Fatalf("linking an account that can't be messaged: %d\n%s", page.Status, page.Body)
	}
	refused := eventsOfType(oa.AuditEvents(), "linked_account.link_refused")
	if len(refused) != 1 || refused[0]["code"] != "dm_undeliverable" {
		t.Fatalf("link_refused events = %v", refused)
	}
	if len(eventsOfType(oa.AuditEvents(), "linked_account.linked")) != 0 {
		t.Error("an account that can't be messaged was linked")
	}
	if p := linkedAccountsPage(t, oa, "alice-subject"); !p.Has("link-discord") || p.Has("discord-account") {
		t.Errorf("after the refusal:\n%s", p.Body)
	}
}

func TestAcceptance_AConfirmationThatFailsToSendLinksNothing(t *testing.T) {
	oa := oatest.Start(t, household)
	oa.Channel.FailMessagesTo(oatest.DiscordID)
	page := linkDiscord(t, linkedAccountsPage(t, oa, "alice-subject"))
	if page.Status != http.StatusServiceUnavailable || !page.Has("dm-failed") {
		t.Fatalf("linking when the confirmation can't be sent: %d\n%s", page.Status, page.Body)
	}
	refused := eventsOfType(oa.AuditEvents(), "linked_account.link_refused")
	if len(refused) != 1 || refused[0]["code"] != "dm_failed" {
		t.Fatalf("link_refused events = %v", refused)
	}
	if len(eventsOfType(oa.AuditEvents(), "linked_account.linked")) != 0 {
		t.Error("linked without a confirmation")
	}
}

func TestAcceptance_APersonUnlinksTheirAccount(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	page := linkDiscord(t, b.Get("/linked-accounts")).Form("unlink-discord").Submit()

	if page.URL.Path != "/linked-accounts" || page.Has("discord-account") || !page.Has("link-discord") {
		t.Fatalf("after unlinking: %d at %s\n%s", page.Status, page.URL, page.Body)
	}
	unlinked := eventsOfType(oa.AuditEvents(), "linked_account.unlinked")
	if len(unlinked) != 1 || unlinked[0]["actor"].(map[string]any)["id"] != "alice" ||
		unlinked[0]["data"].(map[string]any)["platform_user_id"] != oatest.DiscordID {
		t.Fatalf("unlinked events = %v", unlinked)
	}
	if dms := oa.Channel.Messages(oatest.DiscordID); len(dms) != 1 {
		t.Errorf("DMs = %+v, want the link's confirmation only", dms)
	}
	// Both events name the Linked Account, which Channel Decisions will cite.
	linked := eventsOfType(oa.AuditEvents(), "linked_account.linked")
	if id := unlinked[0]["data"].(map[string]any)["linked_account_id"]; id == nil || id == "" ||
		len(linked) != 1 || linked[0]["data"].(map[string]any)["linked_account_id"] != id {
		t.Errorf("linked %v and unlinked %v name different Linked Accounts", linked, unlinked)
	}
	// The account is free again, for anyone.
	if got := linkDiscord(t, linkedAccountsPage(t, oa, "bob-subject")).Text("discord-account"); got != oatest.DiscordID {
		t.Errorf("relinking an unlinked account: %q", got)
	}
}

func TestAcceptance_AnAdminUnlinksSomeoneElsesAccount(t *testing.T) {
	oa := oatest.Start(t, household)
	linkDiscord(t, linkedAccountsPage(t, oa, "bob-subject"))

	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	page := alice.Get("/linked-accounts")
	if got := page.Text("person-bob-discord"); !strings.Contains(got, oatest.DiscordID) {
		t.Fatalf("an admin's page lists bob's account as %q\n%s", got, page.Body)
	}
	page = page.Form("unlink-person-bob-discord").Submit()
	if page.URL.Path != "/linked-accounts" || page.Has("person-bob-discord") {
		t.Fatalf("after unlinking bob's account: %d at %s\n%s", page.Status, page.URL, page.Body)
	}
	unlinked := eventsOfType(oa.AuditEvents(), "linked_account.unlinked")
	if len(unlinked) != 1 || unlinked[0]["actor"].(map[string]any)["id"] != "alice" ||
		unlinked[0]["data"].(map[string]any)["person"] != "bob" {
		t.Fatalf("unlinked events = %v", unlinked)
	}
	if p := linkedAccountsPage(t, oa, "bob-subject"); p.Has("discord-account") {
		t.Errorf("bob still sees a linked account:\n%s", p.Body)
	}
	// Bob's Activity includes what was done to his account.
	if rows := activityRows(t, alice.Get("/activity?person=bob&type=linked_account.unlinked")); len(rows) != 1 {
		t.Errorf("bob's unlinked events on Activity = %v", rows)
	}
}

func TestAcceptance_OnlyAnAdminOrThePersonUnlinksAnAccount(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	form := linkDiscord(t, b.Get("/linked-accounts")).Form("unlink-discord")
	if form == nil {
		t.Fatal("no Unlink form")
	}
	action := form.Action()

	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	if bob.Get("/linked-accounts").Has("person-alice-discord") {
		t.Error("bob sees someone else's account")
	}
	page := bob.PostForm(action, url.Values{}, oatest.PublicURL)
	if page.Status != http.StatusNotFound {
		t.Fatalf("a member unlinking alice's account: %d\n%s", page.Status, page.Body)
	}
	if got := b.Get("/linked-accounts").Text("discord-account"); got != oatest.DiscordID {
		t.Errorf("alice's account after bob's attempt = %q", got)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "linked_account.unlinked")); n != 0 {
		t.Errorf("%d unlinked events", n)
	}
}

func TestAcceptance_UnlinkingTwiceChangesNothing(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	form := linkDiscord(t, b.Get("/linked-accounts")).Form("unlink-discord")
	form.Submit()
	if page := form.Submit(); page.Status != http.StatusConflict || !page.Has("not-linked") {
		t.Fatalf("unlinking again: %d\n%s", page.Status, page.Body)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "linked_account.unlinked")); n != 1 {
		t.Errorf("%d unlinked events", n)
	}
}

func TestAcceptance_WithNoDiscordKeysThereIsNothingToLink(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithoutChannel())
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	if page := b.Get("/linked-accounts"); page.Status != http.StatusOK || page.Has("link-discord") || !page.Has("no-channels") {
		t.Fatalf("Linked accounts with no Channel: %d\n%s", page.Status, page.Body)
	}
	if page := b.PostForm("/linked-accounts/discord/link", url.Values{}, oatest.PublicURL); page.Status != http.StatusNotFound {
		t.Errorf("linking Discord with no keys: %d", page.Status)
	}
	if logs := oa.Logs(); strings.Contains(strings.ToLower(logs), "discord") {
		t.Errorf("the service complained about Discord:\n%s", logs)
	}
}

// Acceptance: removing the Discord keys stops new links but keeps the ones
// made visible and unlinkable.
func TestAcceptance_LinksOutliveTheirChannelsKeys(t *testing.T) {
	oa := oatest.Start(t, household)
	linkDiscord(t, linkedAccountsPage(t, oa, "alice-subject"))
	oa.Channel.SignInAs(channel.Account{PlatformUserID: "100000000000000002", MFA: true})
	if got := linkDiscord(t, linkedAccountsPage(t, oa, "bob-subject")).Text("discord-account"); got != "100000000000000002" {
		t.Fatalf("bob's link = %q", got)
	}
	oa = oa.RestartWithoutChannel()

	page := linkedAccountsPage(t, oa, "alice-subject")
	if page.Text("discord-account") != oatest.DiscordID || page.Has("link-discord") || !page.Has("unlink-discord") {
		t.Fatalf("alice's page with the keys removed:\n%s", page.Body)
	}
	if !page.Has("unlink-person-bob-discord") {
		t.Errorf("an admin can't unlink bob's account with the keys removed:\n%s", page.Body)
	}
	if page = page.Form("unlink-discord").Submit(); page.Has("discord-account") {
		t.Fatalf("after unlinking with the keys removed: %d\n%s", page.Status, page.Body)
	}
	if page.Has("link-discord") || !page.Has("no-channels") {
		t.Errorf("with nothing left to show:\n%s", page.Body)
	}
}

func TestAcceptance_DiscordKeysTurnOnLinkingThroughDiscord(t *testing.T) {
	dir := t.TempDir()
	secret, token := filepath.Join(dir, "secret"), filepath.Join(dir, "token")
	for path, value := range map[string]string{secret: "discord-secret\n", token: "bot-token\n"} {
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oa := oatest.Start(t, household, oatest.WithoutChannel(),
		oatest.WithEnv("OA_DISCORD_CLIENT_ID", "1234567890"),
		oatest.WithEnv("OA_DISCORD_CLIENT_SECRET_FILE", secret),
		oatest.WithEnv("OA_DISCORD_BOT_TOKEN_FILE", token))
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	page := b.Get("/linked-accounts")
	form := page.Form("link-discord")
	if form == nil {
		t.Fatalf("no Link Discord with keys:\n%s", page.Body)
	}
	if csp := page.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "https://discord.com") {
		t.Errorf("CSP doesn't let the form go on to Discord: %s", csp)
	}
	to, err := url.Parse(form.SubmitUntil("/oauth2/authorize"))
	if err != nil {
		t.Fatal(err)
	}
	q := to.Query()
	if to.Host != "discord.com" || q.Get("client_id") != "1234567890" || q.Get("scope") != "identify" ||
		q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("state") == "" || q.Get("redirect_uri") != oatest.PublicURL+"/linked-accounts/discord/callback" {
		t.Errorf("Link Discord goes to %s", to)
	}
}

// startLink signs subject in and presses Link Discord, stopping where
// Discord sends the browser back, and returns that callback URL.
func startLink(t *testing.T, oa *oatest.Instance, subject string) (*oatest.Browser, string) {
	t.Helper()
	b := oa.Browser(t)
	b.SignIn(subject)
	return b, b.Get("/linked-accounts").Form("link-discord").SubmitUntil("/linked-accounts/discord/callback")
}

// withQuery returns rawURL with one query parameter set.
func withQuery(t *testing.T, rawURL, key, value string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func TestAcceptance_AMisusedLinkCallbackLinksNothing(t *testing.T) {
	for name, misuse := range map[string]func(t *testing.T, oa *oatest.Instance) *oatest.Page{
		"a wrong state": func(t *testing.T, oa *oatest.Instance) *oatest.Page {
			b, callback := startLink(t, oa, "alice-subject")
			return b.Get(withQuery(t, callback, "state", "forged"))
		},
		"another session's link": func(t *testing.T, oa *oatest.Instance) *oatest.Page {
			_, callback := startLink(t, oa, "alice-subject")
			bob := oa.Browser(t)
			bob.SignIn("bob-subject")
			return bob.Get(callback)
		},
		"a link left too long": func(t *testing.T, oa *oatest.Instance) *oatest.Page {
			b, callback := startLink(t, oa, "alice-subject")
			oa.Clock.Advance(11 * time.Minute)
			return b.Get(callback)
		},
		"a sign-in grown old meanwhile": func(t *testing.T, oa *oatest.Instance) *oatest.Page {
			b := oa.Browser(t)
			b.SignIn("alice-subject")
			oa.Clock.Advance(14 * time.Minute)
			callback := b.Get("/linked-accounts").Form("link-discord").SubmitUntil("/linked-accounts/discord/callback")
			oa.Clock.Advance(2 * time.Minute)
			return b.Get(callback)
		},
		"a refusal at Discord": func(t *testing.T, oa *oatest.Instance) *oatest.Page {
			b, callback := startLink(t, oa, "alice-subject")
			return b.Get(withQuery(t, callback, "error", "access_denied"))
		},
		"a forged code": func(t *testing.T, oa *oatest.Instance) *oatest.Page {
			b, callback := startLink(t, oa, "alice-subject")
			return b.Get(withQuery(t, callback, "code", "forged"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, household)
			page := misuse(t, oa)
			if page.Status != http.StatusBadRequest || !page.Has("link-failed") {
				t.Fatalf("%d\n%s", page.Status, page.Body)
			}
			if n := len(eventsOfType(oa.AuditEvents(), "linked_account.linked")); n != 0 {
				t.Errorf("%d links", n)
			}
			if dms := oa.Channel.Messages(oatest.DiscordID); len(dms) != 0 {
				t.Errorf("DMs = %+v", dms)
			}
		})
	}
}

func TestAcceptance_ALinkCallbackCompletesOnce(t *testing.T) {
	oa := oatest.Start(t, household)
	b, callback := startLink(t, oa, "alice-subject")

	// Someone else's attempt doesn't spend the link.
	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	bob.Get(callback)
	if got := b.Get(callback).Text("discord-account"); got != oatest.DiscordID {
		t.Fatalf("alice's own callback after bob's: %q", got)
	}
	if again := b.Get(callback); again.Status != http.StatusBadRequest || !again.Has("link-failed") {
		t.Errorf("the callback again: %d\n%s", again.Status, again.Body)
	}
	if n := len(eventsOfType(oa.AuditEvents(), "linked_account.linked")); n != 1 {
		t.Errorf("%d links", n)
	}
}

func TestAcceptance_StartingALinkTakesAFormFromTheInbox(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	if page := b.PostForm("/linked-accounts/discord/link", url.Values{}, "https://evil.example"); page.Status != http.StatusForbidden {
		t.Fatalf("a cross-site link start: %d at %s", page.Status, page.URL)
	}
}
