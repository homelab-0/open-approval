package discord_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/channel/discord"
)

const (
	clientID     = "1345000000000000001"
	clientSecret = "client-secret"
	botToken     = "bot-token"
	redirectURL  = "https://approvals.example.test/linked-accounts/discord/callback"
	verifier     = "a-verifier-long-enough-to-satisfy-the-pkce-rules-0123456789"
)

// fakeDiscord answers as Discord does, from recorded payloads, and keeps
// what it was sent.
type fakeDiscord struct {
	t      *testing.T
	srv    *httptest.Server
	routes map[string]func(w http.ResponseWriter, r *http.Request, body []byte)

	mu       sync.Mutex
	requests []request
}

type request struct {
	method, path, auth, userAgent string
	body                          []byte
}

func startDiscord(t *testing.T) *fakeDiscord {
	t.Helper()
	f := &fakeDiscord{t: t, routes: map[string]func(http.ResponseWriter, *http.Request, []byte){}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, request{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("User-Agent"), body})
		f.mu.Unlock()
		route, ok := f.routes[r.Method+" "+r.URL.Path]
		if !ok {
			http.Error(w, `{"message": "404: Not Found", "code": 0}`, http.StatusNotFound)
			return
		}
		route(w, r, body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// answer replies with a recorded payload.
func (f *fakeDiscord) answer(method, path string, status int, fixture string) {
	raw, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		f.t.Fatal(err)
	}
	f.routes[method+" "+path] = func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(raw)
	}
}

func (f *fakeDiscord) sent(method, path string) []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []request
	for _, r := range f.requests {
		if r.method == method && r.path == path {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeDiscord) channel() *discord.Channel {
	return discord.New(discord.Config{
		ClientID: clientID, ClientSecret: clientSecret, BotToken: botToken,
		Endpoints: discord.Endpoints{Authorize: f.srv.URL + "/oauth2/authorize", Token: f.srv.URL + "/api/v10/oauth2/token", API: f.srv.URL + "/api/v10"},
	})
}

func TestDiscord_LinkURLAsksForIdentifyWithPKCEAndState(t *testing.T) {
	to, err := url.Parse(discord.New(discord.Config{ClientID: clientID, ClientSecret: clientSecret, BotToken: botToken}).LinkURL("the-state", verifier, redirectURL))
	if err != nil {
		t.Fatal(err)
	}
	q := to.Query()
	sum := sha256.Sum256([]byte(verifier))
	want := map[string]string{
		"client_id": clientID, "response_type": "code", "scope": "identify", "state": "the-state",
		"redirect_uri": redirectURL, "code_challenge_method": "S256",
		"code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]),
	}
	if to.Scheme+"://"+to.Host+to.Path != "https://discord.com/oauth2/authorize" {
		t.Errorf("authorize URL = %s", to)
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
}

func TestDiscord_CompletingALinkRedeemsTheCodeAndReadsTheAccount(t *testing.T) {
	for fixture, mfa := range map[string]bool{"users_me.json": true, "users_me_without_mfa.json": false} {
		t.Run(fixture, func(t *testing.T) {
			d := startDiscord(t)
			d.answer(http.MethodPost, "/api/v10/oauth2/token", http.StatusOK, "token.json")
			d.answer(http.MethodGet, "/api/v10/users/@me", http.StatusOK, fixture)

			acct, err := d.channel().CompleteLink(context.Background(), "the-code", verifier, redirectURL)
			if err != nil {
				t.Fatal(err)
			}
			if acct != (channel.Account{PlatformUserID: "80351110224678912", MFA: mfa}) {
				t.Errorf("account = %+v", acct)
			}
			tok := d.sent(http.MethodPost, "/api/v10/oauth2/token")
			if len(tok) != 1 {
				t.Fatalf("token requests = %d", len(tok))
			}
			form, _ := url.ParseQuery(string(tok[0].body))
			basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+clientSecret))
			if tok[0].auth != basic || form.Get("grant_type") != "authorization_code" || form.Get("code") != "the-code" ||
				form.Get("redirect_uri") != redirectURL || form.Get("code_verifier") != verifier {
				t.Errorf("token request: auth %q, form %v", tok[0].auth, form)
			}
			if me := d.sent(http.MethodGet, "/api/v10/users/@me"); len(me) != 1 || me[0].auth != "Bearer test-access-token" {
				t.Errorf("/users/@me requests = %+v", me)
			}
		})
	}
}

func TestDiscord_ARefusedCodeLinksNothing(t *testing.T) {
	d := startDiscord(t)
	d.answer(http.MethodPost, "/api/v10/oauth2/token", http.StatusBadRequest, "invalid_grant.json")
	if acct, err := d.channel().CompleteLink(context.Background(), "a-used-code", verifier, redirectURL); err == nil {
		t.Fatalf("a refused code linked %+v", acct)
	}
	if n := len(d.sent(http.MethodGet, "/api/v10/users/@me")); n != 0 {
		t.Errorf("read the account %d times without a token", n)
	}
}

func TestDiscord_ADirectMessageGoesToTheBotsDMChannel(t *testing.T) {
	d := startDiscord(t)
	d.answer(http.MethodPost, "/api/v10/users/@me/channels", http.StatusOK, "dm_channel.json")
	d.answer(http.MethodPost, "/api/v10/channels/319674150115610528/messages", http.StatusOK, "message.json")

	ref, err := d.channel().DirectMessage(context.Background(), "80351110224678912", channel.Message{
		Text: "Linked to @everyone",
		Buttons: []channel.Button{
			{Label: "Open the request", URL: "https://approvals.example.test/requests/1"},
			{Label: "Approve", Handle: "h-approve"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ref != (channel.MessageRef{ConversationID: "319674150115610528", MessageID: "1346000000000000001"}) {
		t.Errorf("ref = %+v", ref)
	}
	open := d.sent(http.MethodPost, "/api/v10/users/@me/channels")
	if len(open) != 1 || open[0].auth != "Bot "+botToken || string(open[0].body) != `{"recipient_id":"80351110224678912"}` {
		t.Errorf("DM channel requests = %+v", open)
	}
	if ua := open[0].userAgent; ua != "DiscordBot (https://github.com/homelab-0/open-approval, 1)" {
		t.Errorf("User-Agent = %q", ua)
	}
	posts := d.sent(http.MethodPost, "/api/v10/channels/319674150115610528/messages")
	if len(posts) != 1 || posts[0].auth != "Bot "+botToken {
		t.Fatalf("message requests = %+v", posts)
	}
	var got, want any
	_ = json.Unmarshal(posts[0].body, &got)
	_ = json.Unmarshal([]byte(`{
		"content": "Linked to @everyone",
		"allowed_mentions": {"parse": []},
		"components": [{"type": 1, "components": [
			{"type": 2, "style": 5, "label": "Open the request", "url": "https://approvals.example.test/requests/1"},
			{"type": 2, "style": 1, "label": "Approve", "custom_id": "h-approve"}
		]}]
	}`), &want)
	if g, w := mustJSON(got), mustJSON(want); g != w {
		t.Errorf("message body = %s\nwant %s", g, w)
	}
}

func TestDiscord_AnEditReplacesTheMessagesTextAndButtons(t *testing.T) {
	d := startDiscord(t)
	path := "/api/v10/channels/319674150115610528/messages/1346000000000000001"
	d.answer(http.MethodPatch, path, http.StatusOK, "message_edited.json")

	ref := channel.MessageRef{ConversationID: "319674150115610528", MessageID: "1346000000000000001"}
	if err := d.channel().UpdateMessage(context.Background(), ref, channel.Message{Text: "**Update a contact**\nDenied."}); err != nil {
		t.Fatal(err)
	}
	edits := d.sent(http.MethodPatch, path)
	if len(edits) != 1 || edits[0].auth != "Bot "+botToken {
		t.Fatalf("edit requests = %+v", edits)
	}
	// An edit that leaves components out keeps the old buttons, so it
	// clears them.
	var got, want any
	_ = json.Unmarshal(edits[0].body, &got)
	_ = json.Unmarshal([]byte(`{"content": "**Update a contact**\nDenied.", "allowed_mentions": {"parse": []}, "components": []}`), &want)
	if g, w := mustJSON(got), mustJSON(want); g != w {
		t.Errorf("edit body = %s\nwant %s", g, w)
	}
}

func TestDiscord_AFirstSendCarriesANonceSoARetryReturnsTheSameMessage(t *testing.T) {
	d := startDiscord(t)
	d.answer(http.MethodPost, "/api/v10/users/@me/channels", http.StatusOK, "dm_channel.json")
	d.answer(http.MethodPost, "/api/v10/channels/319674150115610528/messages", http.StatusOK, "message.json")
	if _, err := d.channel().DirectMessage(context.Background(), "80351110224678912", channel.Message{Text: "hi", Nonce: "AbCdEfGhIjKlMnOpQrStUv"}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Nonce        string `json:"nonce"`
		EnforceNonce bool   `json:"enforce_nonce"`
	}
	_ = json.Unmarshal(d.sent(http.MethodPost, "/api/v10/channels/319674150115610528/messages")[0].body, &got)
	if got.Nonce != "AbCdEfGhIjKlMnOpQrStUv" || !got.EnforceNonce {
		t.Errorf("nonce = %+v", got)
	}
}

func TestDiscord_TextIsCutToWhatDiscordTakes(t *testing.T) {
	d := startDiscord(t)
	d.answer(http.MethodPost, "/api/v10/users/@me/channels", http.StatusOK, "dm_channel.json")
	d.answer(http.MethodPost, "/api/v10/channels/319674150115610528/messages", http.StatusOK, "message.json")
	if _, err := d.channel().DirectMessage(context.Background(), "80351110224678912", channel.Message{Text: strings.Repeat("é", 2500)}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Content string `json:"content"`
	}
	_ = json.Unmarshal(d.sent(http.MethodPost, "/api/v10/channels/319674150115610528/messages")[0].body, &got)
	if n := utf8.RuneCountInString(got.Content); n != 2000 || !strings.HasSuffix(got.Content, "…") {
		t.Errorf("content is %d characters, ending %q", n, got.Content[len(got.Content)-6:])
	}
}

func TestDiscord_AUserWhoTakesNoDMsIsUndeliverable(t *testing.T) {
	d := startDiscord(t)
	d.answer(http.MethodPost, "/api/v10/users/@me/channels", http.StatusOK, "dm_channel.json")
	d.answer(http.MethodPost, "/api/v10/channels/319674150115610528/messages", http.StatusForbidden, "cannot_message_user.json")
	if _, err := d.channel().DirectMessage(context.Background(), "80351110224678912", channel.Message{Text: "hi"}); !errors.Is(err, channel.ErrUndeliverable) {
		t.Fatalf("err = %v, want ErrUndeliverable", err)
	}
}

func TestDiscord_OtherFailuresAreNotUndeliverable(t *testing.T) {
	d := startDiscord(t)
	d.routes["POST /api/v10/users/@me/channels"] = func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		http.Error(w, `{"message": "500: Internal Server Error", "code": 0}`, http.StatusInternalServerError)
	}
	_, err := d.channel().DirectMessage(context.Background(), "80351110224678912", channel.Message{Text: "hi"})
	if err == nil || errors.Is(err, channel.ErrUndeliverable) {
		t.Fatalf("err = %v", err)
	}
}

func mustJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
