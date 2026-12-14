// Package discord is the Discord Channel. Linking runs Discord's OAuth2
// authorization-code flow with PKCE and the identify scope, keeping only the
// account's numeric id and whether it has MFA on; the OAuth2 token is
// discarded. The bot sends direct messages over Discord's REST API.
package discord

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
	"unicode/utf8"

	"golang.org/x/oauth2"

	"github.com/homelab-0/open-approval/internal/channel"
)

// Name is the Discord Channel's name.
const Name = "discord"

// requestTimeout bounds each request to Discord.
const requestTimeout = 10 * time.Second

// userAgent is the User-Agent Discord asks bots to send.
const userAgent = "DiscordBot (https://github.com/homelab-0/open-approval, 1)"

// errCannotMessageUser is Discord's error code for a user who doesn't
// accept direct messages from the bot.
const errCannotMessageUser = 50007

// Endpoints are where Discord is reached.
type Endpoints struct {
	// Authorize is the OAuth2 authorization page.
	Authorize string
	// Token redeems an authorization code.
	Token string
	// API is the REST API's base URL, with its version.
	API string
}

// DefaultEndpoints are Discord's own.
var DefaultEndpoints = Endpoints{ //nolint:gosec // URLs, not credentials
	Authorize: "https://discord.com/oauth2/authorize",
	Token:     "https://discord.com/api/v10/oauth2/token",
	API:       "https://discord.com/api/v10",
}

// Config is a Discord application.
type Config struct {
	ClientID, ClientSecret, BotToken string
	// Endpoints default to DefaultEndpoints.
	Endpoints Endpoints
}

// Channel is the Discord Channel.
type Channel struct {
	oauth    oauth2.Config
	api      string
	botToken string
	client   *http.Client
}

var _ channel.Channel = (*Channel)(nil)

// New returns the Discord Channel for an application.
func New(c Config) *Channel {
	ep := c.Endpoints
	if ep == (Endpoints{}) {
		ep = DefaultEndpoints
	}
	return &Channel{
		oauth: oauth2.Config{
			ClientID: c.ClientID, ClientSecret: c.ClientSecret,
			Endpoint: oauth2.Endpoint{AuthURL: ep.Authorize, TokenURL: ep.Token, AuthStyle: oauth2.AuthStyleInHeader},
			Scopes:   []string{"identify"},
		},
		api: ep.API, botToken: c.BotToken,
		client: &http.Client{Timeout: requestTimeout},
	}
}

// Name implements channel.Channel.
func (c *Channel) Name() string { return Name }

// Title implements channel.Channel.
func (c *Channel) Title() string { return "Discord" }

// LinkURL implements channel.Channel.
func (c *Channel) LinkURL(state, verifier, redirectURL string) string {
	conf := c.oauth
	conf.RedirectURL = redirectURL
	return conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
}

// CompleteLink implements channel.Channel: it redeems the code, reads the
// account it was granted for, and drops the token.
func (c *Channel) CompleteLink(ctx context.Context, code, verifier, redirectURL string) (channel.Account, error) {
	conf := c.oauth
	conf.RedirectURL = redirectURL
	tok, err := conf.Exchange(context.WithValue(ctx, oauth2.HTTPClient, c.client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return channel.Account{}, fmt.Errorf("discord: redeem the code: %w", err)
	}
	var me struct {
		ID         string `json:"id"`
		MFAEnabled bool   `json:"mfa_enabled"`
	}
	if err := c.call(ctx, http.MethodGet, "/users/@me", "Bearer "+tok.AccessToken, nil, &me); err != nil {
		return channel.Account{}, err
	}
	if me.ID == "" {
		return channel.Account{}, errors.New("discord: /users/@me returned no id")
	}
	return channel.Account{PlatformUserID: me.ID, MFA: me.MFAEnabled}, nil
}

// DirectMessage implements channel.Channel: it opens the bot's DM channel
// with the user and posts the message there.
func (c *Channel) DirectMessage(ctx context.Context, platformUserID string, m channel.Message) (channel.MessageRef, error) {
	var dm struct {
		ID string `json:"id"`
	}
	if err := c.call(ctx, http.MethodPost, "/users/@me/channels", c.bot(), map[string]string{"recipient_id": platformUserID}, &dm); err != nil {
		return channel.MessageRef{}, err
	}
	var sent struct {
		ID string `json:"id"`
	}
	if err := c.call(ctx, http.MethodPost, "/channels/"+dm.ID+"/messages", c.bot(), render(m), &sent); err != nil {
		return channel.MessageRef{}, err
	}
	return channel.MessageRef{ConversationID: dm.ID, MessageID: sent.ID}, nil
}

// UpdateMessage implements channel.Channel: it replaces the message's text
// and buttons.
func (c *Channel) UpdateMessage(ctx context.Context, ref channel.MessageRef, m channel.Message) error {
	m.Nonce = "" // names a new message only
	return c.call(ctx, http.MethodPatch, "/channels/"+ref.ConversationID+"/messages/"+ref.MessageID, c.bot(), render(m), nil)
}

// Run implements channel.Channel. Presses arrive over the Gateway, which
// comes with announcements; until then there are none.
func (c *Channel) Run(ctx context.Context, _ func(context.Context, channel.Press)) error {
	<-ctx.Done()
	return nil
}

// Acknowledge implements channel.Channel.
func (c *Channel) Acknowledge(context.Context, channel.Press) error {
	return fmt.Errorf("discord: acknowledge a press: %w", errors.ErrUnsupported)
}

// Reply implements channel.Channel.
func (c *Channel) Reply(context.Context, channel.Press, channel.Message) error {
	return fmt.Errorf("discord: reply to a press: %w", errors.ErrUnsupported)
}

func (c *Channel) bot() string { return "Bot " + c.botToken }

// message is a Discord message as created or edited. Components are always
// sent, since an edit without them keeps the old ones.
type message struct {
	Content    string      `json:"content"`
	Components []component `json:"components"`
	// Nonce with EnforceNonce makes Discord return the message it already
	// created with that nonce, within minutes, instead of a second one.
	Nonce        string `json:"nonce,omitempty"`
	EnforceNonce bool   `json:"enforce_nonce,omitempty"`
	// AllowedMentions stops the text from pinging anyone.
	AllowedMentions struct {
		Parse []string `json:"parse"`
	} `json:"allowed_mentions"`
}

// component is an action row or a button in one.
type component struct {
	Type       int         `json:"type"`
	Style      int         `json:"style,omitempty"`
	Label      string      `json:"label,omitempty"`
	URL        string      `json:"url,omitempty"`
	CustomID   string      `json:"custom_id,omitempty"`
	Components []component `json:"components,omitempty"`
}

// Component types and button styles.
const (
	actionRow    = 1
	button       = 2
	stylePrimary = 1
	styleLink    = 5
)

// maxContent is the most characters Discord takes in a message's content.
const maxContent = 2000

// render is a Message as Discord shows it: the text, cut to what Discord
// takes, and its buttons in one row.
func render(m channel.Message) message {
	out := message{Content: fit(m.Text), Components: []component{}, Nonce: m.Nonce, EnforceNonce: m.Nonce != ""}
	out.AllowedMentions.Parse = []string{}
	if len(m.Buttons) == 0 {
		return out
	}
	row := component{Type: actionRow}
	for _, b := range m.Buttons {
		c := component{Type: button, Label: b.Label}
		if b.URL != "" {
			c.Style, c.URL = styleLink, b.URL
		} else {
			c.Style, c.CustomID = stylePrimary, b.Handle
		}
		row.Components = append(row.Components, c)
	}
	out.Components = []component{row}
	return out
}

// fit cuts text longer than Discord takes, marking the cut with an
// ellipsis.
func fit(text string) string {
	if utf8.RuneCountInString(text) <= maxContent {
		return text
	}
	return string([]rune(text)[:maxContent-1]) + "…"
}

// apiError is an error body from Discord's API.
type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// call makes one request to the REST API and decodes its answer into out,
// unless out is nil.
func (c *Channel) call(ctx context.Context, method, path, auth string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("User-Agent", userAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("discord: %s %s: %w", method, path, err)
	}
	defer res.Body.Close() //nolint:errcheck // read to the end below
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("discord: %s %s: %w", method, path, err)
	}
	if res.StatusCode/100 != 2 {
		var e apiError
		_ = json.Unmarshal(raw, &e)
		if res.StatusCode == http.StatusForbidden && e.Code == errCannotMessageUser {
			return fmt.Errorf("discord: %s: %w", e.Message, channel.ErrUndeliverable)
		}
		return fmt.Errorf("discord: %s %s: %s (code %d: %s)", method, path, res.Status, e.Code, e.Message)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("discord: %s %s: %w", method, path, err)
	}
	return nil
}
