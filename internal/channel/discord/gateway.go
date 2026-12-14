package discord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/homelab-0/open-approval/internal/channel"
)

// Gateway opcodes.
const (
	opDispatch       = 0
	opHeartbeat      = 1
	opIdentify       = 2
	opResume         = 6
	opReconnect      = 7
	opInvalidSession = 9
	opHello          = 10
	opHeartbeatACK   = 11
)

// Interaction and component types, and the callback that acknowledges a
// press privately, to be answered by editing the acknowledgement.
const (
	interactionComponent = 3
	deferredReply        = 5
	flagEphemeral        = 64
)

const (
	// readLimit bounds a Gateway payload. With no intents, the largest is
	// READY, a few kilobytes.
	readLimit = 1 << 20
	// helloTimeout bounds the wait for Hello on a new connection.
	helloTimeout = 20 * time.Second
	// maxReconnectWait caps the wait between connections that fail.
	maxReconnectWait = time.Minute
)

// gatewayError is a close code with which the Gateway ends the session for
// good: Run can't carry on without a change of configuration.
type gatewayError struct {
	code   websocket.StatusCode
	reason string
}

func (e *gatewayError) Error() string {
	return fmt.Sprintf("discord: the Gateway closed the connection: %d %s", e.code, e.reason)
}

// fatal is the close codes that end a session for good: a bad token, a
// bad shard, or intents the application may not have.
var fatal = map[websocket.StatusCode]bool{4004: true, 4010: true, 4011: true, 4012: true, 4013: true, 4014: true}

// startOver is the close codes after which a session can't be resumed.
var startOver = map[websocket.StatusCode]bool{4007: true, 4009: true}

// session is what resuming a Gateway session takes.
type session struct {
	id        string
	resumeURL string
	seq       atomic.Int64 // the last sequence number received; 0 for none
}

func (s *session) resumable() bool { return s.id != "" }

func (s *session) forget() {
	s.id, s.resumeURL = "", ""
	s.seq.Store(0)
}

// payload is a Gateway payload, either way.
type payload struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d"`
	S  *int64          `json:"s,omitempty"`
	T  string          `json:"t,omitempty"`
}

// Run implements channel.Channel: it holds a Gateway session open with no
// intents, which still receives interactions, resuming it whenever the
// connection drops, and passes each button press to handle. It returns
// only when ctx ends or the Gateway refuses the bot for good.
func (c *Channel) Run(ctx context.Context, handle func(context.Context, channel.Press)) error {
	var presses sync.WaitGroup
	defer presses.Wait()
	dispatch := func(p channel.Press) {
		presses.Go(func() { handle(ctx, p) })
	}

	var s session
	gateway := ""
	failures := 0
	for {
		if gateway == "" || !s.resumable() {
			u, err := c.gatewayURL(ctx)
			if err != nil {
				return err
			}
			gateway = u
		}
		started, wait, err := c.connect(ctx, gateway, &s, dispatch)
		if ctx.Err() != nil {
			return nil
		}
		var refused *gatewayError
		if errors.As(err, &refused) {
			return err
		}
		if started {
			failures = 0
		} else {
			failures++
			wait = max(wait, min(time.Second<<min(failures-1, 6), maxReconnectWait))
		}
		if err != nil {
			c.log.Warn("the Discord Gateway connection dropped; reconnecting", "channel", Name, "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// gatewayURL asks where the Gateway is, waiting first if the bot has used
// up its session starts.
func (c *Channel) gatewayURL(ctx context.Context) (string, error) {
	var bot struct {
		URL          string `json:"url"`
		SessionStart struct {
			Remaining  int   `json:"remaining"`
			ResetAfter int64 `json:"reset_after"`
		} `json:"session_start_limit"`
	}
	if err := c.call(ctx, http.MethodGet, "/gateway/bot", c.bot(), nil, &bot); err != nil {
		return "", err
	}
	if bot.URL == "" {
		return "", errors.New("discord: /gateway/bot returned no url")
	}
	if bot.SessionStart.Remaining == 0 && bot.SessionStart.ResetAfter > 0 {
		c.log.Warn("the Discord bot has no session starts left; waiting", "channel", Name)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(bot.SessionStart.ResetAfter) * time.Millisecond):
		}
	}
	return bot.URL, nil
}

// connect runs one connection to the Gateway: it resumes s if it can and
// identifies otherwise, then reads until the connection ends. It says
// whether the session got going, how long to wait before the next
// connection, and why this one ended.
func (c *Channel) connect(ctx context.Context, gateway string, s *session, dispatch func(channel.Press)) (started bool, wait time.Duration, err error) {
	target := gateway
	if s.resumable() && s.resumeURL != "" {
		target = s.resumeURL
	}
	u, err := url.Parse(target)
	if err != nil {
		return false, 0, fmt.Errorf("discord: the Gateway's url: %w", err)
	}
	u.RawQuery = url.Values{"v": {"10"}, "encoding": {"json"}}.Encode()

	conn, _, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{ //nolint:bodyclose // the library closes it
		HTTPClient: c.client, HTTPHeader: http.Header{"User-Agent": {userAgent}},
	})
	if err != nil {
		return false, 0, fmt.Errorf("discord: connect to the Gateway: %w", err)
	}
	conn.SetReadLimit(readLimit)
	// Dropped without a close frame, even on shutdown, the session stays
	// resumable until Discord times it out.
	defer conn.CloseNow() //nolint:errcheck // nothing to do about it

	interval, err := hello(ctx, conn)
	if err != nil {
		return false, 0, err
	}
	if s.resumable() {
		err = send(ctx, conn, opResume, map[string]any{"token": c.botToken, "session_id": s.id, "seq": s.seq.Load()})
	} else {
		err = send(ctx, conn, opIdentify, map[string]any{
			"token": c.botToken, "intents": 0,
			"properties": map[string]string{"os": runtime.GOOS, "browser": "open-approval", "device": "open-approval"},
		})
	}
	if err != nil {
		return false, 0, err
	}

	beats, stop := context.WithCancel(ctx)
	var acked atomic.Bool
	var zombie atomic.Bool
	acked.Store(true)
	var heart sync.WaitGroup
	heart.Go(func() {
		if heartbeat(beats, conn, interval, s, &acked) {
			zombie.Store(true)
			_ = conn.CloseNow()
		}
	})
	defer heart.Wait()
	defer stop()

	for {
		_, raw, err := conn.Read(ctx)
		if err != nil {
			code := websocket.CloseStatus(err)
			switch {
			case zombie.Load():
				return started, 0, errors.New("discord: the Gateway stopped acknowledging heartbeats")
			case fatal[code]:
				return started, 0, &gatewayError{code: code, reason: closeReason(err)}
			case startOver[code]:
				s.forget()
			}
			return started, 0, fmt.Errorf("discord: read from the Gateway: %w", err)
		}
		var p payload
		if err := json.Unmarshal(raw, &p); err != nil {
			return started, 0, fmt.Errorf("discord: a Gateway payload: %w", err)
		}
		if p.S != nil {
			s.seq.Store(*p.S)
		}
		switch p.Op {
		case opDispatch:
			switch p.T {
			case "READY":
				var ready struct {
					SessionID string `json:"session_id"`
					ResumeURL string `json:"resume_gateway_url"`
				}
				if err := json.Unmarshal(p.D, &ready); err != nil {
					return started, 0, fmt.Errorf("discord: READY: %w", err)
				}
				s.id, s.resumeURL, started = ready.SessionID, ready.ResumeURL, true
			case "RESUMED":
				started = true
			case "INTERACTION_CREATE":
				if press, ok := toPress(p.D); ok {
					dispatch(press)
				}
			}
		case opHeartbeat:
			if err := send(ctx, conn, opHeartbeat, seqOrNull(s)); err != nil {
				return started, 0, err
			}
		case opHeartbeatACK:
			acked.Store(true)
		case opReconnect:
			return started, 0, nil
		case opInvalidSession:
			var resumable bool
			_ = json.Unmarshal(p.D, &resumable)
			if !resumable {
				s.forget()
			}
			// Discord asks for a wait of 1 to 5 seconds first.
			return started, time.Second + rand.N(4*time.Second), nil //nolint:gosec // jitter
		}
	}
}

// hello reads the Gateway's Hello, which says how often to heartbeat.
func hello(ctx context.Context, conn *websocket.Conn) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	_, raw, err := conn.Read(ctx)
	if err != nil {
		return 0, fmt.Errorf("discord: wait for the Gateway's Hello: %w", err)
	}
	var p payload
	var h struct {
		Interval int64 `json:"heartbeat_interval"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.Op != opHello || json.Unmarshal(p.D, &h) != nil || h.Interval <= 0 {
		return 0, fmt.Errorf("discord: the Gateway's first payload wasn't Hello: %.100s", raw)
	}
	return time.Duration(h.Interval) * time.Millisecond, nil
}

// heartbeat beats every interval, the first after a random part of one, as
// Discord asks, until ctx ends. It reports a zombie connection: a beat
// due while the last went unacknowledged.
func heartbeat(ctx context.Context, conn *websocket.Conn, interval time.Duration, s *session, acked *atomic.Bool) (zombie bool) {
	next := time.Duration(rand.Int64N(int64(interval))) //nolint:gosec // jitter
	for {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(next):
		}
		next = interval
		if !acked.Swap(false) {
			return true
		}
		if send(ctx, conn, opHeartbeat, seqOrNull(s)) != nil {
			return false
		}
	}
}

// seqOrNull is a heartbeat's payload: the last sequence number, or null.
func seqOrNull(s *session) any {
	if seq := s.seq.Load(); seq != 0 {
		return seq
	}
	return nil
}

// send sends the Gateway a payload.
func send(ctx context.Context, conn *websocket.Conn, op int, d any) error {
	raw, err := json.Marshal(map[string]any{"op": op, "d": d})
	if err != nil {
		return err
	}
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		return fmt.Errorf("discord: write to the Gateway: %w", err)
	}
	return nil
}

// closeReason is the reason the Gateway gave for closing, if it did.
func closeReason(err error) string {
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	return ""
}

// interaction is the part of an INTERACTION_CREATE a press needs.
type interaction struct {
	ID            string `json:"id"`
	ApplicationID string `json:"application_id"`
	Type          int    `json:"type"`
	Token         string `json:"token"`
	ChannelID     string `json:"channel_id"`
	User          *struct {
		ID string `json:"id"`
	} `json:"user"`
	Member *struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"member"`
	Data struct {
		CustomID      string `json:"custom_id"`
		ComponentType int    `json:"component_type"`
	} `json:"data"`
}

// replyToken is what acknowledging and answering a press takes.
type replyToken struct {
	App   string `json:"app"`
	ID    string `json:"id"`
	Token string `json:"token"`
}

// toPress normalizes an interaction that is a button press.
func toPress(raw json.RawMessage) (channel.Press, bool) {
	var in interaction
	if json.Unmarshal(raw, &in) != nil || in.Type != interactionComponent || in.Data.ComponentType != button {
		return channel.Press{}, false
	}
	user := ""
	switch {
	case in.User != nil:
		user = in.User.ID
	case in.Member != nil:
		user = in.Member.User.ID
	}
	if in.ID == "" || in.Token == "" || in.ApplicationID == "" || user == "" || in.Data.CustomID == "" {
		return channel.Press{}, false
	}
	token, err := json.Marshal(replyToken{App: in.ApplicationID, ID: in.ID, Token: in.Token})
	if err != nil {
		return channel.Press{}, false
	}
	return channel.Press{
		Channel: Name, EventID: in.ID, PlatformUserID: user, ConversationID: in.ChannelID,
		Handle: in.Data.CustomID, ReplyToken: string(token),
	}, true
}

// readReplyToken is what acknowledging and answering the press takes.
func readReplyToken(p channel.Press) (replyToken, error) {
	var t replyToken
	if err := json.Unmarshal([]byte(p.ReplyToken), &t); err != nil || t.App == "" || t.ID == "" || t.Token == "" {
		return replyToken{}, errors.New("discord: a press without a reply token")
	}
	return t, nil
}

// Acknowledge implements channel.Channel: the press is answered at once
// with a private "thinking…", which Reply then edits.
func (c *Channel) Acknowledge(ctx context.Context, p channel.Press) error {
	t, err := readReplyToken(p)
	if err != nil {
		return err
	}
	ack := map[string]any{"type": deferredReply, "data": map[string]int{"flags": flagEphemeral}}
	return t.redact(c.call(ctx, http.MethodPost, "/interactions/"+url.PathEscape(t.ID)+"/"+url.PathEscape(t.Token)+"/callback", "", ack, nil))
}

// Reply implements channel.Channel: it edits the press's acknowledgement,
// which only the presser sees.
func (c *Channel) Reply(ctx context.Context, p channel.Press, m channel.Message) error {
	t, err := readReplyToken(p)
	if err != nil {
		return err
	}
	m.Nonce = ""
	return t.redact(c.call(ctx, http.MethodPatch, "/webhooks/"+url.PathEscape(t.App)+"/"+url.PathEscape(t.Token)+"/messages/@original", "", render(m), nil))
}

// redact keeps the press's token, a credential for answering it, out of an
// error about answering it, which may be logged.
func (t replyToken) redact(err error) error {
	if err == nil {
		return nil
	}
	hide := strings.NewReplacer(t.Token, "[token]", url.PathEscape(t.Token), "[token]")
	return &redactedError{msg: hide.Replace(err.Error()), err: err}
}

// redactedError is an error with a secret taken out of its message.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }
