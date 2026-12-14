package discord_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/channel/discord"
)

// gatewayConn is one connection to the fake Gateway, driven by the test.
type gatewayConn struct {
	t    *testing.T
	conn *websocket.Conn
	path string
}

// fakeGateway is Discord's Gateway, as the fake Discord serves it: each
// connection made to it is handed to the test.
type fakeGateway struct {
	*fakeDiscord
	conns chan *gatewayConn
	done  chan struct{}
}

func startGateway(t *testing.T) *fakeGateway {
	t.Helper()
	d := startDiscord(t)
	g := &fakeGateway{fakeDiscord: d, conns: make(chan *gatewayConn, 4), done: make(chan struct{})}
	t.Cleanup(func() { close(g.done) }) // before the server closes
	ws := "ws" + strings.TrimPrefix(d.srv.URL, "http")
	gatewayBot := strings.ReplaceAll(fixture(t, "gateway_bot.json"), "{{GATEWAY}}", ws+"/gateway")
	d.routes["GET /api/v10/gateway/bot"] = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if r.Header.Get("Authorization") != "Bot "+botToken {
			http.Error(w, `{"message": "401: Unauthorized", "code": 0}`, http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(gatewayBot))
	}
	accept := func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if q := r.URL.Query(); q.Get("v") != "10" || q.Get("encoding") != "json" {
			http.Error(w, "v=10&encoding=json wanted", http.StatusBadRequest)
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c := &gatewayConn{t: t, conn: conn, path: r.URL.Path}
		g.conns <- c
		select {
		case <-r.Context().Done():
		case <-g.done:
		}
		_ = conn.CloseNow()
	}
	d.routes["GET /gateway"] = accept
	d.routes["GET /resume"] = accept
	return g
}

// resumeURL is where the fake's READY says to resume.
func (g *fakeGateway) resumeURL() string {
	return "ws" + strings.TrimPrefix(g.srv.URL, "http") + "/resume"
}

// next waits for the next connection to the Gateway.
func (g *fakeGateway) next(t *testing.T) *gatewayConn {
	t.Helper()
	select {
	case c := <-g.conns:
		return c
	case <-time.After(10 * time.Second): // an invalid session waits up to 5s
		t.Fatal("no connection to the Gateway")
		return nil
	}
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

// send sends a recorded payload, with its placeholders filled.
func (c *gatewayConn) send(name string, vars ...string) {
	c.t.Helper()
	payload := strings.NewReplacer(vars...).Replace(fixture(c.t, name))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.conn.Write(ctx, websocket.MessageText, []byte(payload)); err != nil {
		c.t.Fatalf("sending %s: %v", name, err)
	}
}

// gatewayPayload is a payload the client sent.
type gatewayPayload struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d"`
}

// read waits for the client's next payload of opcode op, skipping others.
func (c *gatewayConn) read(op int) gatewayPayload {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, raw, err := c.conn.Read(ctx)
		if err != nil {
			c.t.Fatalf("waiting for op %d: %v", op, err)
		}
		var p gatewayPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			c.t.Fatalf("a payload that isn't JSON: %s", raw)
		}
		if p.Op == op {
			return p
		}
	}
}

// running runs the Channel until the test ends, passing presses to the
// returned channel; its error, once it stops, goes to the other.
func running(t *testing.T, ch *discord.Channel) (<-chan channel.Press, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	presses, stopped, ran := make(chan channel.Press, 4), make(chan error, 1), make(chan struct{})
	go func() {
		defer close(ran)
		stopped <- ch.Run(ctx, func(_ context.Context, p channel.Press) { presses <- p })
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-ran:
		case <-time.After(5 * time.Second):
			t.Error("Run didn't stop")
		}
	})
	return presses, stopped
}

func pressed(t *testing.T, presses <-chan channel.Press) channel.Press {
	t.Helper()
	select {
	case p := <-presses:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no press")
		return channel.Press{}
	}
}

// identified accepts the next connection as a new session: hello,
// identify, ready.
func identified(t *testing.T, g *fakeGateway, interval string) *gatewayConn {
	t.Helper()
	c := g.next(t)
	c.send("hello.json", "{{INTERVAL}}", interval)
	var id struct {
		Token   string `json:"token"`
		Intents *int   `json:"intents"`
	}
	_ = json.Unmarshal(c.read(2).D, &id)
	if id.Token != botToken || id.Intents == nil || *id.Intents != 0 {
		t.Fatalf("identify = %+v", id)
	}
	c.send("ready.json", "{{RESUME}}", g.resumeURL())
	return c
}

// Where the recorded press is acknowledged and answered.
const (
	ackPath   = "/api/v10/interactions/1346000000000000021/test-interaction-token/callback"
	replyPath = "/api/v10/webhooks/1345000000000000001/test-interaction-token/messages/@original"
)

func TestDiscord_RunPassesButtonPressesFromTheGateway(t *testing.T) {
	g := startGateway(t)
	g.routes["POST "+ackPath] = func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusNoContent) }
	g.answer(http.MethodPatch, replyPath, http.StatusOK, "message.json")
	ch := g.channel()
	presses, _ := running(t, ch)
	c := identified(t, g, "41250")
	c.send("interaction_create.json", "{{SEQ}}", "2", "{{ID}}", "1346000000000000021")

	p := pressed(t, presses)
	want := channel.Press{
		Channel: "discord", EventID: "1346000000000000021", PlatformUserID: "80351110224678912",
		ConversationID: "319674150115610528", Handle: "h-approve", ReplyToken: p.ReplyToken,
	}
	if p != want || p.ReplyToken == "" {
		t.Fatalf("press = %+v", p)
	}

	// It is acknowledged privately at once, then answered by editing that.
	if err := ch.Acknowledge(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if err := ch.Reply(context.Background(), p, channel.Message{Text: "Approved: just this call."}); err != nil {
		t.Fatal(err)
	}
	acks := g.sent(http.MethodPost, ackPath)
	if len(acks) != 1 || mustJSON(decode(acks[0].body)) != mustJSON(decode([]byte(`{"type": 5, "data": {"flags": 64}}`))) {
		t.Errorf("acknowledgements = %+v", acks)
	}
	replies := g.sent(http.MethodPatch, replyPath)
	if len(replies) != 1 || mustJSON(decode(replies[0].body)) != mustJSON(decode([]byte(`{"content": "Approved: just this call.", "components": [], "allowed_mentions": {"parse": []}}`))) {
		t.Errorf("replies = %+v", replies)
	}
}

func decode(raw []byte) any {
	var v any
	_ = json.Unmarshal(raw, &v)
	return v
}

func TestDiscord_RunHeartbeatsAndResumesAConnectionThatStopsAnswering(t *testing.T) {
	g := startGateway(t)
	presses, _ := running(t, g.channel())
	c := identified(t, g, "100")

	// It heartbeats with the last sequence number. Those are answered until
	// one carries the READY's; the next isn't.
	for d := ""; d != "1"; {
		d = string(c.read(1).D)
		if d != "null" && d != "1" {
			t.Fatalf("heartbeat = %s, want the last sequence, 1", d)
		}
		c.send("heartbeat_ack.json")
	}
	c.read(1)

	resumed := g.next(t)
	if resumed.path != "/resume" {
		t.Errorf("reconnected to %s, want the READY's resume_gateway_url", resumed.path)
	}
	resumed.send("hello.json", "{{INTERVAL}}", "41250")
	var r struct {
		Token     string `json:"token"`
		SessionID string `json:"session_id"`
		Seq       int    `json:"seq"`
	}
	_ = json.Unmarshal(resumed.read(6).D, &r)
	if r != (struct {
		Token     string `json:"token"`
		SessionID string `json:"session_id"`
		Seq       int    `json:"seq"`
	}{botToken, "9c5a0ad1d6b1b63c0d8f7a2b3e4f5a6b", 1}) {
		t.Errorf("resume = %+v", r)
	}
	resumed.send("resumed.json", "{{SEQ}}", "2")
	resumed.send("interaction_create.json", "{{SEQ}}", "3", "{{ID}}", "1346000000000000022")
	if p := pressed(t, presses); p.EventID != "1346000000000000022" {
		t.Errorf("press after resuming = %+v", p)
	}
}

func TestDiscord_RunResumesWhenTheGatewayAsksItToReconnect(t *testing.T) {
	g := startGateway(t)
	presses, _ := running(t, g.channel())
	c := identified(t, g, "41250")
	c.send("interaction_create.json", "{{SEQ}}", "2", "{{ID}}", "1346000000000000021")
	pressed(t, presses)
	c.send("reconnect.json")

	resumed := g.next(t)
	resumed.send("hello.json", "{{INTERVAL}}", "41250")
	var r struct {
		Seq int `json:"seq"`
	}
	_ = json.Unmarshal(resumed.read(6).D, &r)
	if resumed.path != "/resume" || r.Seq != 2 {
		t.Errorf("resumed at %s from seq %d, want /resume from 2", resumed.path, r.Seq)
	}
}

func TestDiscord_RunIdentifiesAgainAfterAnInvalidSession(t *testing.T) {
	g := startGateway(t)
	presses, _ := running(t, g.channel())
	c := identified(t, g, "41250")
	c.send("invalid_session.json")

	// A session that can't be resumed starts over, from the Gateway's URL.
	again := identified(t, g, "41250")
	if again.path != "/gateway" {
		t.Errorf("started over at %s", again.path)
	}
	again.send("interaction_create.json", "{{SEQ}}", "2", "{{ID}}", "1346000000000000023")
	pressed(t, presses)
}

func TestDiscord_RunStopsWhenTheGatewayRefusesTheToken(t *testing.T) {
	g := startGateway(t)
	_, stopped := running(t, g.channel())
	c := g.next(t)
	c.send("hello.json", "{{INTERVAL}}", "41250")
	c.read(2)
	_ = c.conn.Close(4004, "Authentication failed.")
	select {
	case err := <-stopped:
		if err == nil || !strings.Contains(err.Error(), "4004") {
			t.Errorf("Run stopped with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run went on with a token the Gateway refused")
	}
}

func TestDiscord_AFailedAnswerToAPressDoesntCarryItsToken(t *testing.T) {
	g := startGateway(t)
	g.routes["POST "+ackPath] = func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		http.Error(w, `{"message": "500: Internal Server Error", "code": 0}`, http.StatusInternalServerError)
	}
	g.routes["PATCH "+replyPath] = g.routes["POST "+ackPath]
	ch := g.channel()
	presses, _ := running(t, ch)
	identified(t, g, "41250").send("interaction_create.json", "{{SEQ}}", "2", "{{ID}}", "1346000000000000021")
	p := pressed(t, presses)

	// The token is a credential for answering the press: it stays out of
	// errors, which get logged, whether Discord or the network fails.
	ackErr := ch.Acknowledge(context.Background(), p)
	replyErr := ch.Reply(context.Background(), p, channel.Message{Text: "Denied."})
	g.srv.Close()
	netErr := ch.Acknowledge(context.Background(), p)
	for _, err := range []error{ackErr, replyErr, netErr} {
		if err == nil || strings.Contains(err.Error(), "test-interaction-token") {
			t.Errorf("error = %v", err)
		}
	}
}
