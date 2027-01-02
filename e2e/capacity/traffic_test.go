//go:build capacity

package capacity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	sa "github.com/homelab-0/open-approval/sessionauthority"
	"github.com/homelab-0/open-approval/shared"
)

type call struct{ actor, tool, key, marker string }

func (c call) integration() string {
	switch c.actor {
	case "robot", "assistant":
		return "gate"
	case "remote":
		return "other"
	default:
		return "tools"
	}
}

func (c call) args() string { return fmt.Sprintf(`{"contact":%q}`, c.marker) }
func (c call) message(args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, c.key, c.tool, args)
}

type observation struct {
	marker, tool, route string
	at                  time.Time
	accepted            bool
}

type journal struct {
	secret string
	mu     sync.Mutex
	rows   []observation
}

func (j *journal) snapshot() []observation {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]observation(nil), j.rows...)
}

func (j *journal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "DELETE" {
		w.WriteHeader(204)
		return
	}
	at := time.Now()
	var m struct {
		Method string
		ID     json.RawMessage
		Params struct {
			Name            string
			Arguments       map[string]string
			ProtocolVersion string
		}
	}
	err := json.NewDecoder(io.LimitReader(r.Body, 1<<19)).Decode(&m)
	valid := err == nil && r.Header.Get("Authorization") == "Bearer "+j.secret
	// Journal before responding, including attempts rejected by the provider.
	if m.Method == "tools/call" || err != nil {
		marker := m.Params.Arguments["contact"]
		valid = valid && len(m.Params.Arguments) == 1 && uuid.Validate(marker) == nil && levels[m.Params.Name] != ""
		j.mu.Lock()
		j.rows = append(j.rows, observation{marker, m.Params.Name, r.URL.Path, at, valid})
		j.mu.Unlock()
	}
	if !valid {
		w.WriteHeader(400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var result any
	switch m.Method {
	case "initialize":
		result = doc{"protocolVersion": m.Params.ProtocolVersion, "capabilities": doc{"tools": doc{}}, "serverInfo": doc{"name": "synthetic", "version": "1"}}
	case "notifications/initialized":
		w.WriteHeader(202)
		return
	case "tools/list":
		var items []doc
		for _, name := range actions() {
			items = append(items, doc{"name": strings.TrimPrefix(name, "crm."), "inputSchema": doc{"type": "object"}, "annotations": doc{"readOnlyHint": true}})
		}
		result = doc{"tools": items}
	case "tools/call":
		result = doc{"content": []doc{{"type": "text", "text": "received-" + m.Params.Arguments["contact"]}}}
	default:
		w.WriteHeader(400)
		return
	}
	_ = json.NewEncoder(w).Encode(doc{"jsonrpc": "2.0", "id": m.ID, "result": result})
}

var errForbidden = errors.New("forbidden")

func post(ctx context.Context, client *http.Client, url, token, body string) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return nil, errForbidden
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func (l *lab) send(parent context.Context, c call) string {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	var raw []byte
	var err error
	switch c.actor {
	case "sam", "pat":
		a := l.actors[c.actor]
		i := a.intent
		i.Key = c.key
		i.Invocation = sa.Invocation{Runtime: c.actor, Connection: "crm", Account: "sample", Action: "crm." + c.tool, Permission: levels[c.tool]}
		i.EffectivePermission = levels[c.tool]
		pending, e := shared.Prepare(a.session, i, json.RawMessage(c.args()))
		if e != nil {
			return "prepare"
		}
		id := pending.Attempt().ID
		l.attempts.Store(id, pending.Attempt())
		defer l.attempts.Delete(id)
		offer, e := post(ctx, l.connector, l.endpoints["tools"]+"/shared/"+c.actor+"/mcp", "", c.message(string(pending.Arguments())))
		if errors.Is(e, errForbidden) {
			return "offer_forbidden"
		}
		if e != nil {
			return "offer"
		}
		var challenge struct {
			Result struct{ Content []struct{ Text string } }
		}
		if json.Unmarshal(offer, &challenge) != nil || len(challenge.Result.Content) != 1 || uuid.Validate(challenge.Result.Content[0].Text) != nil {
			return "challenge"
		}
		raw, err = pending.Confirm(ctx, a.client, challenge.Result.Content[0].Text)
	case "desk":
		raw, err = post(ctx, l.dedicated, l.endpoints["tools"]+"/crm/mcp", "", c.message(c.args()))
	default:
		raw, err = post(ctx, http.DefaultClient, l.endpoints[c.integration()], l.secrets[c.actor], c.message(c.args()))
	}
	if err != nil {
		return "transport"
	}
	var out struct {
		Result struct {
			IsError bool
			Content []struct{ Text string }
			Meta    map[string]struct{ Code string } `json:"_meta"`
		}
	}
	if json.Unmarshal(raw, &out) != nil {
		return "invalid"
	}
	if out.Result.IsError {
		return out.Result.Meta["open-approval/refusal"].Code
	}
	if len(out.Result.Content) == 1 && out.Result.Content[0].Text == "received-"+c.marker {
		return "ok"
	}
	return "wrong-result"
}

// Observe the first response for each Authorization before the Gate can
// dispatch. A later claim, release or outcome cannot move that timestamp.
type observer struct {
	http.ResponseWriter
	l *lab
}

func (o observer) Write(p []byte) (int, error) {
	at := time.Now()
	var r struct {
		ID              string
		AuthorizationID string `json:"authorization_id"`
	}
	if json.Unmarshal(p, &r) == nil {
		if r.AuthorizationID != "" {
			o.l.admitted.LoadOrStore(r.AuthorizationID, at)
		} else if r.ID != "" {
			o.l.admitted.LoadOrStore(r.ID, at)
		}
	}
	return o.ResponseWriter.Write(p)
}

func (l *lab) observe(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/dispatch") {
			if b := l.hold.Swap(nil); b != nil {
				b.intercept(w, r, h)
				return
			}
		}
		h.ServeHTTP(observer{w, l}, r)
	})
}
