package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
)

// What a forwarded call's Outcome can be.
const (
	executed    = "executed"
	notExecuted = "not-executed"
	unknown     = "unknown"
)

// dispatch forwards an authorized call, relays the server's answer as it
// is, and says what happened. Only a call that never reached the server is
// not-executed: a tool that fails may still have written part of its work.
func (g *Gate) dispatch(w http.ResponseWriter, r *http.Request, server Server, body []byte, id json.RawMessage) string {
	res, err := g.send(r, server, body)
	if err != nil {
		g.log.Warn("gate: MCP server unreachable", "error", err.Error())
		http.Error(w, "the MCP server is unavailable", http.StatusBadGateway)
		if neverSent(err) {
			return notExecuted
		}
		return unknown
	}
	defer res.Body.Close() //nolint:errcheck // a response body
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		http.Error(w, "the MCP server's answer was cut off or too large", http.StatusBadGateway)
		return unknown
	}
	relayHeaders(w, res)
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(data)
	if res.StatusCode == http.StatusOK && succeeded(res.Header.Get("Content-Type"), data, id) {
		return executed
	}
	return unknown
}

// neverSent reports a request that failed before a connection to the server existed.
func neverSent(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// succeeded reports whether the server answered call id with a result that isn't an error.
func succeeded(contentType string, data []byte, id json.RawMessage) bool {
	body, ok := responseFor(contentType, data, id)
	if !ok {
		return false
	}
	var res struct {
		Result *struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	return json.Unmarshal(body, &res) == nil && res.Result != nil && !res.Result.IsError
}

// responseFor finds the server's answer to request id, in a JSON body or an
// event stream, which may carry notifications and requests before it.
func responseFor(contentType string, data []byte, id json.RawMessage) ([]byte, bool) {
	media, _, _ := mime.ParseMediaType(contentType)
	if media != "text/event-stream" {
		return data, answers(data, id)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), maxResponseBytes)
	var event [][]byte
	for sc.Scan() {
		line := sc.Bytes()
		if d, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			event = append(event, bytes.TrimPrefix(d, []byte(" ")))
			continue
		}
		if len(bytes.TrimSpace(line)) == 0 && len(event) > 0 {
			if msg := bytes.Join(event, []byte("\n")); answers(msg, id) {
				return msg, true
			}
			event = nil
		}
	}
	msg := bytes.Join(event, []byte("\n"))
	return msg, len(event) > 0 && answers(msg, id)
}

// answers reports whether msg is a JSON-RPC response to request id.
func answers(msg []byte, id json.RawMessage) bool {
	var res struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	return json.Unmarshal(msg, &res) == nil && res.Method == "" && bytes.Equal(res.ID, id)
}

// reportBackoff is the wait before report attempt n: doubling from 1 s, up to 30 s.
func reportBackoff(attempt int) time.Duration {
	d := time.Second << (attempt - 1)
	if attempt > 6 || d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

// report tells open-approval how an authorized write ended. It retries
// while open-approval can't take the report, until the Outcome is due; one
// that ends later still reports once, which settles an `unknown`.
func (g *Gate) report(auth *gen.Authorization, key, outcome string) {
	defer g.reporting.Done()
	path := "/v1/authorizations/" + auth.Id.String() + "/outcome"
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(g.closing, 5*time.Second)
		res, err := g.service.post(ctx, path, key+":outcome", gen.OutcomeReportRequest{Outcome: gen.ReportedOutcome(outcome)})
		cancel()
		if g.closing.Err() != nil {
			return
		}
		if err == nil && res.status < 500 {
			// 409: it was settled already. Any other answer won't change on a retry.
			if res.status >= 300 && res.status != http.StatusConflict {
				g.log.Warn("gate: Outcome not reported", "authorization", auth.Id.String(), "outcome", outcome, "status", res.status)
			}
			return
		}
		delay := reportBackoff(attempt)
		if auth.OutcomeDueBy == nil || !g.clock.Now().Add(delay).Before(*auth.OutcomeDueBy) {
			g.log.Warn("gate: Outcome not reported before it was due", "authorization", auth.Id.String(), "outcome", outcome)
			return
		}
		select {
		case <-g.closing.Done():
			return
		case <-time.After(delay):
		}
	}
}
