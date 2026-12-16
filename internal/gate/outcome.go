package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	var reply bytes.Buffer
	msg, err := readReply(res, id, &reply)
	if err != nil {
		http.Error(w, "the MCP server's answer was cut off or too large", http.StatusBadGateway)
		return unknown
	}
	relayHeaders(w, res)
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(reply.Bytes())
	if res.StatusCode == http.StatusOK && succeeded(msg) {
		return executed
	}
	return unknown
}

// neverSent reports a request that failed before a connection to the server existed.
func neverSent(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// succeeded reports whether msg, the server's response, is a result that isn't an error.
func succeeded(msg []byte) bool {
	var res struct {
		Result *struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	return msg != nil && json.Unmarshal(msg, &res) == nil && res.Result != nil && !res.Result.IsError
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
