package gate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/homelab-0/open-approval/internal/api/gen"
)

// dispatch forwards an authorized call, passes the server's answer back as it
// is, and says what happened. Only a call that never reached the server is
// not-executed: a tool that fails may still have written part of its work.
func (g *Gate) dispatch(w http.ResponseWriter, r *http.Request, server *mcpServer, body []byte, id json.RawMessage) gen.ReportedOutcome {
	res, err := g.send(r, server, body)
	if err != nil {
		g.log.Warn("MCP server unreachable", "error", err.Error())
		http.Error(w, "the MCP server is unavailable", http.StatusBadGateway)
		if neverSent(err) {
			return gen.NotExecuted
		}
		return gen.Unknown
	}
	defer res.Body.Close() //nolint:errcheck // a response body
	reply := &replyWriter{w: w, res: res}
	msg, err := readReply(res, id, reply)
	if err != nil {
		g.log.Warn("MCP server's answer cut off", "error", err.Error())
		if !reply.started {
			http.Error(w, "the MCP server's answer was cut off or too large", http.StatusBadGateway)
		}
		return gen.Unknown
	}
	reply.start()
	if res.StatusCode == http.StatusOK && succeeded(msg) {
		return gen.Executed
	}
	return gen.Unknown
}

// sendProvider buffers the single matching reply until the Gate has
// checked result access. Never forward provider headers or SSE progress.
func sendProvider(client *http.Client, req *http.Request, id json.RawMessage, success func([]byte) bool) (json.RawMessage, gen.ReportedOutcome) {
	res, err := client.Do(req) //nolint:gosec // fixed operator-supplied provider endpoint
	if err != nil {
		if neverSent(err) {
			return nil, gen.NotExecuted
		}
		return nil, gen.Unknown
	}
	defer res.Body.Close() //nolint:errcheck // a response body
	body, err := readReply(res, id, io.Discard)
	if err != nil || res.StatusCode != http.StatusOK || !success(body) {
		return nil, gen.Unknown
	}
	return body, gen.Executed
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
func (g *Gate) report(auth *gen.Authorization, key string, outcome gen.ReportedOutcome) {
	defer g.reporting.Done()
	path := "/v1/authorizations/" + auth.Id.String() + "/outcome"
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(g.closing, 5*time.Second)
		res, err := g.service.post(ctx, path, key+":outcome", gen.OutcomeReportRequest{Outcome: outcome})
		cancel()
		if g.closing.Err() != nil {
			return
		}
		if err == nil && res.status < 500 {
			// 409: it was settled already. Any other answer won't change on a retry.
			if res.status >= 300 && res.status != http.StatusConflict {
				g.log.Warn("Outcome not reported", "authorization", auth.Id.String(), "outcome", string(outcome), "status", res.status)
			}
			return
		}
		delay := reportBackoff(attempt)
		if auth.OutcomeDueBy == nil || !g.clock.Now().Add(delay).Before(*auth.OutcomeDueBy) {
			g.log.Warn("Outcome not reported before it was due", "authorization", auth.Id.String(), "outcome", string(outcome))
			return
		}
		select {
		case <-g.closing.Done():
			return
		case <-time.After(delay):
		}
	}
}
