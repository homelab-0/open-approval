// Package shared implements the trusted Runtime's half of shared gateway
// confirmation. The selector receives only the augmented tool arguments.
// The returned challenge never selects a session, operation or destination.
package shared

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/callinput"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/workload"
	sa "github.com/homelab-0/open-approval/sessionauthority"
)

var (
	ErrRefused = errors.New("shared call refused")
	// ErrUnavailable means the outcome is unknown. Never retry with a new
	// operation key just because the response could not be verified.
	ErrUnavailable = errors.New("shared call outcome unavailable")
)

// Pending belongs to exactly one in-flight operation and one login.
// Keep it in the trusted backend, never in model or gateway state.
type Pending struct {
	args         json.RawMessage
	attempt      sa.Attempt
	confirm      protected.Confirmation
	origin, gate string
	expires      time.Time
}

// Prepare runs before choosing the Connector credentials. The trusted backend
// supplies the assignment, expected Gate, gateway route and operation key.
// Persist Attempt() with the Session Authority before forwarding Arguments().
func Prepare(s sa.Session, i sa.Intent, args json.RawMessage) (*Pending, error) {
	now := time.Now()
	k, err := uuid.Parse(i.Key)
	x := &i.Invocation
	if err != nil || k == uuid.Nil || k.String() != i.Key || s.ID == uuid.Nil || !now.Before(s.Expires) {
		return nil, ErrRefused
	}
	if i.Gateway == "" || i.Gateway == i.Origin || i.Gateway == i.Gate ||
		!routeName.MatchString(i.GatewayRoute) || i.Gate == "" || i.Origin == "" {
		return nil, ErrRefused
	}
	if i.Operation != "authorizations" || i.Reference != uuid.Nil || i.AuthorizationID != uuid.Nil ||
		i.RequestID != uuid.Nil || x.Resource != nil || !strings.HasPrefix(x.Action, x.Connection+".") ||
		len(args) > 1<<20 || callinput.CheckOperation(args) != nil {
		return nil, ErrRefused
	}
	var input map[string]json.RawMessage
	if json.Unmarshal(args, &input) != nil || input == nil {
		return nil, ErrRefused
	}
	for name := range input {
		if strings.EqualFold(name, "oa_ref") {
			return nil, ErrRefused
		}
	}
	connection := gen.Connection{Id: x.Connection, Label: x.Connection, Account: gen.Account{Id: x.Account}}
	digest, err := callinput.Digest(gen.Invocation{RuntimeId: x.Runtime, Connection: connection, Action: gen.Action{Id: x.Action}}, args)
	if err != nil || x.Digest != "" && x.Digest != digest {
		return nil, ErrRefused
	}
	x.Digest = digest
	i.Reference = uuid.New()
	input["oa_ref"], err = json.Marshal(i.Reference)
	if err != nil {
		return nil, ErrRefused
	}
	wire, err := json.Marshal(input)
	if err != nil {
		return nil, ErrRefused
	}
	a := s.Bind(i, now)
	return &Pending{args: wire, origin: i.Origin, gate: i.Gate, attempt: a, expires: s.Expires,
		confirm: protected.Confirmation{Reference: i.Reference, Attempt: a.ID, Session: s.ID, Key: k, Digest: digest}}, nil
}

func (p *Pending) Attempt() sa.Attempt        { return p.attempt }
func (p *Pending) Arguments() json.RawMessage { return bytes.Clone(p.args) }

// Client authenticates a single Runtime to a fixed, independently pinned Gate.
type Client struct {
	id                 *workload.SPIFFE
	origin, gate, base string
	transport          *http.Transport
}

func NewClient(ctx context.Context, socket, origin, gate, base string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" || u.User != nil || base != "https://"+u.Host {
		return nil, ErrRefused
	}
	id, err := workload.NewSPIFFE(ctx, workload.Config{ID: origin, Socket: socket, Peers: []string{gate}}, clock.Real{})
	if err != nil {
		return nil, err
	}
	cfg, err := id.ClientTLS(gate)
	if err != nil {
		id.Close()
		return nil, err
	}
	return &Client{id: id, origin: origin, gate: gate, base: base, transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, DisableCompression: true}}, nil
}

func (c *Client) Ready() bool { return c.id.Ready() }
func (c *Client) Close()      { c.transport.CloseIdleConnections(); c.id.Close() }

// Confirm returns only this operation's MCP reply. The caller hands in the
// opaque challenge received on the original Connector call.
func (p *Pending) Confirm(ctx context.Context, c *Client, challenge string) (json.RawMessage, error) {
	id, err := uuid.Parse(challenge)
	msg := p.confirm
	if err != nil || id == uuid.Nil || id.String() != challenge || p.origin != c.origin || p.gate != c.gate || !time.Now().Before(p.expires) || !time.Now().Before(p.attempt.Expires) {
		return nil, ErrRefused
	}
	msg.Challenge = id
	raw, err := json.Marshal(msg)
	if err != nil {
		return nil, ErrRefused
	}
	body, status, err := c.post(ctx, protected.ConfirmPath, raw)
	var reply struct {
		ID uuid.UUID `json:"id"`
	}
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK || json.Unmarshal(body, &reply) != nil || reply.ID != msg.Key || !time.Now().Before(p.expires) || !time.Now().Before(p.attempt.Expires) {
		return nil, ErrUnavailable
	}
	return body, nil
}

func (c *Client) post(ctx context.Context, path string, raw []byte) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", c.base+path, bytes.NewReader(raw))
	if err != nil || !c.Ready() {
		return nil, 0, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.transport.RoundTrip(req)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	defer res.Body.Close()
	const limit = 16 << 20
	out, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(out) > limit || !c.id.VerifyServer(res.TLS, c.gate) {
		return nil, 0, ErrUnavailable
	}
	if res.StatusCode == http.StatusForbidden && string(out) == "shared call refused\n" {
		return nil, 0, ErrRefused
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusAccepted {
		return nil, 0, ErrUnavailable
	}
	return out, res.StatusCode, nil
}
