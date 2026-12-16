// Package gate is the MCP Gate (ADR-0005): it sits in front of privileged MCP
// servers and lets a tool call through to one only once open-approval
// authorizes it. Every other message passes through untouched, so the gate
// needs no MCP library and changes nothing the client or the server sends.
package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/homelab-0/open-approval/internal/clock"
)

// Config is what the gate fronts, and whom it lets in.
type Config struct {
	Service  Service
	Servers  map[string]Server
	Runtimes map[string]Runtime
}

// Service is how the gate reaches open-approval's Integration API.
type Service struct {
	URL   string
	Token string
	// Wait is how many seconds an Authorization long-polls for a Decision, 0 to 50.
	Wait int
}

// Server is one MCP server behind the gate.
type Server struct {
	URL string
	// Credential is the bearer token the gate presents to the server. Only the
	// gate holds it, so the server is reachable only through the gate.
	Credential string
	// Account names the account behind Credential; changing it invalidates Grants.
	Account string
	Tools   map[string]Tool
}

// Tool is what the operator says about one of a server's tools.
type Tool struct {
	// Permission is the declared level: read, write or destructive.
	Permission string
	// Preview lists the JSON Pointers into the call's arguments Reviewers see.
	Preview []string
}

// Runtime is an agent the gate knows by its gate token.
type Runtime struct {
	// TokenSHA256 holds the hex SHA-256 of the Runtime's gate token; two at once allow rotation.
	TokenSHA256 []string
}

// Options are the gate's dependencies.
type Options struct {
	Logger *slog.Logger
	// Clock tells the time for Outcome deadlines and the circuit breaker; the
	// system clock by default.
	Clock clock.Clock
	// AnswerAllowance is how long open-approval may take to answer an
	// Authorization, on top of its wait; 5 s by default.
	AnswerAllowance time.Duration
	// Metrics, if set, is where the gate registers its metrics.
	Metrics prometheus.Registerer
}

// Gate is an http.Handler serving each server at /<server>/mcp.
type Gate struct {
	service  *service
	servers  map[string]Server
	catalogs map[string]*catalog
	runtimes []runtimeToken
	upstream *http.Client
	log      *slog.Logger
	clock    clock.Clock
	// unavailable counts the calls refused because open-approval couldn't answer.
	unavailable prometheus.Counter

	// closing ends Outcome reports still being retried; reporting counts them.
	closing   context.Context
	close     context.CancelFunc
	reporting sync.WaitGroup
}

type runtimeToken struct {
	id   string
	hash []byte
}

// maxRequestBytes bounds a message from a client; maxResponseBytes one from a server.
const (
	maxRequestBytes  = 1 << 20
	maxResponseBytes = 16 << 20
)

// Calls to open-approval: the connect timeout, the default allowance on top
// of wait, and the circuit breaker.
const (
	connectTimeout   = 2 * time.Second
	defaultAllowance = 5 * time.Second
	breakerThreshold = 5
	breakerOpenFor   = 10 * time.Second
)

// New returns a gate for cfg.
func New(cfg Config, opts Options) (*Gate, error) {
	g := &Gate{
		service: &service{
			url:   cfg.Service.URL,
			token: cfg.Service.Token,
			wait:  cfg.Service.Wait,
			http: &http.Client{Transport: &http.Transport{
				Proxy:       nil,
				DialContext: (&net.Dialer{Timeout: connectTimeout}).DialContext,
			}},
		},
		servers: cfg.Servers,
		upstream: &http.Client{
			Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true},
			// A redirect could take the gate's credential elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:   opts.Logger,
		clock: opts.Clock,
	}
	if g.log == nil {
		g.log = slog.New(slog.DiscardHandler)
	}
	if g.clock == nil {
		g.clock = clock.Real{}
	}
	g.service.allowance = opts.AnswerAllowance
	if g.service.allowance <= 0 {
		g.service.allowance = defaultAllowance
	}
	g.service.breaker = &breaker{clock: g.clock, threshold: breakerThreshold, openFor: breakerOpenFor}
	g.unavailable = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "open_approval_gate_approval_unavailable_total",
		Help: "Tool calls the MCP Gate refused because open-approval couldn't answer.",
	})
	if opts.Metrics != nil {
		if err := opts.Metrics.Register(g.unavailable); err != nil {
			return nil, err
		}
	}
	g.closing, g.close = context.WithCancel(context.Background())
	g.catalogs = map[string]*catalog{}
	for name := range cfg.Servers {
		g.catalogs[name] = &catalog{}
	}
	for id, rt := range cfg.Runtimes {
		for _, h := range rt.TokenSHA256 {
			hash, err := hex.DecodeString(h)
			if err != nil || len(hash) != sha256.Size {
				return nil, fmt.Errorf("runtime %s: token_sha256 must be 64 hex characters", id)
			}
			g.runtimes = append(g.runtimes, runtimeToken{id: id, hash: hash})
		}
	}
	return g, nil
}

// Close stops Outcome reports still being retried, and releases idle connections.
func (g *Gate) Close() {
	g.close()
	g.reporting.Wait()
	g.upstream.CloseIdleConnections()
	g.service.http.CloseIdleConnections()
}

// ServeHTTP serves the MCP endpoint of each server.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/mcp")
	server, known := g.servers[name]
	if !ok || !known {
		http.NotFound(w, r)
		return
	}
	runtime, ok := g.runtime(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="open-approval gate"`)
		http.Error(w, "a gate token is required", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodPost:
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
		if err != nil {
			http.Error(w, "the request is too large", http.StatusRequestEntityTooLarge)
			return
		}
		g.handleMessage(w, r, name, server, body, runtime)
	case http.MethodDelete:
		g.forward(w, r, server, nil, nil)
	default:
		// No standalone event stream: the gate relays only answers to requests.
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// runtime is the Runtime whose gate token made the request.
func (g *Gate) runtime(r *http.Request) (string, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	found := ""
	for _, rt := range g.runtimes {
		if subtle.ConstantTimeCompare(sum[:], rt.hash) == 1 {
			found = rt.id
		}
	}
	return found, found != ""
}

// sessionHeaders pass between client and server in both directions.
var sessionHeaders = []string{"Mcp-Session-Id", "Mcp-Protocol-Version"}

// forward sends the client's request to the server with the gate's
// credential, and passes its answer back as it is, up to the response to
// request id; with no id, all of it.
func (g *Gate) forward(w http.ResponseWriter, r *http.Request, server Server, body []byte, id json.RawMessage) {
	res, err := g.send(r, server, body)
	if err != nil {
		g.log.Warn("gate: MCP server unreachable", "error", err.Error())
		http.Error(w, "the MCP server is unavailable", http.StatusBadGateway)
		return
	}
	defer res.Body.Close() //nolint:errcheck // a response body
	relayHeaders(w, res)
	w.WriteHeader(res.StatusCode)
	if _, err := readReply(res, id, flushingWriter{w}); err != nil {
		g.log.Warn("MCP server's answer cut off", "error", err.Error())
	}
}

func (g *Gate) send(r *http.Request, server Server, body []byte) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, server.URL, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	for _, h := range sessionHeaders {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if server.Credential != "" {
		req.Header.Set("Authorization", "Bearer "+server.Credential)
	}
	res, err := g.upstream.Do(req) //nolint:gosec // the operator configures each server's URL
	if err != nil {
		return nil, errors.Join(errors.New("MCP server request failed"), err)
	}
	return res, nil
}

func relayHeaders(w http.ResponseWriter, res *http.Response) {
	for _, h := range append([]string{"Content-Type"}, sessionHeaders...) {
		if v := res.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
}

// flushingWriter flushes after each write, so an event stream arrives as it is sent.
type flushingWriter struct{ w http.ResponseWriter }

func (f flushingWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	_ = http.NewResponseController(f.w).Flush() // a writer that can't flush sends at the end
	return n, err
}
