// Package gate is the MCP Gate (ADR-0005): it sits in front of privileged MCP
// servers and lets a tool call through only once Open Approval authorizes
// it. Enrolled credential Runtimes also require a single dispatch claim
// and a final access check before the Gate releases the response.
package gate

import (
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
	"github.com/homelab-0/open-approval/internal/credential"
	"github.com/homelab-0/open-approval/internal/token"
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

// Runtime is a Runtime as the gate knows it: by its gate token.
type Runtime struct {
	// TokenSHA256 holds the hex SHA-256 of the Runtime's gate token; two at once allow rotation.
	TokenSHA256 []string
	// AuthorizationContract is empty for v1. Only explicit enrollment
	// selects the single-claim credential contract for this Runtime.
	AuthorizationContract string
}

func (rt Runtime) validContract() bool {
	return rt.AuthorizationContract == "" || rt.AuthorizationContract == string(credential.PolicyDispatch)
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
	servers  map[string]*mcpServer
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
	enrolled   bool
	credential string
	id         string
	hash       []byte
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
	runtimes, err := runtimeTokens(cfg.Runtimes)
	if err != nil {
		return nil, err
	}
	g := &Gate{
		runtimes: runtimes,
		service: &service{
			url:   cfg.Service.URL,
			token: cfg.Service.Token,
			wait:  cfg.Service.Wait,
			http: &http.Client{
				Transport: &http.Transport{
					Proxy:       nil,
					DialContext: (&net.Dialer{Timeout: connectTimeout}).DialContext,
				},
				// The Integration API never redirects; following one could
				// take the Integration token elsewhere.
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
		},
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
	g.servers = map[string]*mcpServer{}
	for name, server := range cfg.Servers {
		g.servers[name] = &mcpServer{name: name, Server: server}
	}
	return g, nil
}

func runtimeTokens(runtimes map[string]Runtime) ([]runtimeToken, error) {
	var tokens []runtimeToken
	seen := make(map[string]bool)
	for id, rt := range runtimes {
		if !rt.validContract() {
			return nil, fmt.Errorf("runtime %s: unsupported authorization contract", id)
		}
		for _, h := range rt.TokenSHA256 {
			hash, err := hex.DecodeString(h)
			if err != nil || len(hash) != sha256.Size {
				return nil, fmt.Errorf("runtime %s: token_sha256 must be 64 hex characters", id)
			}
			canonical := hex.EncodeToString(hash)
			if seen[canonical] {
				return nil, errors.New("each Gate token must select exactly one Runtime")
			}
			seen[canonical] = true
			tokens = append(tokens, runtimeToken{id: id, hash: hash, credential: token.CredentialID(canonical), enrolled: rt.AuthorizationContract != ""})
		}
	}
	return tokens, nil
}

// Shutdown waits for Outcome reports still being sent until ctx ends, then
// stops them, and releases idle connections.
func (g *Gate) Shutdown(ctx context.Context) {
	reported := make(chan struct{})
	go func() {
		g.reporting.Wait()
		close(reported)
	}()
	select {
	case <-reported:
	case <-ctx.Done():
	}
	g.Close()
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
		g.handleMessage(w, r, server, body, runtime)
	case http.MethodDelete:
		g.forward(w, r, server, nil, nil)
	default:
		// No standalone event stream: the gate passes back only answers to requests.
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// runtime is the Runtime whose gate token made the request.
func (g *Gate) runtime(r *http.Request) (runtimeToken, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" || len(r.Header.Values("Authorization")) != 1 {
		return runtimeToken{}, false
	}
	sum := sha256.Sum256([]byte(token))
	var found runtimeToken
	for _, rt := range g.runtimes {
		if subtle.ConstantTimeCompare(sum[:], rt.hash) == 1 {
			found = rt
		}
	}
	return found, found.id != ""
}

// sessionHeaders pass between client and server in both directions.
var sessionHeaders = []string{"Mcp-Session-Id", "Mcp-Protocol-Version"}

// forward sends the client's request to the server with the gate's
// credential, and passes its answer back as it is, up to the response to
// request id; with no id, all of it.
func (g *Gate) forward(w http.ResponseWriter, r *http.Request, server *mcpServer, body []byte, id json.RawMessage) {
	res, err := g.send(r, server, body)
	if err != nil {
		g.log.Warn("MCP server unreachable", "error", err.Error())
		http.Error(w, "the MCP server is unavailable", http.StatusBadGateway)
		return
	}
	defer res.Body.Close() //nolint:errcheck // a response body
	reply := &replyWriter{w: w, res: res}
	if _, err := readReply(res, id, reply); err != nil {
		g.log.Warn("MCP server's answer cut off", "error", err.Error())
		if !reply.started {
			http.Error(w, "the MCP server's answer was cut off or too large", http.StatusBadGateway)
			return
		}
	}
	reply.start()
}

// send passes the client's request to the server.
func (g *Gate) send(r *http.Request, server *mcpServer, body []byte) (*http.Response, error) {
	req, err := server.newRequest(r.Context(), r.Method, body, r.Header)
	if err != nil {
		return nil, err
	}
	res, err := g.upstream.Do(req) //nolint:gosec // the operator configures each server's URL
	if err != nil {
		return nil, errors.Join(errors.New("MCP server request failed"), err)
	}
	return res, nil
}

func copyReplyHeaders(w http.ResponseWriter, res *http.Response) {
	for _, h := range append([]string{"Content-Type"}, sessionHeaders...) {
		if v := res.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
}

// replyWriter passes a server's reply back to the client as it arrives,
// flushing each write so an event stream's progress isn't held back. The
// response starts, with the server's status and headers, at the first write,
// so a reply that fails before then can still be answered with an error.
type replyWriter struct {
	w       http.ResponseWriter
	res     *http.Response
	started bool
}

func (rw *replyWriter) start() {
	if !rw.started {
		copyReplyHeaders(rw.w, rw.res)
		rw.w.WriteHeader(rw.res.StatusCode)
		rw.started = true
	}
}

func (rw *replyWriter) Write(p []byte) (int, error) {
	rw.start()
	n, err := rw.w.Write(p)
	_ = http.NewResponseController(rw.w).Flush() // a writer that can't flush sends at the end
	return n, err
}
