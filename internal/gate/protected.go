package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/workload"
)

// Protected has its own listener and authorization client. It loads no
// v1 credentials. The optional routes file contains only origin assignments
// and downstream configuration. Without it only identity health is available.
type Protected struct {
	http.Handler
	verifier   workload.Verifier
	transport  *http.Transport
	healthURL  string
	serviceURL string
	audience   string
	routes     map[string]originRoute
	shared     map[string]originRoute
	challenges challengeStore
	provider   *http.Client
}

func NewProtected(v workload.Verifier, origin, serviceID string) (*Protected, error) {
	cfg, err := v.ClientTLS(serviceID)
	if err != nil {
		return nil, err
	}
	p := &Protected{
		verifier: v, serviceURL: origin, audience: serviceID, healthURL: origin + "/healthz",
		// Pin the service on a fresh connection for every request.
		// RoundTrip sends no caller headers, follows no redirect, and uses no proxy.
		transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true},
	}
	p.Handler = workload.Require(v, p.serve)
	return p, nil
}

func (p *Protected) IdentityReady(ctx context.Context) bool {
	if !p.verifier.Ready() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.healthURL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return false
	}
	resp, err := p.transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent && p.verifier.VerifyServer(resp.TLS, p.audience)
}

func (p *Protected) serve(w http.ResponseWriter, r *http.Request, peer workload.Peer) {
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" && p.IdentityReady(r.Context()) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if p.routes == nil {
		http.Error(w, "protected operations unavailable", http.StatusServiceUnavailable)
		return
	}
	if route, ok := p.shared[r.RequestURI]; ok && peer.ID == route.Gateway && r.Method == "POST" {
		p.offer(w, r, route)
		return
	}
	route, ok := p.routes[peer.ID]
	if ok && route.Gateway != "" && r.RequestURI == protected.ConfirmPath && r.Method == "POST" {
		p.confirm(w, r, route)
		return
	}
	if !ok || route.Gateway != "" || r.Method != "POST" || r.URL.Path != "/"+route.Route+"/mcp" || r.URL.RawQuery != "" || r.Header.Get("Mcp-Session-Id") != "" || r.Header.Get("Last-Event-Id") != "" {
		http.Error(w, "protected route unavailable", http.StatusForbidden)
		return
	}
	p.handle(w, r, route)
}

type originRoute struct {
	Gateway      string `yaml:"gateway_spiffe_id"`
	GatewayRoute string `yaml:"gateway_route"`
	DelegationID string `yaml:"delegation_id"`
	Origin       string `yaml:"spiffe_id"`
	Binding      string `yaml:"binding_id"`
	Revision     int64  `yaml:"assignment_revision"`
	Route        string `yaml:"route"`
	runtime      string
	server       *mcpServer
}

// Activate is called once before accepting traffic. Do not interpret a
// credential Gate file or silently ignore clients without assignments.
func (p *Protected) Activate(path string, peers []string) error {
	var file struct {
		Bindings map[string]originRoute `yaml:"bindings"`
		Servers  map[string]serverFile  `yaml:"servers"`
	}
	if err := decodeFile(path, &file); err != nil {
		return err
	}
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	servers := loadServers(file.Servers, fail, readSecret(path, fail))
	routes := map[string]originRoute{}
	gateways := map[string]bool{}
	shared := map[string]originRoute{}
	for id, b := range file.Bindings {
		s, exists := servers[b.Route]
		if !exists || !runtimeID.MatchString(id) || !runtimeID.MatchString(b.Binding) || b.Revision < 1 || b.DelegationID != "" && uuid.Validate(b.DelegationID) != nil ||
			!slices.Contains(peers, b.Origin) || routes[b.Origin].server != nil || len(s.Tools) == 0 {
			return errors.New("expected one registered route for each exact origin with configured tools")
		}
		for _, tool := range s.Tools {
			if tool.Permission == "" || len(tool.Preview) != 0 {
				return errors.New("protected tools require an explicit Permission and no preview fields")
			}
		}
		b.runtime = id
		b.server = &mcpServer{Server: s, name: b.Route}
		if b.Gateway != "" || b.GatewayRoute != "" {
			path := "/shared/" + b.GatewayRoute + "/mcp"
			if !runtimeID.MatchString(b.GatewayRoute) || !slices.Contains(peers, b.Gateway) || b.DelegationID == "" || shared[path].server != nil {
				return errors.New("shared routes require distinct paths, a registered gateway and interactive consent")
			}
			gateways[b.Gateway] = true
			shared[path] = b
		}
		routes[b.Origin] = b
	}
	for id := range gateways {
		if routes[id].server != nil {
			return errors.New("a gateway cannot be an originating Runtime")
		}
	}
	if len(routes) == 0 || len(routes)+len(gateways) != len(peers) {
		return errors.New("protected bindings must match the configured SPIFFE peers")
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	p.provider = &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p.shared = shared
	p.routes = routes
	return nil
}

func (p *Protected) Close() {
	p.transport.CloseIdleConnections()
	if p.provider != nil {
		p.provider.CloseIdleConnections()
	}
}

func (p *Protected) Ready(ctx context.Context) bool {
	if p.routes == nil || !p.verifier.Ready() {
		return false
	}
	for _, b := range p.routes {
		for tool, settings := range b.server.Tools {
			check := protected.Route{Gateway: b.Gateway, GatewayRoute: b.GatewayRoute, DelegationID: b.DelegationID, Runtime: b.runtime, Origin: b.Origin, Binding: b.Binding, Revision: b.Revision, Connection: b.Route,
				Account: b.server.Account, Action: b.Route + "." + tool, Permission: settings.Permission}
			if _, status := p.post(ctx, "ready", check); status != http.StatusNoContent {
				return false
			}
		}
	}
	return true
}

// A lost dispatch response cannot be retried as permission to send. Each
// exchange verifies the actual service connection and rejects redirects.
func (p *Protected) post(ctx context.Context, op string, body any) (protected.Reply, int) {
	var out protected.Reply
	raw, err := json.Marshal(body)
	if err != nil {
		return out, http.StatusServiceUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.serviceURL+"/v2/"+op, bytes.NewReader(raw))
	if err != nil {
		return out, http.StatusServiceUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := p.transport.RoundTrip(req)
	if err != nil {
		return out, http.StatusServiceUnavailable
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	if err != nil || len(data) > 65536 {
		return out, http.StatusServiceUnavailable
	}
	if res.StatusCode == http.StatusOK && json.Unmarshal(data, &out) != nil {
		return protected.Reply{}, http.StatusServiceUnavailable
	}
	if !p.verifier.VerifyServer(res.TLS, p.audience) {
		return protected.Reply{}, http.StatusServiceUnavailable
	}
	return out, res.StatusCode
}
