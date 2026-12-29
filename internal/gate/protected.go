package gate

import (
	"context"
	"net/http"
	"time"

	"github.com/homelab-0/open-approval/internal/workload"
)

// Protected is deliberately separate from Gate. It owns neither the legacy
// Integration token nor a provider credential. Until v2 verifies the binding,
// the only successful request is an authenticated transport health check.
type Protected struct {
	http.Handler
	verifier  workload.Verifier
	transport *http.Transport
	healthURL string
}

func NewProtected(v workload.Verifier, origin, serviceID string) (*Protected, error) {
	cfg, err := v.ClientTLS(serviceID)
	if err != nil {
		return nil, err
	}
	p := &Protected{
		verifier: v, healthURL: origin + "/healthz",
		// Pin the service on a fresh connection for every probe. RoundTrip
		// sends no caller headers, follows no redirect, and uses no proxy.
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
	return resp.StatusCode == http.StatusNoContent && p.verifier.Ready()
}

func (p *Protected) serve(w http.ResponseWriter, r *http.Request, _ workload.Peer) {
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" && p.IdentityReady(r.Context()) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Error(w, "protected operations unavailable", http.StatusServiceUnavailable)
}
