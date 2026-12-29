package app

import (
	"context"
	"net/http"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/workload"
)

func openIdentity(ctx context.Context, c *config.Workload) (*workload.SPIFFE, error) {
	return workload.NewSPIFFE(ctx, workload.Config{Socket: c.Socket, ID: c.ID, Peers: c.Peers}, clock.Real{})
}

// Until v2 can check a durable registration, transport health is the only
// operation available. This listener cannot reach a v1 handler.
func protectedAPI(v workload.Verifier) http.Handler {
	return workload.Require(v, func(w http.ResponseWriter, r *http.Request, _ workload.Peer) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		workloadUnavailable(w, r)
	})
}

func workloadUnavailable(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "protected operations unavailable", http.StatusServiceUnavailable)
}

func workloadProbes(mux *http.ServeMux, ready func(context.Context) bool) {
	mux.HandleFunc("GET /readyz/workload", workloadUnavailable)
	mux.HandleFunc("GET /readyz/identity", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
		defer cancel()
		if !ready(ctx) {
			http.Error(w, "workload identity unavailable", http.StatusServiceUnavailable)
			return
		}
		live(w, r)
	})
}
