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

func workloadUnavailable(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "protected operations unavailable", http.StatusServiceUnavailable)
}

func workloadProbes(mux *http.ServeMux, identity, operations func(context.Context) bool) {
	mux.HandleFunc("GET /readyz/workload", workloadProbe(operations))
	mux.HandleFunc("GET /readyz/identity", workloadProbe(identity))
}

func workloadProbe(ready func(context.Context) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
		defer cancel()
		if !ready(ctx) {
			workloadUnavailable(w, r)
			return
		}
		live(w, r)
	}
}
