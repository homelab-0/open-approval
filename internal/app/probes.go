package app

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// probeTimeout bounds the database and compatibility check.
const probeTimeout = 2 * time.Second

// live answers a liveness probe: the process serves.
func live(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) }

// operations is the operator's listener: Prometheus metrics, liveness and
// readiness.
func operations(metrics http.Handler, pool *pgxpool.Pool, policies *policy.Live) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics)
	// Liveness checks only that the process serves: a database outage must
	// not restart it.
	mux.HandleFunc("GET /healthz", live)
	// Readiness needs the database and a valid Policy in force.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
		defer cancel()
		supported, err := db.New(pool).AuthorizationContractSupported(ctx)
		switch {
		case policies.Current() == nil:
			http.Error(w, "no valid Policy", http.StatusServiceUnavailable)
		case err != nil:
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		case !supported:
			http.Error(w, "incompatible authorization contract", http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte("ok\n"))
		}
	})
	return mux
}
