package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/logging"
)

// runGate runs the MCP Gate until ctx is cancelled. It needs no database:
// open-approval is reached through its Integration API.
func runGate(ctx context.Context, getenv func(string) string, stderr io.Writer) int {
	env, err := config.LoadGate(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: configuration: %v\n", err)
		return 1
	}
	log := logging.New(stderr, env.LogLevel)
	cfg, err := gate.Load(env.ConfigFile)
	if err != nil {
		log.Error("gate configuration rejected", "error", err.Error())
		fmt.Fprintf(stderr, "open-approval: gate configuration: %v\n", err)
		return 1
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	g, err := gate.New(cfg, gate.Options{Logger: log, Metrics: reg})
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: gate: %v\n", err)
		return 1
	}
	defer g.Close() // if it never got to Shutdown
	go g.KeepCatalogs(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/{server}/mcp", func(w http.ResponseWriter, r *http.Request) {
		httpx.RecordRoute(r)
		g.ServeHTTP(w, r)
	})
	// No write timeout: a tool call takes as long as its server does, and
	// the MCP client sets its own limit.
	_, servers, err := listen(log, 0, []listener{
		{"gate", env.Addr, httpx.Wrap(mux, "gate", log, httpx.NewMetrics(reg))},
		{"metrics", env.MetricsAddr, gateOperations(promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))},
	})
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err = shutdown(shutdownCtx, servers)
	// Calls that ended may still be reporting their Outcomes.
	g.Shutdown(shutdownCtx)
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: shutdown: %v\n", err)
		return 1
	}
	return 0
}

// gateOperations serves the gate's metrics and probes. Readiness covers the
// gate only: an open-approval outage is a metric and a log line, and every
// call refused meanwhile fails closed.
func gateOperations(metrics http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics)
	mux.HandleFunc("GET /healthz", live)
	mux.HandleFunc("GET /readyz", live)
	return mux
}
