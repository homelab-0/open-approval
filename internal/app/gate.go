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
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	ops := http.NewServeMux()
	ops.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	ops.HandleFunc("GET /healthz", live)
	front := listener{name: "gate", addr: env.Addr}
	var drain func(context.Context)
	if w := env.Workload; w != nil {
		identity, err := openIdentity(ctx, w)
		if err != nil {
			fmt.Fprintf(stderr, "open-approval: workload identity: %v\n", err)
			return 1
		}
		defer identity.Close()
		protected, err := gate.NewProtected(identity, w.ServiceURL, w.ServiceID, gate.ProtectedOptions{Logger: log})
		if err != nil {
			fmt.Fprintln(stderr, "open-approval: invalid SPIFFE service identity")
			return 1
		}
		if w.GateConfig != "" {
			if err := protected.Activate(w.GateConfig, w.Peers); err != nil {
				fmt.Fprintf(stderr, "open-approval: protected Gate: %v\n", err)
				return 1
			}
			defer protected.Close()
		}
		front.addr, front.tlsConfig, front.h = w.Addr, identity.ServerTLS(), protected
		workloadProbes(ops, protected.IdentityReady, protected.Ready)
		ops.HandleFunc("GET /readyz", workloadProbe(protected.Ready))
	} else {
		cfg, err := gate.Load(env.ConfigFile)
		if err != nil {
			log.Error("gate configuration rejected", "error", err.Error())
			fmt.Fprintf(stderr, "open-approval: gate configuration: %v\n", err)
			return 1
		}
		g, err := gate.New(cfg, gate.Options{Logger: log, Metrics: reg})
		if err != nil {
			fmt.Fprintf(stderr, "open-approval: gate: %v\n", err)
			return 1
		}
		defer g.Close()
		go g.KeepCatalogs(ctx)
		drain = g.Shutdown
		mux := http.NewServeMux()
		mux.HandleFunc("/{server}/mcp", func(w http.ResponseWriter, r *http.Request) {
			httpx.RecordRoute(r)
			g.ServeHTTP(w, r)
		})
		front.h = mux
		// Compatibility mode reports service outages as metrics, not loss of readiness.
		ops.HandleFunc("GET /readyz", live)
	}
	front.h = httpx.Wrap(front.h, "gate", log, httpx.NewMetrics(reg))
	// No write timeout: a tool call takes as long as its server does, and
	// the MCP client sets its own limit.
	_, servers, err := listen(log, 0, []listener{front, {name: "metrics", addr: env.MetricsAddr, h: ops}})
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err = shutdown(shutdownCtx, servers)
	// Calls that ended may still be reporting their Outcomes.
	if drain != nil {
		drain(shutdownCtx)
	}
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: shutdown: %v\n", err)
		return 1
	}
	return 0
}
