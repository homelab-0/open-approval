package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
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
	defer g.Close()
	go g.ReadCatalogs(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/{server}/mcp", func(w http.ResponseWriter, r *http.Request) {
		httpx.RecordRoute(r)
		g.ServeHTTP(w, r)
	})
	listeners := []struct {
		name, addr string
		h          http.Handler
	}{
		{"gate", env.Addr, httpx.Wrap(mux, "gate", log, httpx.NewMetrics(reg))},
		{"metrics", env.MetricsAddr, gateOperations(promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))},
	}
	var servers []*http.Server
	for _, l := range listeners {
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			for _, srv := range servers {
				_ = srv.Close()
			}
			fmt.Fprintf(stderr, "open-approval: listen %s on %s: %v\n", l.name, l.addr, err)
			return 1
		}
		srv := &http.Server{
			Handler:           l.h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			// No write timeout: a tool call takes as long as its server
			// does, and the MCP client sets its own limit.
			IdleTimeout: 120 * time.Second,
			ErrorLog:    slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
		servers = append(servers, srv)
		go func(name string) {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("listener stopped", "listener", name, "error", err.Error())
			}
		}(l.name)
		log.Info("listening", "listener", l.name, "addr", ln.Addr().String())
	}

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	code := 0
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
			fmt.Fprintf(stderr, "open-approval: shutdown: %v\n", err)
			code = 1
		}
	}
	return code
}

// gateOperations serves the gate's metrics and probes. Readiness covers the
// gate only: an open-approval outage is a metric and a log line, and every
// call refused meanwhile fails closed.
func gateOperations(metrics http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics)
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) }
	mux.HandleFunc("GET /healthz", ok)
	mux.HandleFunc("GET /readyz", ok)
	return mux
}
