package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// listener is one of the process's HTTP listeners.
type listener struct {
	name, addr string
	h          http.Handler
	tlsConfig  *tls.Config
}

// listen opens each listener and serves it in the background. A
// writeTimeout of 0 sets none. If one can't open, those already open are
// closed.
func listen(log *slog.Logger, writeTimeout time.Duration, ls []listener) (map[string]net.Listener, []*http.Server, error) {
	opened := map[string]net.Listener{}
	var servers []*http.Server
	for _, l := range ls {
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			for _, o := range opened {
				_ = o.Close()
			}
			return nil, nil, fmt.Errorf("listen %s on %s: %w", l.name, l.addr, err)
		}
		if l.tlsConfig != nil {
			ln = tls.NewListener(ln, l.tlsConfig)
		}
		opened[l.name] = ln
		srv := &http.Server{
			Handler:           l.h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      writeTimeout,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
		servers = append(servers, srv)
		go func(name string) {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("listener stopped", "listener", name, "error", err.Error())
			}
		}(l.name)
		log.Info("listening", "listener", l.name, "addr", ln.Addr().String())
	}
	return opened, servers, nil
}

// shutdown stops the servers gracefully, closing outright any that are
// still busy when ctx ends.
func shutdown(ctx context.Context, servers []*http.Server) error {
	var errs []error
	for _, srv := range servers {
		if err := srv.Shutdown(ctx); err != nil {
			errs = append(errs, err, srv.Close())
		}
	}
	return errors.Join(errs...)
}
