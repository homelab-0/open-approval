// Package workload authenticates the immediate peer on protected listeners.
// A verified identity alone confers no permission to represent a Person.
package workload

import (
	"crypto/tls"
	"errors"
	"net/http"
	"time"
)

var errExpired = errors.New("expired workload connection")

// Peer is the transport observation. Runtime bindings belong to the service.
type Peer struct {
	ID         string
	ValidUntil time.Time
	retire     bool
}

// Verifier authenticates both sides at connection establishment and checks
// the original certificates against current authority on each request.
type Verifier interface {
	ServerTLS() *tls.Config
	ClientTLS(expected string) (*tls.Config, error)
	VerifyPeer(*tls.ConnectionState) (Peer, error)
	VerifyServer(*tls.ConnectionState, string) bool
	Ready() bool
}

// Require never consults bearer credentials to identify a protected caller.
func Require(v Verifier, next func(http.ResponseWriter, *http.Request, Peer)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := v.VerifyPeer(r.TLS)
		if p.retire || errors.Is(err, errExpired) {
			w.Header().Set("Connection", "close")
		}
		if err != nil || !transportHeaders(r) {
			http.Error(w, "workload authentication required", http.StatusForbidden)
			return
		}
		next(w, r, p)
	})
}

// Only the wire protocol may supply headers on this listener. In particular,
// no proxy, session cookie or application token can assert another identity.
func transportHeaders(r *http.Request) bool {
	if len(r.Trailer) != 0 {
		return false
	}
	for key := range r.Header {
		switch http.CanonicalHeaderKey(key) {
		case "Accept", "Accept-Encoding", "Accept-Language", "Content-Type", "Content-Length", "Connection", "User-Agent", "Origin", "Mcp-Protocol-Version", "Mcp-Session-Id", "Last-Event-Id", "X-Request-Id", "Traceparent":
		default:
			return false
		}
	}
	return true
}
