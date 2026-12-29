// Command sharedprobe runs one part of the disposable Kubernetes proof.
// The trusted test backend reaches fixture controls through Kubernetes
// port-forward only. No application or Gateway can call the control API.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/workload"
	sa "github.com/homelab-0/open-approval/sessionauthority"
	"github.com/homelab-0/open-approval/shared"
)

const (
	prefix       = "spiffe://example.org/ns/approvals/sa/"
	gate         = prefix + "oa-approval-protected-gate"
	service      = prefix + "oa-approval-service"
	socket       = "unix:///spiffe-workload-api/spire-agent.sock"
	endpoint     = "https://oa-approval-protected-gate:8443"
	peerEndpoint = "https://peer-protected-gate:8443"
)

func serve(addr string, h http.Handler, config *tls.Config) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if config != nil {
		ln = tls.NewListener(ln, config)
	}
	return (&http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 70 * time.Second}).Serve(ln)
}

func main() {
	if err := run(context.Background(), os.Getenv("ROLE")); err != nil {
		log.Fatal("fixture unavailable")
	}
}

func run(ctx context.Context, role string) error {
	mux := http.NewServeMux()
	switch role {
	case "sessions":
		var mu sync.Mutex
		sessions := map[uuid.UUID]sa.Session{}
		attempts := map[uuid.UUID]sa.Attempt{}
		ended := map[uuid.UUID]bool{}
		var unavailable bool
		mux.HandleFunc("POST /status", func(w http.ResponseWriter, r *http.Request) {
			var change struct {
				End     uuid.UUID
				Offline bool
			}
			mu.Lock()
			defer mu.Unlock()
			if json.NewDecoder(r.Body).Decode(&change) != nil {
				w.WriteHeader(400)
				return
			}
			unavailable = change.Offline
			if change.End != uuid.Nil {
				ended[change.End] = true
			}
		})
		lookup := func(_ context.Context, id, aid uuid.UUID) (sa.Status, error) {
			mu.Lock()
			defer mu.Unlock()
			s, ok := sessions[id]
			if !ok || unavailable {
				return sa.Status{}, errors.New("unknown session")
			}
			return sa.Status{Session: s, Attempt: attempts[aid], Ended: ended[id]}, nil
		}
		h, err := sa.New(ctx, socket, prefix+role, service, lookup)
		if err != nil {
			return err
		}
		defer h.Close()
		// Both records come from the trusted fixture backend over its private
		// control channel before it calls the Connector. No replacement allowed.
		mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
			var s sa.Session
			mu.Lock()
			defer mu.Unlock()
			if json.NewDecoder(r.Body).Decode(&s) != nil || s.ID == uuid.Nil || sessions[s.ID].ID != uuid.Nil || s.ClientID != "chat" || s.Issuer != "https://dex:5556" {
				w.WriteHeader(403)
				return
			}
			sessions[s.ID] = s
		})
		mux.HandleFunc("POST /bind", func(w http.ResponseWriter, r *http.Request) {
			var a sa.Attempt
			mu.Lock()
			defer mu.Unlock()
			if json.NewDecoder(r.Body).Decode(&a) != nil || a.ID == uuid.Nil || attempts[a.ID].ID != uuid.Nil || sessions[a.SessionID].ID == uuid.Nil {
				w.WriteHeader(403)
				return
			}
			attempts[a.ID] = a
		})
		go func() {
			if serve(":8445", h, h.ServerTLS()) != nil {
				log.Fatal("authority unavailable")
			}
		}()
	case "connector":
		var hashes map[string]string
		if err := json.Unmarshal([]byte(os.Getenv("HASHES")), &hashes); err != nil {
			return err
		}
		f, err := shared.NewForwarder(ctx, socket, prefix+role, gate, endpoint, hashes)
		if err != nil {
			return err
		}
		defer f.Close()
		ip := net.ParseIP(os.Getenv("POD_IP"))
		if ip == nil || !ip.IsGlobalUnicast() {
			return errors.New("missing Pod IP")
		}
		other, err := shared.NewForwarder(ctx, socket, prefix+role, gate, peerEndpoint, hashes)
		if err != nil {
			return err
		}
		defer other.Close()
		done := make(chan error, 2)
		go func() { done <- serve(net.JoinHostPort(ip.String(), "8090"), f, nil) }()
		go func() { done <- serve(net.JoinHostPort(ip.String(), "8091"), other, nil) }()
		return <-done
	case "alice", "bob":
		c, err := shared.NewClient(ctx, socket, prefix+role, gate, endpoint)
		if err != nil {
			return err
		}
		defer c.Close()
		// A separate client in the same Pod has the Runtime identity.
		// It must never be treated as the shared gateway.
		id, err := workload.NewSPIFFE(ctx, workload.Config{Socket: socket, ID: prefix + role, Peers: []string{gate}}, clock.Real{})
		if err != nil {
			return err
		}
		defer id.Close()
		other, err := shared.NewClient(ctx, socket, prefix+role, gate, peerEndpoint)
		if err != nil {
			return err
		}
		defer other.Close()
		runtime(mux, c, other, role, id)
	default:
		return errors.New("unexpected role")
	}
	return serve("127.0.0.1:9000", mux, nil)
}

func runtime(mux *http.ServeMux, c, other *shared.Client, person string, id workload.Verifier) {
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		if !c.Ready() || !other.Ready() || !id.Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	var pending sync.Map
	mux.HandleFunc("POST /prepare", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Login     sa.Session
			Operation uuid.UUID
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || !c.Ready() {
			w.WriteHeader(503)
			return
		}
		i := sa.Intent{Tenant: "lab", Integration: "tools", Gate: gate, Audience: service, Origin: prefix + person, Binding: person, Revision: 1, Delegation: os.Getenv("DELEGATION"), Operation: "authorizations", Key: in.Operation.String(),
			Gateway: prefix + "connector", GatewayRoute: person, Invocation: sa.Invocation{Runtime: person + "-personal", Connection: "fakecrm", Account: "synthetic", Action: "fakecrm.contacts.read", Permission: "read"}, EffectivePermission: "read"}
		p, err := shared.Prepare(in.Login, i, json.RawMessage(`{"id":"42"}`))
		if err != nil {
			w.WriteHeader(403)
			return
		}
		local := uuid.New()
		pending.Store(local, p)
		_ = json.NewEncoder(w).Encode(map[string]any{"Key": local, "Attempt": p.Attempt(), "Arguments": p.Arguments()})
	})
	mux.HandleFunc("POST /check-boundary", func(w http.ResponseWriter, r *http.Request) {
		var key uuid.UUID
		if json.NewDecoder(r.Body).Decode(&key) != nil {
			w.WriteHeader(400)
			return
		}
		p, ok := pending.Load(key)
		if !ok || person != "alice" || !gatewayRefused(r.Context(), id, p.(*shared.Pending).Arguments()) {
			w.WriteHeader(502)
		}
	})
	mux.HandleFunc("POST /confirm", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Key       uuid.UUID
			Challenge string
			Peer      bool
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		p, ok := pending.Load(in.Key)
		if !ok {
			w.WriteHeader(400)
			return
		}
		target := c
		if in.Peer {
			target = other
		}
		data, err := p.(*shared.Pending).Confirm(r.Context(), target, in.Challenge)
		if errors.Is(err, shared.ErrRefused) {
			_ = json.NewEncoder(w).Encode("refused")
			return
		}
		if err != nil {
			w.WriteHeader(502)
			return
		}
		if strings.Contains(string(data), `"not_permitted"`) && !strings.Contains(string(data), "requests/") && !strings.Contains(string(data), "synthetic-contact-") {
			_ = json.NewEncoder(w).Encode("refused")
			return
		}
		_ = json.NewEncoder(w).Encode(string(data))
	})
}

// Send exactly the prepared synthetic read with the wrong workload role.
// An unavailable endpoint or an ambiguous reply fails this observation.
func gatewayRefused(ctx context.Context, id workload.Verifier, args json.RawMessage) bool {
	cfg, err := id.ClientTLS(gate)
	if err != nil {
		return false
	}
	body, err := json.Marshal(map[string]any{"id": 1, "jsonrpc": "2.0", "method": "tools/call", "params": map[string]any{"name": "contacts.read", "arguments": args}})
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint+"/shared/alice/mcp", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	transport := http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1024))
	return err == nil && id.VerifyServer(res.TLS, gate) && res.StatusCode == http.StatusForbidden && string(raw) == "protected route unavailable\n"
}
