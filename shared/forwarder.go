package shared

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

// Forwarder is the outbound sidecar of a single gateway Pod. Serve on
// loopback only. A connection secret selects an allowed MCP route, never
// the identity of a Runtime. Only the sidecar mounts the Workload API.
type Forwarder struct {
	transport *Client
	paths     map[string]endpoint
}

type endpoint struct {
	path string
	hash []byte
}

var routeName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// NewForwarder takes an operator-controlled map of route names to distinct
// SHA-256 hashes of random per-connection credentials.
func NewForwarder(ctx context.Context, socket, self, gate, base string, hashes map[string]string) (*Forwarder, error) {
	if len(hashes) == 0 {
		return nil, ErrRefused
	}
	paths := make(map[string]endpoint)
	seen := map[string]bool{}
	for name, value := range hashes {
		h, err := hex.DecodeString(value)
		if err != nil || len(h) != sha256.Size || seen[string(h)] || !routeName.MatchString(name) {
			return nil, ErrRefused
		}
		seen[string(h)] = true
		path := "/shared/" + name + "/mcp"
		paths[path] = endpoint{path, h}
	}
	c, err := NewClient(ctx, socket, self, gate, base)
	if err != nil {
		return nil, err
	}
	return &Forwarder{transport: c, paths: paths}, nil
}

func (f *Forwarder) Ready() bool { return f.transport.Ready() }
func (f *Forwarder) Close()      { f.transport.Close() }

func (f *Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	want, ok := f.paths[r.RequestURI]
	key, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	got := sha256.Sum256([]byte(key))
	if err != nil || !addr.Addr().IsLoopback() || !ok || r.Method != http.MethodPost || !bearer || key == "" || len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(got[:], want.hash) != 1 {
		http.Error(w, "connection refused", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "invalid call", http.StatusBadRequest)
		return
	}
	// No caller headers, query, arbitrary target, redirect, retries or
	// confirmation path. Re-authenticate the Gate before releasing bytes.
	data, status, err := f.transport.post(r.Context(), want.path, body)
	if err != nil || status == http.StatusOK && !json.Valid(data) {
		http.Error(w, "gateway unavailable", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if status == http.StatusOK {
		_ = json.NewEncoder(w).Encode(json.RawMessage(data))
	}
}
