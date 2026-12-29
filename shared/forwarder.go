package shared

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

// Forwarder is the outbound sidecar of a single gateway Pod. Bind to the
// Pod IP without exposing a Service for this port. Require a same-Pod
// caller. A connection secret selects an allowed MCP route. It cannot
// identify a Runtime. Only the sidecar mounts the Workload API.
type Forwarder struct {
	transport *Client
	paths     map[string]endpoint
}

type endpoint struct {
	path string
	hash []byte
}

var routeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)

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

// Check the kernel-provided socket pair, never forwarded headers. Some
// gateways support private addresses but prohibit loopback targets.
func samePod(r *http.Request) bool {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	if remote.Addr().IsLoopback() {
		return true
	}
	local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	return ok && remote.Addr().IsGlobalUnicast() && remote.Addr().Unmap() == local.AddrPort().Addr().Unmap()
}

func (f *Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	want, ok := f.paths[r.RequestURI]
	key, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	got := sha256.Sum256([]byte(key))
	if !samePod(r) || !ok || r.Method != http.MethodPost || !bearer || key == "" || len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(got[:], want.hash) != 1 {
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
