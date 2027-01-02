package gate

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/workload"
)

// A challenge names a single in-flight observation on this Gate. Expiry,
// restart, capacity exhaustion and routing to another replica fail closed.
// Keep only the sanitized call, never a credential or session from the gateway.
type offer struct {
	route             originRoute
	generation        int64
	peer              *tls.ConnectionState
	ref               uuid.UUID
	params            callParams
	observed, expires time.Time
}

type challengeStore struct {
	mu   sync.Mutex
	open map[uuid.UUID]*offer
	size int
}

func (s *challengeStore) add(o *offer) uuid.UUID {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.open) >= 4096 || s.size+len(o.params.Arguments) > 16<<20 {
		return uuid.Nil
	}
	if s.open == nil {
		s.open = make(map[uuid.UUID]*offer)
	}
	id := uuid.New()
	s.open[id] = o
	s.size += len(o.params.Arguments)
	time.AfterFunc(time.Until(o.expires), func() { s.take(id) })
	return id
}

func (s *challengeStore) take(id uuid.UUID) *offer {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.open[id]
	if o != nil {
		delete(s.open, id)
		s.size -= len(o.params.Arguments)
		if !time.Now().Before(o.expires) {
			return nil
		}
	}
	return o
}

func rejectShared(w http.ResponseWriter) { http.Error(w, "shared call refused", http.StatusForbidden) }

func (p *Protected) offer(w http.ResponseWriter, r *http.Request, b originRoute) {
	w.Header().Set("Cache-Control", "no-store")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	var m message
	if err != nil || b.checkInput(raw) != nil || json.Unmarshal(raw, &m) != nil || m.JSONRPC != "2.0" || unambiguousKeys(raw, "jsonrpc", "id", "method", "params") != nil || r.Header.Get("Mcp-Session-Id") != "" || r.Header.Get("Last-Event-Id") != "" {
		rejectShared(w)
		return
	}
	if m.Method != "tools/call" {
		p.discovery(w, r, b, m)
		return
	}
	var params callParams
	if len(m.ID) == 0 || !bytes.ContainsAny(m.ID[:1], "0123456789-\"") || unambiguousKeys(m.Params, "name", "arguments") != nil || json.Unmarshal(m.Params, &params) != nil {
		rejectShared(w)
		return
	}
	var ref uuid.UUID
	var input map[string]json.RawMessage
	_, ok := b.server.Tools[params.Name]
	if !ok || unambiguousKeys(params.Arguments, "oa_ref") != nil || json.Unmarshal(params.Arguments, &input) != nil || json.Unmarshal(input["oa_ref"], &ref) != nil || ref == uuid.Nil {
		rejectShared(w)
		return
	}
	delete(input, "oa_ref")
	params.Arguments, err = json.Marshal(input)
	if err != nil {
		rejectShared(w)
		return
	}
	peer, err := p.verifier.VerifyPeer(r.TLS)
	if err != nil || peer.ID != b.Gateway {
		rejectShared(w)
		return
	}
	now := time.Now().UTC()
	end := now.Add(30 * time.Second)
	if peer.ValidUntil.Before(end) {
		end = peer.ValidUntil
	}
	o := &offer{route: b, peer: r.TLS, ref: ref, params: params, observed: now, expires: end}
	// Pin the generation before the gateway sees the challenge. Looking
	// it up at confirmation would revive a challenge after pause/resume.
	if b.enrolled() {
		o.generation, _ = p.captureGeneration(r.Context(), b.checkRoute(params.Name, b.server.Tools[params.Name]))
		fresh, err := p.verifier.VerifyPeer(r.TLS)
		if o.generation < 1 || err != nil || fresh.ID != b.Gateway || !time.Now().Before(end) {
			rejectShared(w)
			return
		}
	}
	nonce := p.challenges.add(o)
	if nonce == uuid.Nil {
		rejectShared(w)
		return
	}
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": nonce.String()}}}})
}

type confirmed struct {
	*offer
	protected.Confirmation
}

func (c *confirmed) valid(v workload.Verifier) bool {
	peer, err := v.VerifyPeer(c.peer)
	return err == nil && peer.ID == c.route.Gateway && time.Now().Before(c.expires)
}
func (c *confirmed) evidence(b originRoute, audience string, inv protected.Invocation) protected.Evidence {
	return protected.Evidence{Session: &c.Session, DelegationID: b.DelegationID, Attempt: c.Attempt, Origin: b.Origin, Binding: b.Binding, Revision: b.Revision, Route: b.Route, Audience: audience, Verified: c.observed, Expires: c.expires, Digest: protected.Hash(inv),
		Gateway: b.Gateway, GatewayRoute: b.GatewayRoute, Reference: c.Reference, Confirmation: protected.Hash(c.Challenge)}
}

func (p *Protected) confirm(w http.ResponseWriter, r *http.Request, b originRoute) {
	w.Header().Set("Cache-Control", "no-store")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var m protected.Confirmation
	if err != nil || protected.Decode(body, &m) != nil || m.Challenge == uuid.Nil || m.Session == uuid.Nil || m.Attempt == uuid.Nil || m.Key == uuid.Nil || r.Header.Get("Mcp-Session-Id") != "" || r.Header.Get("Last-Event-Id") != "" {
		rejectShared(w)
		return
	}
	o := p.challenges.take(m.Challenge)
	if o == nil || o.route.runtime != b.runtime || o.ref != m.Reference {
		rejectShared(w)
		return
	}
	proof := &confirmed{o, m}
	peer, err := p.verifier.VerifyPeer(r.TLS)
	if err != nil || peer.ID != b.Origin || !proof.valid(p.verifier) {
		rejectShared(w)
		return
	}
	if peer.ValidUntil.Before(o.expires) {
		o.expires = peer.ValidUntil
	}
	id, err := json.Marshal(m.Key)
	if err != nil {
		rejectShared(w)
		return
	}
	p.execute(w, r, b, message{JSONRPC: "2.0", Method: "tools/call", ID: id}, m.Key, o.params, proof)
}
