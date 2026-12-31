// Package sessionauthority embeds an authenticated status endpoint in a trusted
// chat backend. The backend owns its sessions and immutable pre-routing records.
// Only the Open Approval service can query this endpoint.
package sessionauthority

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/workload"
)

// Session.ID is a non-secret correlation identifier, never a browser cookie.
// A new login gets a new ID, including a second login by the same subject.
type Session struct {
	ID                        uuid.UUID
	Issuer, ClientID, Subject string
	Expires                   time.Time
}

// VerifyLogin runs after the backend checks state and exchanges a one-time
// authorization code. Configure the verifier for the chat issuer and client.
// Keep the returned Session in authenticated server-side state.
func VerifyLogin(ctx context.Context, v *oidc.IDTokenVerifier, raw, nonce string) (Session, error) {
	id, err := v.Verify(ctx, raw)
	if err != nil || nonce == "" || id.Nonce != nonce || id.Subject == "" || id.Issuer == "" || len(id.Audience) != 1 || id.Audience[0] == "" || !time.Now().Before(id.Expiry) {
		return Session{}, errors.New("unverified chat login")
	}
	return Session{ID: uuid.New(), Issuer: id.Issuer, ClientID: id.Audience[0], Subject: id.Subject, Expires: id.Expiry}, nil
}

type Invocation = protected.Invocation

// Intent describes the operation chosen before routing. A subsequent
// dispatch or result check names its original authorization and key.
type Intent struct {
	Gateway                             string    `json:",omitempty"`
	GatewayRoute                        string    `json:",omitempty"`
	Reference                           uuid.UUID `json:",omitzero"`
	Tenant, Integration, Gate, Audience string
	Origin, Binding                     string
	Revision                            int64
	Delegation, Operation, Key          string
	RequestID, AuthorizationID          uuid.UUID
	Invocation                          Invocation
	EffectivePermission                 string
}

// Attempt is a snapshot. No provider arguments or login tokens are needed.
type Attempt struct {
	ID, SessionID     uuid.UUID
	Digest            string
	Verified, Expires time.Time
}

// Bind records one intended attempt for the current authenticated session.
// To renew, bind the same intent again in that session with a new reference.
func (s Session) Bind(i Intent, now time.Time) Attempt {
	return Attempt{ID: uuid.New(), SessionID: s.ID, Digest: protected.Hash(i), Verified: now, Expires: now.Add(protected.ProofLifetime)}
}

// ErrUnavailable signals that Lookup could not reach its source of truth.
// Never use it for an unknown record, invalid proof or ended session.
var ErrUnavailable = errors.New("session backend unavailable")

// Lookup must read authoritative state on every call. Return or wrap
// ErrUnavailable for a temporary backend outage. Other errors, including
// unknown records, refuse access. Set Ended only for confirmed termination.
// A nil UUID for the attempt asks only about the originating login.
type Lookup func(ctx context.Context, session, attempt uuid.UUID) (Status, error)

type Status struct {
	Session Session
	Attempt Attempt
	Ended   bool
}

type Server struct {
	identity *workload.SPIFFE
	handler  http.Handler
}

// New uses a separate Workload API identity. Serve with ServerTLS on a
// dedicated listener. The only permitted peer is the exact service ID.
func New(ctx context.Context, socket, self, service string, lookup Lookup) (*Server, error) {
	if lookup == nil {
		return nil, errors.New("missing session lookup")
	}
	id, err := workload.NewSPIFFE(ctx, workload.Config{Socket: socket, ID: self, Peers: []string{service}}, clock.Real{})
	if err != nil {
		return nil, err
	}
	h := workload.Require(id, func(w http.ResponseWriter, r *http.Request, _ workload.Peer) {
		w.Header().Set("Cache-Control", "no-store")
		answer, status := check(r, lookup)
		if _, err := id.VerifyPeer(r.TLS); err != nil {
			status = http.StatusForbidden
		}
		if status != http.StatusOK {
			http.Error(w, "session unavailable", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	})
	return &Server{identity: id, handler: h}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }
func (s *Server) ServerTLS() *tls.Config                           { return s.identity.ServerTLS() }
func (s *Server) Ready() bool                                      { return s.identity.Ready() }
func (s *Server) Close()                                           { s.identity.Close() }

func check(r *http.Request, lookup Lookup) (protected.SessionAnswer, int) {
	var q protected.SessionQuery
	var a protected.SessionAnswer
	if r.Method != "POST" || r.RequestURI != protected.SessionPath {
		return a, http.StatusForbidden
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 4096))
	if err != nil || protected.Decode(raw, &q) != nil || q.Nonce == uuid.Nil || q.Session == uuid.Nil {
		return a, http.StatusForbidden
	}
	current, err := lookup(r.Context(), q.Session, q.Attempt)
	if errors.Is(err, ErrUnavailable) {
		return a, http.StatusServiceUnavailable
	}
	s := current.Session
	if err != nil || s.ID != q.Session || s.Issuer == "" || s.ClientID == "" || s.Subject == "" || s.Expires.IsZero() {
		return a, http.StatusForbidden
	}
	now := time.Now().UTC()
	a = protected.SessionAnswer{SessionQuery: q, State: "active", Issuer: s.Issuer, Subject: s.Subject, ClientID: s.ClientID, Verified: now, Expires: now.Add(protected.ProofLifetime)}
	if current.Ended || !now.Before(s.Expires) {
		a.State = "ended"
		return a, http.StatusOK
	}
	if q.Attempt != uuid.Nil {
		proof := current.Attempt
		if proof.SessionID != s.ID || proof.ID != q.Attempt || proof.Digest == "" || proof.Verified.After(now) || !now.Before(proof.Expires) || proof.Expires.Sub(proof.Verified) > protected.ProofLifetime {
			return a, http.StatusForbidden
		}
		a.Binding, a.Verified, a.Expires = proof.Digest, proof.Verified, proof.Expires
	}
	if s.Expires.Before(a.Expires) {
		a.Expires = s.Expires
	}
	return a, http.StatusOK
}
