package workload

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/homelab-0/open-approval/internal/clock"
)

type Config struct {
	Socket string
	ID     string
	Peers  []string
}

var errUnverified = errors.New("workload identity unavailable or untrusted")

// SPIFFE pins the local identity and the exact set of allowed incoming peers.
// Keep the key-bearing Workload API source private to the TLS adapter.
type SPIFFE struct {
	source *source
	peers  []spiffeid.ID
	cancel context.CancelFunc
	done   chan struct{}
}

const maxAge = 5 * time.Minute

type snapshot struct {
	*workloadapi.X509Context
	until time.Time
}

type source struct {
	self    spiffeid.ID
	clock   clock.Clock
	current atomic.Pointer[snapshot]
}

func exact(value string) (spiffeid.ID, error) {
	id, err := spiffeid.FromString(value)
	if err != nil || id.String() != value || id.Path() == "" {
		return spiffeid.ID{}, errors.New("expected an exact SPIFFE ID with a workload path")
	}
	return id, nil
}

func NewSPIFFE(ctx context.Context, cfg Config, now clock.Clock) (*SPIFFE, error) {
	if !strings.HasPrefix(cfg.Socket, "unix:///") || workloadapi.ValidateAddress(cfg.Socket) != nil {
		return nil, errors.New("SPIFFE_ENDPOINT_SOCKET must name a local Unix socket")
	}
	self, err := exact(cfg.ID)
	if err != nil {
		return nil, err
	}
	if len(cfg.Peers) == 0 {
		return nil, errors.New("missing SPIFFE peers")
	}
	seen := map[spiffeid.ID]bool{self: true}
	s := &SPIFFE{source: &source{self: self, clock: now}, done: make(chan struct{})}
	for _, peer := range cfg.Peers {
		id, err := exact(peer)
		if err != nil {
			return nil, err
		}
		if seen[id] {
			return nil, errors.New("duplicate or local SPIFFE peer")
		}
		seen[id] = true
		s.peers = append(s.peers, id)
	}
	ctx, s.cancel = context.WithCancel(ctx)
	go func() {
		defer close(s.done)
		defer s.source.current.Store(nil)
		// A healthy watch may be silent indefinitely. Reopen it early to
		// obtain a fresh full snapshot even when nothing has rotated.
		for ctx.Err() == nil {
			stream, stop := context.WithTimeout(ctx, maxAge/2)
			_ = workloadapi.WatchX509Context(stream, s.source, workloadapi.WithAddr(cfg.Socket))
			stop()
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	return s, nil
}

func (s *SPIFFE) Close() { s.cancel(); <-s.done }

func (s *source) OnX509ContextUpdate(c *workloadapi.X509Context) {
	if len(c.SVIDs) != 1 || c.SVIDs[0].ID != s.self {
		s.current.Store(nil)
		return
	}
	s.current.Store(&snapshot{c, s.clock.Now().Add(maxAge)})
}

func (s *source) OnX509ContextWatchError(err error) {
	// Only a transport interruption permits bounded use of the last
	// snapshot. A denial, malformed update or withdrawal invalidates it.
	if errors.Is(err, io.EOF) || status.Code(err) == codes.Unavailable || status.Code(err) == codes.DeadlineExceeded {
		return
	}
	s.current.Store(nil)
}

func (s *source) snapshot() (*snapshot, error) {
	c := s.current.Load()
	if c == nil || !s.clock.Now().Before(c.until) {
		return nil, errUnverified
	}
	id, _, err := x509svid.Verify(c.SVIDs[0].Certificates, c.Bundles, x509svid.WithTime(s.clock.Now()))
	if err != nil || id != s.self {
		return nil, errUnverified
	}
	return c, nil
}

func (s *source) GetX509SVID() (*x509svid.SVID, error) {
	c, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	return c.SVIDs[0], nil
}

func (s *source) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	c, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	return c.Bundles.GetX509BundleForTrustDomain(td)
}

func (s *SPIFFE) Ready() bool {
	c, err := s.source.snapshot()
	if err != nil {
		return false
	}
	for _, id := range s.peers {
		if _, err := c.Bundles.GetX509BundleForTrustDomain(id.TrustDomain()); err != nil {
			return false
		}
	}
	return true
}

func (s *SPIFFE) ServerTLS() *tls.Config {
	cfg := tlsconfig.MTLSServerConfig(s.source, s.source, tlsconfig.AuthorizeOneOf(s.peers...))
	cfg.MinVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	return cfg
}

func (s *SPIFFE) ClientTLS(expected string) (*tls.Config, error) {
	id, err := exact(expected)
	if err != nil || id == s.source.self {
		return nil, errUnverified
	}
	cfg := tlsconfig.MTLSClientConfig(s.source, s.source, tlsconfig.AuthorizeID(id))
	cfg.MinVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	return cfg, nil
}

func (s *SPIFFE) VerifyPeer(state *tls.ConnectionState) (Peer, error) {
	peer, err := s.verify(state, s.peers)
	if err != nil && expiredHandshake(state, s.source.clock.Now()) {
		return Peer{}, errExpired
	}
	return peer, err
}

// A missing snapshot or withdrawn trust can recover on the same connection.
// Expired handshake certificates cannot. Inspect them even if verification
// stopped before reaching the chain checks.
func expiredHandshake(state *tls.ConnectionState, now time.Time) bool {
	if state == nil {
		return false
	}
	for _, cert := range state.PeerCertificates {
		if !now.Before(cert.NotAfter) {
			return true
		}
	}
	for _, raw := range state.LocalCertificate {
		if cert, err := x509.ParseCertificate(raw); err == nil && !now.Before(cert.NotAfter) {
			return true
		}
	}
	return false
}

// VerifyServer rechecks an outgoing connection after reading the response.
// The service is never included in the inbound origin allowlist.
func (s *SPIFFE) VerifyServer(state *tls.ConnectionState, expected string) bool {
	id, err := exact(expected)
	if err != nil || id == s.source.self {
		return false
	}
	_, err = s.verify(state, []spiffeid.ID{id})
	return err == nil
}

func (s *SPIFFE) verify(state *tls.ConnectionState, peers []spiffeid.ID) (Peer, error) {
	if state == nil || !state.HandshakeComplete || state.DidResume {
		return Peer{}, errUnverified
	}
	c, err := s.source.snapshot()
	if err != nil {
		return Peer{}, err
	}
	// The current SVID may have rotated since this connection was opened.
	// Verify the certificate actually presented, including on keep-alives.
	when := x509svid.WithTime(s.source.clock.Now())
	local, localChains, err := x509svid.ParseAndVerify(state.LocalCertificate, c.Bundles, when)
	if err != nil || local != s.source.self {
		return Peer{}, errUnverified
	}
	id, chains, err := x509svid.Verify(state.PeerCertificates, c.Bundles, when)
	if err != nil || tlsconfig.AuthorizeOneOf(peers...)(id, chains) != nil {
		return Peer{}, errUnverified
	}
	// Ask active HTTP pools to reconnect while both chains are still valid.
	// Never extend validity or interrupt an in-flight operation.
	retireAt := s.source.clock.Now().Add(10 * time.Second)
	retire := false
	until := c.until
	for _, chain := range [][]*x509.Certificate{localChains[0], chains[0]} {
		for _, cert := range chain {
			if !retireAt.Before(cert.NotAfter) {
				retire = true
			}
			if cert.NotAfter.Before(until) {
				until = cert.NotAfter
			}
		}
	}
	if !s.source.clock.Now().Before(until) {
		return Peer{}, errUnverified
	}
	return Peer{ID: id.String(), ValidUntil: until, retire: retire}, nil
}
