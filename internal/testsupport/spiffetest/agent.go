// Package spiffetest issues short-lived synthetic identities through the
// streaming SPIFFE Workload API on an isolated Unix socket.
package spiffetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	pb "github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func must[T any](t testing.TB, value T, err error) T {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func keypair(t testing.TB) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return must(t, key, err)
}

func NewCA(t testing.TB) *CA {
	key := keypair(t)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	cert, err := x509.ParseCertificate(must(t, der, err))
	return &CA{must(t, cert, err), key}
}

func (ca *CA) Issue(t testing.TB, id string, expires time.Time, extraIDs ...string) *pb.X509SVID {
	t.Helper()
	key := keypair(t)
	leaf := &x509.Certificate{NotBefore: time.Now().Add(-time.Minute), NotAfter: expires,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	for _, name := range append([]string{id}, extraIDs...) {
		u, err := url.Parse(name)
		leaf.URIs = append(leaf.URIs, must(t, u, err))
	}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, key.Public(), ca.key)
	der := must(t, cert, err)
	rawKey, err := x509.MarshalPKCS8PrivateKey(key)
	return &pb.X509SVID{SpiffeId: id, X509Svid: der, X509SvidKey: must(t, rawKey, err), Bundle: ca.cert.Raw}
}

// Agent publishes a full replacement snapshot to every open watch.
type Agent struct {
	pb.UnimplementedSpiffeWorkloadAPIServer
	Endpoint string
	Stop     func()
	mu       sync.Mutex
	current  *pb.X509SVIDResponse
	change   chan struct{}
}

func Start(t testing.TB, svids ...*pb.X509SVID) *Agent {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	a := &Agent{Endpoint: "unix://" + path, Stop: s.Stop, change: make(chan struct{})}
	a.Publish(svids...)
	pb.RegisterSpiffeWorkloadAPIServer(s, a)
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(s.Stop)
	return a
}

func (a *Agent) Publish(svids ...*pb.X509SVID) {
	a.PublishWithBundles(nil, svids...)
}

func (a *Agent) PublishWithBundles(bundles map[string][]byte, svids ...*pb.X509SVID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.current = &pb.X509SVIDResponse{Svids: svids, FederatedBundles: bundles}
	close(a.change)
	a.change = make(chan struct{})
}

func (a *Agent) FetchX509SVID(_ *pb.X509SVIDRequest, stream grpc.ServerStreamingServer[pb.X509SVIDResponse]) error {
	ctx := stream.Context()
	if v := metadata.ValueFromIncomingContext(ctx, "workload.spiffe.io"); len(v) != 1 || v[0] != "true" {
		return status.Error(codes.PermissionDenied, "required Workload API header missing")
	}
	for {
		a.mu.Lock()
		update, changed := a.current, a.change
		a.mu.Unlock()
		if err := stream.Send(update); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}
