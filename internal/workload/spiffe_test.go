package workload_test

import (
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	"github.com/homelab-0/open-approval/internal/workload"
)

const (
	gateID  = "spiffe://example.org/approval/gate"
	agentID = "spiffe://example.org/agents/research"
)

func eventually(t *testing.T, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("identity update not observed")
}

func source(t *testing.T, agent *spiffetest.Agent, now clock.Clock, self string, peers ...string) *workload.SPIFFE {
	t.Helper()
	s, err := workload.NewSPIFFE(t.Context(), workload.Config{Socket: agent.Endpoint, ID: self, Peers: peers}, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	eventually(t, s.Ready)
	return s
}

func server(t *testing.T, v workload.Verifier) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: workload.Require(v, func(w http.ResponseWriter, _ *http.Request, peer workload.Peer) {
		_, _ = io.WriteString(w, peer.ID)
	}), ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(tls.NewListener(ln, v.ServerTLS())) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String()
}

func client(t *testing.T, cfg *tls.Config) *http.Client {
	t.Helper()
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestDedicatedWorkloadAndGateAuthenticateEachOther(t *testing.T) {
	now := clock.NewFake(time.Now())
	ca := spiffetest.NewCA(t)
	until := now.Now().Add(time.Hour)
	gate := source(t, spiffetest.Start(t, ca.Issue(t, gateID, until)), now, gateID, agentID)
	agent := source(t, spiffetest.Start(t, ca.Issue(t, agentID, until)), now, agentID, gateID)
	url := server(t, gate)
	tlsConfig, err := agent.ClientTLS(gateID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client(t, tlsConfig).Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 200 || string(got) != agentID {
		t.Fatalf("expected verified workload, got %d %q, %v", res.StatusCode, got, err)
	}
}

func connect(t *testing.T, s *workload.SPIFFE, peer string) *http.Client {
	t.Helper()
	cfg, err := s.ClientTLS(peer)
	if err != nil {
		t.Fatal(err)
	}
	return client(t, cfg)
}

func TestAuthenticationRequiresExactPeersOnBothSides(t *testing.T) {
	now := clock.Real{}
	ca := spiffetest.NewCA(t)
	until := now.Now().Add(time.Hour)
	gate := source(t, spiffetest.Start(t, ca.Issue(t, gateID, until)), now, gateID, agentID)
	url := server(t, gate)
	for _, tc := range []struct {
		name, id, want string
		issuer         *spiffetest.CA
	}{
		{"wrong workload", agentID + "/sibling", gateID, ca},
		{"wrong domain", "spiffe://elsewhere.example/agents/research", gateID, ca},
		{"unknown authority", agentID, gateID, spiffetest.NewCA(t)},
		{"wrong Gate", agentID, gateID + "-other", ca},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := tc.issuer.Issue(t, tc.id, until)
			socket := spiffetest.Start(t, leaf)
			if tc.name == "wrong domain" {
				socket.PublishWithBundles(map[string][]byte{"spiffe://example.org": leaf.Bundle}, leaf)
			}
			agent := source(t, socket, now, tc.id, gateID)
			if res, err := connect(t, agent, tc.want).Get(url); err == nil {
				res.Body.Close()
				t.Fatalf("untrusted peer reached HTTP, status %d", res.StatusCode)
			}
		})
	}
}

func TestProtectedListenerRejectsAlternativeIdentityEvidence(t *testing.T) {
	now := clock.Real{}
	ca := spiffetest.NewCA(t)
	until := now.Now().Add(time.Hour)
	gate := source(t, spiffetest.Start(t, ca.Issue(t, gateID, until)), now, gateID, agentID)
	agent := source(t, spiffetest.Start(t, ca.Issue(t, agentID, until)), now, agentID, gateID)
	url := server(t, gate)
	c := connect(t, agent, gateID)
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Forwarded", "X-Forwarded-Client-Cert", "X-Client-Cert", "X-SSL-Client-S-DN", "X-SPIFFE-ID", "X-Workload-ID", "X-Open-Approval-Runtime", "X-Auth-Request-User"} {
		req, err := http.NewRequestWithContext(t.Context(), "GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(h, "Bearer synthetic-credential")
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 403 || string(body) == "Bearer synthetic-credential" || string(body) == agentID {
			t.Errorf("conflicting %s, status %d", h, res.StatusCode)
		}
	}
}

func request(t *testing.T, c *http.Client, url string, reused bool, want int) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	var reuse atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reuse.Store(info.Reused) }}))
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if _, err := io.Copy(io.Discard, res.Body); err != nil {
		t.Fatal(err)
	}
	if reuse.Load() != reused || res.StatusCode != want {
		t.Fatalf("got reused=%v status=%d, want %v %d", reuse.Load(), res.StatusCode, reused, want)
	}
}

func TestRenewalDoesNotExtendOldConnections(t *testing.T) {
	for _, expiring := range []string{"gate", "workload"} {
		t.Run(expiring, func(t *testing.T) {
			now := clock.NewFake(time.Now())
			ca := spiffetest.NewCA(t)
			long, short := now.Now().Add(time.Hour), now.Now().Add(time.Minute)
			gateExpiry, agentExpiry := long, long
			if expiring == "gate" {
				gateExpiry = short
			} else {
				agentExpiry = short
			}
			gateSocket := spiffetest.Start(t, ca.Issue(t, gateID, gateExpiry))
			agentSocket := spiffetest.Start(t, ca.Issue(t, agentID, agentExpiry))
			gate := source(t, gateSocket, now, gateID, agentID)
			agent := source(t, agentSocket, now, agentID, gateID)
			url := server(t, gate)
			c := connect(t, agent, gateID)
			request(t, c, url, false, 200)
			gateSocket.Publish(ca.Issue(t, gateID, long))
			agentSocket.Publish(ca.Issue(t, agentID, long))
			now.Advance(2 * time.Minute)
			eventually(t, func() bool { return gate.Ready() && agent.Ready() })
			request(t, c, url, true, 403)
			request(t, connect(t, agent, gateID), url, false, 200)
		})
	}
}

func TestOutageUsesOnlyFreshEvidence(t *testing.T) {
	now := clock.NewFake(time.Now())
	ca := spiffetest.NewCA(t)
	until := now.Now().Add(time.Hour)
	socket := spiffetest.Start(t, ca.Issue(t, gateID, until))
	gate := source(t, socket, now, gateID, agentID)
	agent := source(t, spiffetest.Start(t, ca.Issue(t, agentID, until)), clock.Real{}, agentID, gateID)
	url := server(t, gate)
	c := connect(t, agent, gateID)
	request(t, c, url, false, 200)
	socket.Stop()
	now.Advance(time.Minute)
	request(t, c, url, true, 200)
	now.Advance(4 * time.Minute)
	if gate.Ready() {
		t.Fatal("still ready with a stale Workload API snapshot")
	}
	request(t, c, url, true, 403)
	if res, err := connect(t, agent, gateID).Get(url); err == nil {
		res.Body.Close()
		t.Fatal("new TLS connection succeeded with stale evidence")
	}
}

func TestTrustAndIdentityWithdrawalOnAnOpenConnection(t *testing.T) {
	now := clock.Real{}
	ca := spiffetest.NewCA(t)
	until := now.Now().Add(time.Hour)
	gateLeaf := ca.Issue(t, gateID, until)
	socket := spiffetest.Start(t, gateLeaf)
	gate := source(t, socket, now, gateID, agentID)
	agent := source(t, spiffetest.Start(t, ca.Issue(t, agentID, until)), now, agentID, gateID)
	url := server(t, gate)
	c := connect(t, agent, gateID)
	request(t, c, url, false, 200)
	for _, change := range []func(){
		func() { socket.Publish() },
		func() { socket.Publish(ca.Issue(t, agentID, until)) },
		func() { socket.Publish(gateLeaf, ca.Issue(t, gateID, until)) },
		func() { socket.Publish(ca.Issue(t, gateID, until, agentID)) },
		func() {
			bad := ca.Issue(t, gateID, until)
			bad.Bundle = spiffetest.NewCA(t).Issue(t, gateID, until).Bundle
			socket.Publish(bad)
		},
	} {
		change()
		eventually(t, func() bool { return !gate.Ready() })
		request(t, c, url, true, 403)
		if res, err := connect(t, agent, gateID).Get(url); err == nil {
			res.Body.Close()
			t.Fatal("connection accepted while identity unavailable")
		}
		socket.Publish(gateLeaf)
		eventually(t, gate.Ready)
		request(t, c, url, true, 200)
	}
	// A new valid local chain cannot authenticate the old connection.
	replacement := spiffetest.NewCA(t)
	socket.Publish(replacement.Issue(t, gateID, until))
	eventually(t, func() bool {
		res, err := c.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode == http.StatusForbidden
	})
	if !gate.Ready() {
		t.Fatal("fresh replacement identity was rejected")
	}
	request(t, c, url, true, 403)
}

func TestRejectInvalidWorkloadConfiguration(t *testing.T) {
	for _, peers := range [][]string{nil, {gateID}, {agentID, agentID}, {"*"}, {agentID + "/*"}, {"spiffe://example.org"}, {"spiffe://example.org/agents/../research"}, {agentID + "?other=true"}} {
		s, err := workload.NewSPIFFE(t.Context(), workload.Config{Socket: "unix:///unused", ID: gateID, Peers: peers}, clock.Real{})
		if err == nil {
			s.Close()
			t.Errorf("accepted peers %q", peers)
		}
	}
}

func TestBearerCannotReplaceTheClientSVID(t *testing.T) {
	ca := spiffetest.NewCA(t)
	expires := time.Now().Add(time.Hour)
	v := source(t, spiffetest.Start(t, ca.Issue(t, gateID, expires)), clock.Real{}, gateID, agentID)
	agent := source(t, spiffetest.Start(t, ca.Issue(t, agentID, expires)), clock.Real{}, agentID, gateID)
	cfg, err := agent.ClientTLS(gateID)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GetClientCertificate = nil
	cfg.Certificates = nil
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server(t, v), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer synthetic-token")
	if res, err := client(t, cfg).Do(req); err == nil {
		res.Body.Close()
		t.Fatal("request without a client SVID reached HTTP")
	}
}

func TestServiceResponseRechecksTheActualConnection(t *testing.T) {
	now := clock.NewFake(time.Now())
	ca := spiffetest.NewCA(t)
	until := now.Now().Add(time.Hour)
	gate := source(t, spiffetest.Start(t, ca.Issue(t, gateID, until)), now, gateID, agentID)
	serviceID := "spiffe://example.org/ns/approvals/sa/service"
	srv := source(t, spiffetest.Start(t, ca.Issue(t, serviceID, now.Now().Add(time.Minute))), now, serviceID, gateID)
	cfg, err := gate.ClientTLS(serviceID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client(t, cfg).Get(server(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if !gate.VerifyServer(res.TLS, serviceID) || gate.VerifyServer(res.TLS, agentID) {
		t.Fatal("response peer not pinned")
	}
	now.Advance(2 * time.Minute)
	if gate.VerifyServer(res.TLS, serviceID) {
		t.Fatal("expired connection authorized result delivery")
	}
}
