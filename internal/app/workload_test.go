package app_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	"github.com/homelab-0/open-approval/internal/workload"
)

const (
	serviceIdentity   = "spiffe://example.org/ns/approvals/sa/oa-approval-service"
	gateIdentity      = "spiffe://example.org/ns/approvals/sa/oa-approval-protected-gate"
	dedicatedIdentity = "spiffe://example.org/ns/agents/sa/research"
)

func identityClient(t *testing.T, ca *spiffetest.CA, self, peer string) *http.Client {
	t.Helper()
	socket := spiffetest.Start(t, ca.Issue(t, self, time.Now().Add(time.Hour)))
	return socketClient(t, socket.Endpoint, self, peer)
}

func socketClient(t *testing.T, socket, self, peer string) *http.Client {
	t.Helper()
	s, err := workload.NewSPIFFE(t.Context(), workload.Config{Socket: socket, ID: self, Peers: []string{peer}}, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	waitFor(t, s.Ready)
	cfg, err := s.ClientTLS(peer)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func serviceWithIdentity(t *testing.T, socket string) *oatest.Instance {
	t.Helper()
	return oatest.Start(t, household,
		oatest.WithEnv("OA_WORKLOAD_ADDR", "127.0.0.1:0"),
		oatest.WithEnv("SPIFFE_ENDPOINT_SOCKET", socket),
		oatest.WithEnv("OA_SPIFFE_ID", serviceIdentity),
		oatest.WithEnv("OA_SPIFFE_PEERS", gateIdentity))
}

func protectedGateEnv(socket, origin string) map[string]string {
	return map[string]string{
		"OA_WORKLOAD_ADDR":        "127.0.0.1:0",
		"SPIFFE_ENDPOINT_SOCKET":  socket,
		"OA_SPIFFE_ID":            gateIdentity,
		"OA_SPIFFE_PEERS":         dedicatedIdentity,
		"OA_WORKLOAD_SERVICE_URL": origin,
		"OA_SPIFFE_SERVICE_ID":    serviceIdentity,
		"OA_METRICS_ADDR":         "127.0.0.1:0",
	}
}

func TestServiceIsolatesAuthenticatedGateFromBearerAPI(t *testing.T) {
	ca := spiffetest.NewCA(t)
	socket := spiffetest.Start(t, ca.Issue(t, serviceIdentity, time.Now().Add(time.Hour)))
	oa := serviceWithIdentity(t, socket.Endpoint)
	if oa.WorkloadURL == "" {
		t.Fatal("missing protected listener")
	}
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	if probe(t, oa, "/readyz/workload") != 503 || probe(t, oa, "/readyz") != 200 {
		t.Fatal("workload authorization readiness must be separate from v1 and identity readiness")
	}
	gate := identityClient(t, ca, gateIdentity, serviceIdentity)
	checkProtected(t, gate, oa.WorkloadURL+"/healthz", "", "", 204)
	checkProtected(t, gate, oa.WorkloadURL+"/v1/approval-requests", "", "", 503)
	checkProtected(t, gate, oa.WorkloadURL+"/v2/authorize", "", "", 503)
	checkProtected(t, gate, oa.WorkloadURL+"/v2/authorize", "Authorization", "Bearer oai_integration", 403)
	wrong := identityClient(t, ca, dedicatedIdentity, serviceIdentity)
	if res, err := wrong.Get(oa.WorkloadURL + "/healthz"); err == nil {
		res.Body.Close()
		t.Fatal("workload connected directly as the Gate")
	}
}

func checkProtected(t *testing.T, c *http.Client, target, header, value string, status int) {
	t.Helper()
	method := http.MethodPost
	if strings.HasSuffix(target, "/healthz") {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if header != "" {
		req.Header.Set(header, value)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != status || strings.Contains(string(body), "oai_integration") {
		t.Fatalf("got %d, want %d, error %v", res.StatusCode, status, err)
	}
}

func TestNativeGateAuthenticatesBothHopsButNeverFallsBackToV1(t *testing.T) {
	ca := spiffetest.NewCA(t)
	until := time.Now().Add(time.Hour)
	serviceSocket := spiffetest.Start(t, ca.Issue(t, serviceIdentity, until))
	oa := serviceWithIdentity(t, serviceSocket.Endpoint)
	socket := spiffetest.Start(t, ca.Issue(t, gateIdentity, until))
	env := protectedGateEnv(socket.Endpoint, oa.WorkloadURL)
	addrs, logs := startGateCommand(t, env)
	ops := "http://" + addrs["metrics"]
	waitFor(t, func() bool { status, _ := get(t, ops+"/readyz/identity"); return status == 200 })
	for _, path := range []string{"/readyz", "/readyz/workload"} {
		if code, _ := get(t, ops+path); code != 503 {
			t.Fatalf("%s returned %d", path, code)
		}
	}
	if code, _ := get(t, ops+"/healthz"); code != 200 {
		t.Fatal("Gate not live")
	}
	if len(addrs) != 2 {
		t.Fatal("credential listener open on protected Gate")
	}
	target := "https://" + addrs["gate"] + "/fakecrm/mcp"
	agent := identityClient(t, ca, dedicatedIdentity, gateIdentity)
	checkProtected(t, agent, "https://"+addrs["gate"]+"/healthz", "", "", 204)
	checkProtected(t, agent, target, "", "", 503)
	checkProtected(t, agent, target, "Authorization", "Bearer "+aliceGateToken, 403)
	checkProtected(t, agent, target, "X-Forwarded-Client-Cert", dedicatedIdentity, 403)
	wrong := identityClient(t, ca, dedicatedIdentity+"-other", gateIdentity)
	if res, err := wrong.Get(target); err == nil {
		res.Body.Close()
		t.Fatal("wrong workload reached MCP")
	}
	for _, event := range oa.AuditEvents() {
		switch event["type"] {
		case "approval_request.created", "grant.consumed", "authorization.allowed":
			t.Fatal("a transport check created approval authority")
		}
	}
	if strings.Contains(logs.String(), aliceGateToken) {
		t.Fatal("Gate logged a token")
	}
	// A service rotation with the same ID remains valid. A replacement
	// bearing a different identity cannot satisfy the Gate's service pin.
	serviceSocket.Publish(ca.Issue(t, serviceIdentity, until))
	serviceSocket.Publish(ca.Issue(t, gateIdentity, until))
	waitFor(t, func() bool { status, _ := get(t, ops+"/readyz/identity"); return status == 503 })
	serviceSocket.Publish(ca.Issue(t, serviceIdentity, until))
	waitFor(t, func() bool { status, _ := get(t, ops+"/readyz/identity"); return status == 200 })
	env["OA_SPIFFE_SERVICE_ID"] = serviceIdentity + "-other"
	other, _ := startGateCommand(t, env)
	// Wait until its own server certificate is usable before checking
	// the outgoing pin, so startup unavailability cannot satisfy this test.
	otherTarget := "https://" + other["gate"]
	waitFor(t, func() bool {
		res, err := agent.Get(otherTarget + "/healthz")
		if err != nil {
			return false
		}
		res.Body.Close()
		return res.StatusCode == 503
	})
	if status, _ := get(t, "http://"+other["metrics"]+"/readyz/identity"); status != 503 {
		t.Fatal("service identity pin ignored")
	}
}

func TestProtectedGateRefusesPartialOrMixedConfiguration(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"OA_GATE_CONFIG", "legacy.yaml"},
		{"OA_GATE_ADDR", "127.0.0.1:0"},
		{"OA_WORKLOAD_ADDR", ""},
		{"OA_SPIFFE_ID", ""},
		{"OA_SPIFFE_PEERS", dedicatedIdentity + "," + dedicatedIdentity},
		{"OA_SPIFFE_PEERS", dedicatedIdentity + "/*"},
		{"OA_SPIFFE_PEERS", serviceIdentity},
		{"SPIFFE_ENDPOINT_SOCKET", "tcp://127.0.0.1:1234"},
		{"OA_SPIFFE_SERVICE_ID", gateIdentity},
		{"OA_WORKLOAD_SERVICE_URL", "http://service.example.org"},
		{"OA_WORKLOAD_SERVICE_URL", "https://user:secret-value@service.example.org"},
		{"OA_WORKLOAD_SERVICE_URL", "https://service.example.org/v1"},
	} {
		env := protectedGateEnv("unix:///nonexistent.sock", "https://service.example.org")
		env[tc.key] = tc.value
		code, _, logs := run(t, env, "gate")
		if code != 1 || strings.Contains(logs, "secret-value") || strings.Contains(logs, "listening") {
			t.Errorf("invalid %s did not fail safely", tc.key)
		}
	}
}

func TestWorkloadSocketAloneDoesNotEnableOrReadyProtectedEndpoints(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("SPIFFE_ENDPOINT_SOCKET", "unix:///nonexistent.sock"))
	if oa.WorkloadURL != "" || probe(t, oa, "/readyz/identity") != 404 || probe(t, oa, "/readyz/workload") != 404 {
		t.Fatal("ambient socket enabled protected service")
	}
	addrs, _ := startGateCommand(t, protectedGateEnv("unix:///nonexistent.sock", "https://service.example.org"))
	ops := "http://" + addrs["metrics"]
	if status, _ := get(t, ops+"/readyz/identity"); status != 503 {
		t.Fatal("missing socket ready")
	}
	if status, _ := get(t, ops+"/healthz"); status != 200 {
		t.Fatal("Workload API outage should not restart the Gate")
	}
}
