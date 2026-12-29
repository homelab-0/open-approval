//go:build spiretest

package app_test

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// TestSPIRELocal uses real SPIRE processes on loopback. Each role is given a
// separate local agent so this test exercises mutual TLS and issuance without
// claiming Kubernetes attestation or process isolation between roles.
func TestSPIRELocal(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	start := func(path, binary, socket string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append([]string{"run", "-socketPath", socket}, args...)...)
		cmd.Dir = path
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Wait() })
		waitFor(t, func() bool { _, err := os.Stat(socket); return err == nil })
	}
	control := filepath.Join(dir, "control.sock")
	write(filepath.Join(dir, "server.conf"), []byte(`server {
		bind_address="127.0.0.1"
		bind_port=`+port+`
		trust_domain="example.org"
		data_dir="./data"
	}
	plugins {
		DataStore "sql" { plugin_data { database_type="sqlite3" connection_string="./data/store.sqlite3" } }
		KeyManager "disk" { plugin_data { keys_path="./data/keys.json" } }
		NodeAttestor "join_token" { plugin_data {} }
	}`))
	start(dir, "spire-server", control, "-config", "server.conf")
	admin := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "spire-server", append(args, "-socketPath", control)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("SPIRE %s %s failed: %v", args[0], args[1], err)
		}
		return out
	}
	roots := filepath.Join(dir, "bundle.pem")
	write(roots, admin("bundle", "show"))
	agent := func(role, id string) string {
		t.Helper()
		path := filepath.Join(dir, role)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		parent := "spiffe://example.org/nodes/" + role
		admin("entry", "create", "-parentID", parent, "-spiffeID", id, "-selector", "unix:uid:"+strconv.Itoa(os.Getuid()))
		token := bytes.Fields(admin("token", "generate", "-spiffeID", parent))
		if len(token) == 0 {
			t.Fatal("missing join token")
		}
		write(filepath.Join(path, "join"), token[len(token)-1])
		write(filepath.Join(path, "agent.conf"), []byte(`agent {
			data_dir="./data"
			trust_domain="example.org"
			server_address="127.0.0.1"
			server_port=`+port+`
		}
		plugins {
			KeyManager "memory" { plugin_data {} }
			NodeAttestor "join_token" { plugin_data {} }
			WorkloadAttestor "unix" { plugin_data {} }
		}`))
		socket := filepath.Join(path, "workload.sock")
		start(path, "spire-agent", socket, "-config", "agent.conf", "-trustBundle", roots, "-joinTokenFile", "join")
		return "unix://" + socket
	}
	serviceSocket := agent("service", serviceIdentity)
	gateSocket := agent("gate", gateIdentity)
	agentSocket := agent("agent", dedicatedIdentity)
	oa := serviceWithIdentity(t, serviceSocket)
	waitFor(t, func() bool { return probe(t, oa, "/readyz/identity") == 200 })
	addrs, _ := startGateCommand(t, protectedGateEnv(gateSocket, oa.WorkloadURL))
	waitFor(t, func() bool { status, _ := get(t, "http://"+addrs["metrics"]+"/readyz/identity"); return status == 200 })
	c := socketClient(t, agentSocket, dedicatedIdentity, gateIdentity)
	addr := "https://" + addrs["gate"]
	checkProtected(t, c, addr+"/healthz", "", "", 204)
	checkProtected(t, c, addr+"/fakecrm/mcp", "", "", 503)
	checkProtected(t, c, addr+"/fakecrm/mcp", "Authorization", "Bearer synthetic", 403)
}
