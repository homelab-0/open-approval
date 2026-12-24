package ci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/token"
)

// Load the guide's actual documents without executing shell commands from Markdown.
func TestDeploymentGuide_GateAndPolicyAgree(t *testing.T) {
	guide, err := os.ReadFile("../../docs/deployment.md")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	people := map[string]string{
		"alice-personal": "alice", "alice-coding": "alice",
		"bob-personal": "bob", "maintenance": "",
	}
	replace := []string{"$integration_hash", token.SHA256("integration")}
	for id := range people {
		hash := token.SHA256("test-" + id)
		replace = append(replace, "${verifier["+id+"]}", hash, "${credential["+id+"]}", token.CredentialID(hash))
	}
	render := strings.NewReplacer(replace...)
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, path), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "gate"), 0700); err != nil {
		t.Fatal(err)
	}
	write("gate/integration-token", "integration")
	write("gate/provider-token", "provider")
	for _, path := range []string{"household.yaml", "gate/gate.yaml"} {
		_, rest, found := strings.Cut(string(guide), "cat > "+path+" <<EOF\n")
		doc, _, closed := strings.Cut(rest, "\nEOF\n")
		if !found || !closed {
			t.Fatalf("missing example for %s", path)
		}
		write(path, render.Replace(doc))
	}
	cfg, err := gate.Load(filepath.Join(dir, "gate/gate.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	set, err := policy.Load(dir, "https://id.example.org")
	if err != nil {
		t.Fatal(err)
	}
	integration, ok := set.IntegrationByToken(cfg.Service.Token)
	if !ok || integration.ID != "mcp-gate" || len(cfg.Runtimes) != len(people) {
		t.Fatal("expected a registered Gate with four Runtimes")
	}
	tenant := integration.Tenant
	for id, person := range people {
		rt, ok := tenant.Runtime(integration.ID, id)
		hashes := cfg.Runtimes[id].TokenSHA256
		if !ok || !rt.Enabled || rt.Person != person || len(hashes) != 1 ||
			len(rt.CredentialIDs) != 1 || rt.CredentialIDs[0] != token.CredentialID(hashes[0]) {
			t.Fatalf("inconsistent registration for %s", id)
		}
		call := policy.Invocation{Integration: integration.ID, Runtime: id, RepresentedUser: person,
			Connection: "fakecrm", Action: "fakecrm.contacts.update", Permission: policy.Write}
		if !tenant.Eligible(call, "sam") || tenant.Eligible(call, "alice") || tenant.Eligible(call, "bob") {
			t.Errorf("expected only Sam to review the write from %s", id)
		}
	}
}
