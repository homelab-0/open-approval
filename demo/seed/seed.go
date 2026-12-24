// Package seed prepares the Compose demo's secrets and configuration: a gate
// token for each Runtime, the MCP Gate's Integration token, the fake CRM's
// credential, the gate configuration and the household's Tenant Policy.
package seed

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"text/template"

	"github.com/homelab-0/open-approval/internal/token"
)

// Options says where the seed writes and what the gate will reach.
type Options struct {
	PolicyTemplate string // a text/template rendered with Data
	Out            string
	ServiceURL     string // the Integration API, as the gate reaches it
	CRMURL         string // the fake CRM's MCP endpoint, as the gate reaches it
	GateWait       int    // seconds the gate waits for a decision; 0 leaves its default
}

// PolicyData is what the Policy template is rendered with.
type PolicyData struct {
	IntegrationTokenSHA256 string
	Runtimes               []Runtime
}

// Runtime is one of the demo's Runtimes and its Represented User.
type Runtime struct {
	ID           string
	Person       string
	CredentialID string
}

// Runtimes are the demo's Runtimes, one for Alice and one for Bob.
var Runtimes = []Runtime{
	{ID: "alice-assistant", Person: "alice"},
	{ID: "bob-assistant", Person: "bob"},
}

// Run writes everything under o.Out, laid out for one mount per service:
//
//	policy/household.yaml    the Tenant Policy, for open-approval
//	gate/gate.yaml           the gate configuration, with
//	gate/integration-token     its Integration token and
//	gate/fakecrm-credential    its credential for the fake CRM
//	fakecrm/credential       the credential the fake CRM accepts
//	agent/<runtime>.token    each Runtime's gate token, for the demo agent
//
// It reports false, writing nothing, if o.Out is already seeded, so the
// running services keep the tokens they started with.
func Run(o Options) (seeded bool, err error) {
	if o.GateWait < 0 || o.GateWait > 50 {
		return false, fmt.Errorf("the gate waits from 0 to 50 seconds, not %d", o.GateWait)
	}
	marker := filepath.Join(o.Out, ".seeded")
	if _, err := os.Stat(marker); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	tmpl, err := template.ParseFiles(o.PolicyTemplate)
	if err != nil {
		return false, err
	}
	tmpl.Option("missingkey=error")

	integration, credential := token.New(token.IntegrationPrefix), token.New("crm_")
	data := PolicyData{IntegrationTokenSHA256: token.SHA256(integration), Runtimes: append([]Runtime(nil), Runtimes...)}
	tokens := map[string]string{}
	for i, r := range data.Runtimes {
		tokens[r.ID] = token.New("oag_")
		data.Runtimes[i].CredentialID = token.CredentialID(token.SHA256(tokens[r.ID]))
	}
	var policy bytes.Buffer
	if err := tmpl.Execute(&policy, data); err != nil {
		return false, err
	}

	gate := fmt.Sprintf(`# The MCP Gate's configuration, written by the demo seed.
service:
  url: %s
  token_file: integration-token%s
servers:
  fakecrm:
    url: %s
    credential_file: fakecrm-credential
    account: household-crm
    tools:
      contacts.update:
        preview: [/id, /email, /phone]
runtimes:
`, o.ServiceURL, waitSetting(o.GateWait), o.CRMURL)
	files := map[string]string{
		"policy/household.yaml":   policy.String(),
		"gate/integration-token":  integration + "\n",
		"gate/fakecrm-credential": credential + "\n",
		"fakecrm/credential":      credential + "\n",
	}
	for _, r := range Runtimes {
		t := tokens[r.ID]
		files["agent/"+r.ID+".token"] = t + "\n"
		gate += fmt.Sprintf("  %s:\n    token_sha256: [%s]\n", r.ID, token.SHA256(t))
	}
	files["gate/gate.yaml"] = gate

	for name, content := range files {
		path := filepath.Join(o.Out, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return false, err
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return false, err
		}
	}
	return true, os.WriteFile(marker, nil, 0o600)
}

// waitSetting is the gate configuration's wait line, if there is one to set.
func waitSetting(seconds int) string {
	if seconds == 0 {
		return ""
	}
	return fmt.Sprintf("\n  wait: %d", seconds)
}
