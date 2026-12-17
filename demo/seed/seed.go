// Package seed prepares the Compose demo's secrets and configuration: a gate
// token for each Runtime, the MCP Gate's Integration token, the fake CRM's
// credential, the gate configuration and the household's Tenant Policy.
package seed

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"text/template"
)

// Options says where the seed writes and what the gate will reach.
type Options struct {
	PolicyTemplate string // a text/template rendered with Data
	Out            string
	ServiceURL     string // the Integration API, as the gate reaches it
	CRMURL         string // the fake CRM's MCP endpoint, as the gate reaches it
}

// Data is what the Policy template is rendered with.
type Data struct {
	IntegrationTokenSHA256 string
	Runtimes               []Runtime
}

// Runtime is one of the demo's agents and the Person it acts for.
type Runtime struct {
	ID     string
	Person string
}

// Runtimes are the demo's agents.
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
	done := filepath.Join(o.Out, ".seeded")
	if _, err := os.Stat(done); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	tmpl, err := template.ParseFiles(o.PolicyTemplate)
	if err != nil {
		return false, err
	}
	tmpl.Option("missingkey=error")

	integration, credential := token("oai_"), token("crm_")
	data := Data{IntegrationTokenSHA256: hash(integration), Runtimes: Runtimes}
	var policy bytes.Buffer
	if err := tmpl.Execute(&policy, data); err != nil {
		return false, err
	}

	gate := fmt.Sprintf(`# The MCP Gate's configuration, written by the demo seed.
service:
  url: %s
  token_file: integration-token
servers:
  fakecrm:
    url: %s
    credential_file: fakecrm-credential
    account: household-crm
    tools:
      contacts.update:
        preview: [/id, /email, /phone]
runtimes:
`, o.ServiceURL, o.CRMURL)
	files := map[string]string{
		"policy/household.yaml":   policy.String(),
		"gate/integration-token":  integration + "\n",
		"gate/fakecrm-credential": credential + "\n",
		"fakecrm/credential":      credential + "\n",
	}
	for _, r := range Runtimes {
		t := token("oag_")
		files["agent/"+r.ID+".token"] = t + "\n"
		gate += fmt.Sprintf("  %s:\n    token_sha256: [%s]\n", r.ID, hash(t))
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
	return true, os.WriteFile(done, nil, 0o600)
}

// token is a new 256-bit secret with the prefix.
func token(prefix string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails; see crypto/rand
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
