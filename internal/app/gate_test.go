package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/homelab-0/open-approval/internal/app"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

const aliceGateToken = "gate-token-alice"

// gateConfig is a valid gate configuration; {{dir}} is where its files are.
const gateConfig = `service:
  url: {{service}}
  token_file: integration-token
servers:
  fakecrm:
    url: http://127.0.0.1:1/mcp
    credential_file: {{dir}}/crm-credential
    account: household-crm
    tools:
      contacts.update:
        permission: write
        preview: [/email]
runtimes:
  alice-assistant:
    token_sha256: [{{alice}}]
  bob-assistant:
    token_sha256: [{{bob}}, {{bob2}}]
`

// writeGateConfig writes config and the files it names to a new directory,
// and returns the config file's path.
func writeGateConfig(t *testing.T, config, service string) string {
	t.Helper()
	dir := t.TempDir()
	config = strings.NewReplacer(
		"{{service}}", service, "{{dir}}", dir,
		"{{alice}}", oatest.Hash(aliceGateToken), "{{bob}}", oatest.Hash("gate-token-bob"), "{{bob2}}", oatest.Hash("gate-token-bob-2"),
	).Replace(config)
	for name, content := range map[string]string{
		"gate.yaml": config, "integration-token": "oai_integration\n", "crm-credential": "crm-secret\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "gate.yaml")
}

func TestGate_RefusesToStartOnABadConfiguration(t *testing.T) {
	for name, tc := range map[string]struct {
		config string
		env    map[string]string
		want   string
	}{
		"no configuration file":  {env: map[string]string{"OA_GATE_CONFIG": "/nonexistent/gate.yaml"}, want: "no such file"},
		"an unknown key":         {config: strings.Replace(gateConfig, "    account:", "    acount:", 1), want: "field acount not found"},
		"an unknown top key":     {config: gateConfig + "cache: true\n", want: "field cache not found"},
		"no service URL":         {config: strings.Replace(gateConfig, "  url: {{service}}\n", "", 1), want: "service.url"},
		"a service URL not http": {config: strings.Replace(gateConfig, "url: {{service}}", "url: ftp://oa:8081", 1), want: "service.url"},
		"no token file":          {config: strings.Replace(gateConfig, "  token_file: integration-token\n", "", 1), want: "service.token_file is required"},
		"a missing token file":   {config: strings.Replace(gateConfig, "token_file: integration-token", "token_file: missing-token", 1), want: "service.token_file"},
		"an empty token file":    {config: strings.Replace(gateConfig, "token_file: integration-token", "token_file: empty", 1), want: "service.token_file names an empty file"},
		"a wait over 50":         {config: strings.Replace(gateConfig, "  token_file:", "  wait: 51\n  token_file:", 1), want: "service.wait"},
		"no servers": {config: gateConfig[:strings.Index(gateConfig, "servers:")] + gateConfig[strings.Index(gateConfig, "runtimes:"):],
			want: "at least one server"},
		"a server name unfit for a path": {config: strings.Replace(gateConfig, "  fakecrm:", "  fake/crm:", 1), want: `servers."fake/crm"`},
		"a server without a URL":         {config: strings.Replace(gateConfig, "    url: http://127.0.0.1:1/mcp\n", "", 1), want: "servers.fakecrm.url"},
		"a server without a credential":  {config: strings.Replace(gateConfig, "    credential_file: {{dir}}/crm-credential\n", "", 1), want: "servers.fakecrm.credential_file is required"},
		"a server without an account":    {config: strings.Replace(gateConfig, "    account: household-crm\n", "", 1), want: "servers.fakecrm.account is required"},
		"a missing credential file":      {config: strings.Replace(gateConfig, "{{dir}}/crm-credential", "{{dir}}/nope", 1), want: "servers.fakecrm.credential_file"},
		"an unknown Permission":          {config: strings.Replace(gateConfig, "permission: write", "permission: admin", 1), want: "servers.fakecrm.tools.contacts.update.permission"},
		"a preview that isn't a pointer": {config: strings.Replace(gateConfig, "[/email]", "[email]", 1), want: "servers.fakecrm.tools.contacts.update.preview"},
		"no runtimes":                    {config: gateConfig[:strings.Index(gateConfig, "runtimes:")], want: "at least one runtime"},
		"a runtime without a token hash": {config: strings.Replace(gateConfig, "    token_sha256: [{{alice}}]\n", "", 1), want: "runtimes.alice-assistant.token_sha256"},
		"three token hashes": {config: strings.Replace(gateConfig, "[{{bob}}, {{bob2}}]", "[{{bob}}, {{bob2}}, {{alice}}]", 1),
			want: "runtimes.bob-assistant.token_sha256"},
		"a token hash that isn't one": {config: strings.Replace(gateConfig, "[{{alice}}]", "[abc]", 1), want: "runtimes.alice-assistant.token_sha256"},
		"one gate token for two Runtimes": {config: strings.Replace(gateConfig, "[{{bob}}, {{bob2}}]", "[{{bob}}, {{alice}}]", 1),
			want: "is already alice-assistant's"},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"OA_GATE_ADDR": "127.0.0.1:0", "OA_METRICS_ADDR": "127.0.0.1:0"}
			if tc.config != "" {
				path := writeGateConfig(t, tc.config, "http://open-approval:8081")
				if err := os.WriteFile(filepath.Join(filepath.Dir(path), "empty"), []byte("\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				env["OA_GATE_CONFIG"] = path
			}
			for k, v := range tc.env {
				env[k] = v
			}
			code, _, stderr := run(t, env, "gate")
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, want 1 with %q in:\n%s", code, tc.want, stderr)
			}
			if strings.Contains(stderr, "oai_integration") || strings.Contains(stderr, "crm-secret") {
				t.Fatalf("a secret reached the log:\n%s", stderr)
			}
		})
	}
}

// syncBuffer is a log that the test reads while the command writes it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startGateCommand runs `open-approval gate` until the test ends, and returns
// its listeners' addresses by name, read from its log, and the log.
func startGateCommand(t *testing.T, env map[string]string) (map[string]string, *syncBuffer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	exited, code := make(chan struct{}), 0
	go func() {
		defer close(exited)
		code = app.Run(ctx, []string{"gate"}, func(k string) string { return env[k] }, strings.NewReader(""), io.Discard, logs)
	}()
	t.Cleanup(func() {
		cancel()
		<-exited
		if code != 0 {
			t.Errorf("gate exited %d:\n%s", code, logs)
		}
	})
	addrs := map[string]string{}
	waitFor(t, func() bool {
		for _, line := range strings.Split(logs.String(), "\n") {
			var entry struct{ Msg, Listener, Addr string }
			if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "listening" {
				addrs[entry.Listener] = entry.Addr
			}
		}
		select {
		case <-exited:
			t.Fatal("gate stopped")
		default:
		}
		return addrs["gate"] != "" && addrs["metrics"] != ""
	})
	return addrs, logs
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	res, err := http.Get(url) //nolint:gosec,noctx // a test URL
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close() //nolint:errcheck // a test response
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func TestGate_StaysReadyThroughAnOpenApprovalOutage_ButCountsAndLogsIt(t *testing.T) {
	// Nothing listens at the service's address.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := "http://" + ln.Addr().String()
	_ = ln.Close()
	addrs, logs := startGateCommand(t, map[string]string{
		"OA_GATE_CONFIG": writeGateConfig(t, gateConfig, down),
		"OA_GATE_ADDR":   "127.0.0.1:0", "OA_METRICS_ADDR": "127.0.0.1:0",
	})
	ops := "http://" + addrs["metrics"]
	for _, path := range []string{"/healthz", "/readyz"} {
		if code, body := get(t, ops+path); code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, code, body)
		}
	}

	req, _ := http.NewRequest(http.MethodPost, "http://"+addrs["gate"]+"/fakecrm/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"contacts.update","arguments":{"email":"a@example.test"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+aliceGateToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Result struct {
			IsError bool           `json:"isError"`
			Meta    map[string]any `json:"_meta"`
		}
	}
	err = json.NewDecoder(res.Body).Decode(&answer)
	_ = res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	refusal, _ := answer.Result.Meta["open-approval/refusal"].(map[string]any)
	if !answer.Result.IsError || refusal["code"] != "approval_unavailable" {
		t.Fatalf("answer %+v", answer)
	}

	if code, _ := get(t, ops+"/readyz"); code != http.StatusOK {
		t.Fatalf("readyz %d during the outage", code)
	}
	_, metrics := get(t, ops+"/metrics")
	if !strings.Contains(metrics, "open_approval_gate_approval_unavailable_total 1\n") {
		t.Fatalf("no outage in the metrics:\n%s", metrics)
	}
	if !strings.Contains(logs.String(), `"msg":"gate: approval unavailable"`) {
		t.Fatalf("no outage in the log:\n%s", logs)
	}
}
