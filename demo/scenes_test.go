package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/homelab-0/open-approval/demo/fakecrm"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// The subjects Dex gives the static users in dex.yaml: its user id and
// connector id ("local"), protobuf-encoded and base64url'd.
const (
	alice = "CiQwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDESBWxvY2Fs"
	bob   = "CiQwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDISBWxvY2Fs"
)

// stack is the demo, wired in process: what the seed wrote, the service on
// it, the fake CRM, and the MCP Gate in front of the CRM.
type stack struct {
	t       *testing.T
	state   string
	oa      *oatest.Instance
	gateURL string
	pageURL string
}

// startDemo seeds the demo and starts it as Compose would, but in process.
// Only the URLs differ from the seed's: everything else is the seed's own.
func startDemo(t *testing.T) *stack {
	t.Helper()
	state := t.TempDir()
	if out, code := runDemo(t, "seed", "--policy-template", "policy.yaml.tmpl", "--out", state); code != 0 {
		t.Fatalf("seed: exit %d\n%s", code, out)
	}
	oa := oatest.Start(t, "", oatest.WithEnv("OA_POLICY_DIR", filepath.Join(state, "policy")))

	credential, err := os.ReadFile(filepath.Join(state, "fakecrm", "credential"))
	if err != nil {
		t.Fatal(err)
	}
	crm := fakecrm.New(strings.TrimSpace(string(credential)))
	mcpSrv := httptest.NewServer(crm.MCP())
	t.Cleanup(mcpSrv.Close)
	pageSrv := httptest.NewServer(crm.Page())
	t.Cleanup(pageSrv.Close)

	cfg, err := gate.Load(filepath.Join(state, "gate", "gate.yaml"))
	if err != nil {
		t.Fatalf("the seed's gate configuration: %v", err)
	}
	cfg.Service.URL = oa.APIURL
	cfg.Service.Wait = 0
	server := cfg.Servers["fakecrm"]
	server.URL = mcpSrv.URL + "/mcp"
	cfg.Servers["fakecrm"] = server
	g, err := gate.New(cfg, gate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	gateSrv := httptest.NewServer(g)
	t.Cleanup(func() {
		gateSrv.Close()
		g.Close()
	})
	return &stack{t: t, state: state, oa: oa, gateURL: gateSrv.URL, pageURL: pageSrv.URL}
}

func runDemo(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var out bytes.Buffer
	code := run(context.Background(), args, &out, &out)
	return out.String(), code
}

// toolResult is what the demo agent prints: the tool result a model gets.
type toolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	IsError           bool            `json:"isError"`
}

// agent runs the demo agent as the Runtime and returns what it printed.
func (s *stack) agent(runtime, tool string, args ...string) (string, toolResult) {
	s.t.Helper()
	out, code := runDemo(s.t, append([]string{"agent", "--gate", s.gateURL + "/fakecrm/mcp", "--tokens", filepath.Join(s.state, "agent"), runtime, tool}, args...)...)
	if code != 0 {
		s.t.Fatalf("agent %s %s: exit %d\n%s", runtime, tool, code, out)
	}
	var res toolResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		s.t.Fatalf("agent printed no tool result: %v\n%s", err, out)
	}
	return out, res
}

var requestURL = regexp.MustCompile(regexp.QuoteMeta(oatest.PublicURL) + `/requests/[0-9a-f-]+`)

// decide has the Person open the request a refused call points to and
// decide it, setting the form's fields first.
func (s *stack) decide(subject, printed, verdict string, fields map[string]string) {
	s.t.Helper()
	url := requestURL.FindString(printed)
	if url == "" {
		s.t.Fatalf("the agent was given no request to wait on:\n%s", printed)
	}
	b := s.oa.Browser(s.t)
	b.SignIn(subject)
	page := b.Get(strings.TrimPrefix(url, oatest.PublicURL))
	form := page.Form("decision")
	if form == nil {
		s.t.Fatalf("no decision form on %s (%d):\n%s", page.URL, page.Status, page.Body)
	}
	for k, v := range fields {
		form.Set(k, v)
	}
	if done := form.Set("verdict", verdict).Submit(); done.Status != http.StatusOK {
		s.t.Fatalf("%s: %d\n%s", verdict, done.Status, done.Body)
	}
}

// changeLog is the fake CRM page's change log, as anyone can see it.
func (s *stack) changeLog() string {
	s.t.Helper()
	res, err := http.Get(s.pageURL)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return string(body)
}

func TestDemo_Scene1_AlicesReadIsApprovedAsAOneHourLease(t *testing.T) {
	demo := startDemo(t)

	printed, res := demo.agent("alice-assistant", "contacts.list")
	if !res.IsError || !requestURL.MatchString(printed) {
		t.Fatalf("the first read should wait on Alice:\n%s", printed)
	}
	demo.decide(alice, printed, "approve", map[string]string{"shape": "lease", "lifetime-lease": "1h0m0s"})

	printed, res = demo.agent("alice-assistant", "contacts.list")
	if res.IsError || !strings.Contains(printed, "Dana Whitfield") {
		t.Fatalf("the approved read:\n%s", printed)
	}
	// The lease covers the next read too.
	if _, res = demo.agent("alice-assistant", "contacts.list"); res.IsError {
		t.Fatal("the lease didn't cover a second read")
	}
}

func TestDemo_Scene2_AlicesUpdateIsApprovedJustThisOnce_ThenAsksAgain(t *testing.T) {
	demo := startDemo(t)
	update := `{"id":"c-1","email":"dana.whitfield@example.com"}`

	printed, _ := demo.agent("alice-assistant", "contacts.update", update)
	demo.decide(alice, printed, "approve", map[string]string{"shape": "exact"})

	printed, res := demo.agent("alice-assistant", "contacts.update", update)
	if res.IsError || !strings.Contains(printed, "dana.whitfield@example.com") {
		t.Fatalf("the approved update:\n%s", printed)
	}
	log := demo.changeLog()
	if !strings.Contains(log, "dana@example.com") || !strings.Contains(log, "dana.whitfield@example.com") {
		t.Fatalf("the change log doesn't show the update:\n%s", log)
	}

	// Just this call was spent: the same update asks again, and runs no more.
	printed, res = demo.agent("alice-assistant", "contacts.update", update)
	if !res.IsError || !requestURL.MatchString(printed) {
		t.Fatalf("the repeated update should wait on Alice again:\n%s", printed)
	}
	if n := strings.Count(demo.changeLog(), "dana.whitfield@example.com"); n != 2 {
		t.Fatalf("the change log shows the new email %d times, want 2 (the contact and one change)", n)
	}
}

func TestDemo_Scene3_BobsAssistantAsksForTheSameUpdate_AndBobDeniesIt(t *testing.T) {
	demo := startDemo(t)
	update := `{"id":"c-1","email":"dana.whitfield@example.com"}`
	// Alice approves her assistant's update, which hasn't run yet.
	printed, _ := demo.agent("alice-assistant", "contacts.update", update)
	alicesRequest := requestURL.FindString(printed)
	demo.decide(alice, printed, "approve", map[string]string{"shape": "exact"})

	// Alice's Grant is for her Runtime only: Bob's assistant, making the
	// identical call, neither uses it nor joins her request.
	printed, res := demo.agent("bob-assistant", "contacts.update", update)
	if !res.IsError || !requestURL.MatchString(printed) || requestURL.FindString(printed) == alicesRequest {
		t.Fatalf("Bob's identical update should open a request of its own:\n%s", printed)
	}
	demo.decide(bob, printed, "deny", nil)

	printed, res = demo.agent("bob-assistant", "contacts.update", update)
	if !res.IsError || !strings.Contains(printed, "A reviewer denied this call") {
		t.Fatalf("Bob's assistant should be told no:\n%s", printed)
	}
	// Bob's denial is Bob's: Alice's Grant still lets her call through.
	if printed, res = demo.agent("alice-assistant", "contacts.update", update); res.IsError {
		t.Fatalf("Alice's approved update:\n%s", printed)
	}
	if n := strings.Count(demo.changeLog(), "<td>email</td>"); n != 1 {
		t.Fatalf("the change log shows %d email changes, want Alice's one", n)
	}
}

func TestDemo_SeedingAgainKeepsTheTokensTheServicesStartedWith(t *testing.T) {
	state := t.TempDir()
	runDemo(t, "seed", "--policy-template", "policy.yaml.tmpl", "--out", state)
	token := func() string {
		b, err := os.ReadFile(filepath.Join(state, "agent", "alice-assistant.token"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	first := token()

	out, code := runDemo(t, "seed", "--policy-template", "policy.yaml.tmpl", "--out", state)

	if code != 0 || !strings.Contains(out, "already seeded") || token() != first {
		t.Fatalf("seeding again: exit %d, %s", code, out)
	}
}

func TestDemo_TheSeedCanShortenHowLongTheGateWaitsForADecision(t *testing.T) {
	state := t.TempDir()
	if out, code := runDemo(t, "seed", "--policy-template", "policy.yaml.tmpl", "--out", state, "--gate-wait", "1"); code != 0 {
		t.Fatalf("seed: exit %d\n%s", code, out)
	}

	cfg, err := gate.Load(filepath.Join(state, "gate", "gate.yaml"))

	if err != nil || cfg.Service.Wait != 1 {
		t.Fatalf("the gate waits %ds (%v), want 1s", cfg.Service.Wait, err)
	}
}

func TestDemo_TheSeedRefusesAWaitTheGateWouldRefuse(t *testing.T) {
	state := t.TempDir()
	if out, code := runDemo(t, "seed", "--policy-template", "policy.yaml.tmpl", "--out", state, "--gate-wait", "51"); code == 0 {
		t.Fatalf("seed accepted a 51s wait\n%s", out)
	}

	if left, _ := os.ReadDir(state); len(left) != 0 {
		t.Fatalf("the refused seed left %d entries behind, so a corrected seed would be skipped", len(left))
	}
}
