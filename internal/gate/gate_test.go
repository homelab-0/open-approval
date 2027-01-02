package gate_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

const (
	gateToken  = "oai_test-gate-integration-token-0123456789"
	aliceToken = "gate_test-alice-assistant-token-0123456789"
	bobToken   = "gate_test-bob-assistant-token-01234567890"
	crmSecret  = "crm-credential-only-the-gate-holds"
)

// household: Alice's and Bob's assistants reach a fake CRM through the gate,
// and each Person approves their own assistant's calls.
var household = fmt.Sprintf(`
tenant: household
people:
  alice:
    subject: alice-subject
  bob:
    subject: bob-subject
admins: [alice]
integrations:
  gate:
    token_sha256: [%q]
runtime_revision: 1
runtimes:
  gate:
    alice-assistant:
      person: alice
      type: personal
      credential_ids: [%q]
    bob-assistant:
      person: bob
      type: personal
      credential_ids: [%q]
rules:
  - match:
      action: "fakecrm.*"
    requirements:
      - [represented_user]
`, oatest.Hash(gateToken), oatest.Hash("open-approval/gate-credential/v1:"+oatest.Hash(aliceToken)), oatest.Hash("open-approval/gate-credential/v1:"+oatest.Hash(bobToken)))

// crm is a fake CRM MCP server. Its change log is what really happened.
type crm struct {
	URL  string
	Stop func()

	mu      sync.Mutex
	changes []string
	auth    []string
	methods []string
	// holdOpen answers tools/call itself, on an event stream it then keeps open.
	holdOpen bool
	// progress, when set, makes tools/call send a progress notification
	// first, and answer only once progress is closed.
	progress chan struct{}
}

func startCRM(t *testing.T) *crm {
	t.Helper()
	c := &crm{}
	server := mcp.NewServer(&mcp.Implementation{Name: "fakecrm", Version: "1.0.0"}, nil)
	type listIn struct{}
	type listOut struct {
		Contacts []string `json:"contacts"`
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "contacts.list",
		Description: "List contacts.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(context.Context, *mcp.CallToolRequest, listIn) (*mcp.CallToolResult, listOut, error) {
		return nil, listOut{Contacts: []string{"Dana"}}, nil
	})
	type updateIn struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	type updateOut struct {
		Updated string `json:"updated"`
	}
	mcp.AddTool(server, &mcp.Tool{Name: "contacts.update", Description: "Update a contact."},
		func(_ context.Context, _ *mcp.CallToolRequest, in updateIn) (*mcp.CallToolResult, updateOut, error) {
			if in.Email == "" {
				return nil, updateOut{}, errors.New("an email is required")
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			c.changes = append(c.changes, in.ID+" email="+in.Email)
			return nil, updateOut{Updated: in.ID}, nil
		})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &msg)
		if r.Method != http.MethodPost {
			msg.Method = r.Method
		}
		c.mu.Lock()
		c.auth = append(c.auth, r.Header.Get("Authorization"))
		c.methods = append(c.methods, msg.Method)
		holdOpen, progress := c.holdOpen, c.progress
		c.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+crmSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if (holdOpen || progress != nil) && msg.Method == "tools/call" {
			// Echo the id as a JSON encoder writes it, not as the client did.
			var id any
			_ = json.Unmarshal(msg.ID, &id)
			echoed, _ := json.Marshal(id)
			w.Header().Set("Content-Type", "text/event-stream")
			if progress != nil {
				fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":1,\"progress\":1}}\n\n")
				w.(http.Flusher).Flush()
				select {
				case <-progress:
				case <-r.Context().Done():
					return
				}
			}
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"done\"}]}}\n\n", echoed)
			w.(http.Flusher).Flush()
			if holdOpen {
				<-r.Context().Done()
			}
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	c.URL = srv.URL + "/mcp"
	c.Stop = srv.Close
	return c
}

// HoldStreamsOpen makes the CRM answer each tool call on an event stream
// that it never closes, as a server may.
func (c *crm) HoldStreamsOpen() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.holdOpen = true
}

// ReportProgress makes the CRM send a progress notification on each tool
// call, and answer only once the returned func is called.
func (c *crm) ReportProgress() (finish func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.progress = make(chan struct{})
	return sync.OnceFunc(func() { close(c.progress) })
}

func (c *crm) Auth() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.auth)
}

func (c *crm) Methods() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.methods)
}

// Count every provider attempt, including calls that never changed a contact.
func (c *crm) toolCalls() int {
	n := 0
	for _, method := range c.Methods() {
		if method == "tools/call" {
			n++
		}
	}
	return n
}

func (c *crm) Changes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.changes)
}

// startGate runs a gate in front of the CRM, asking the service at apiURL.
func startGate(t *testing.T, apiURL string, crmURL string, tools ...map[string]gate.Tool) string {
	t.Helper()
	return gateWithTokens(t, apiURL, crmURL, []string{oatest.Hash(aliceToken)}, tools...)
}

func gateWithTokens(t *testing.T, apiURL, crmURL string, hashes []string, tools ...map[string]gate.Tool) string {
	t.Helper()
	server := gate.Server{URL: crmURL, Credential: crmSecret, Account: "household-crm"}
	if len(tools) > 0 {
		server.Tools = tools[0]
	}
	g, err := gate.New(gate.Config{
		Service: gate.Service{URL: apiURL, Token: gateToken, Wait: 0},
		Servers: map[string]gate.Server{"fakecrm": server},
		Runtimes: map[string]gate.Runtime{
			"alice-assistant": {TokenSHA256: hashes},
			"bob-assistant":   {TokenSHA256: []string{oatest.Hash(bobToken)}},
		},
	}, gate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(func() {
		srv.Close()
		g.Close()
	})
	return srv.URL
}

// bearer adds a gate token to every request an MCP client sends.
type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// connect opens an MCP session to a gated server as the Runtime whose gate token is given.
func connect(t *testing.T, gateURL, server, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   gateURL + "/" + server + "/mcp",
		HTTPClient: &http.Client{Transport: bearer{token}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func TestGate_PassesTheServersToolsThrough(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	gateURL := startGate(t, oa.APIURL, crm.URL)

	tools, err := connect(t, gateURL, "fakecrm", aliceToken).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"contacts.list", "contacts.update"}) {
		t.Fatalf("tools = %v", names)
	}
}

// call calls a tool through the gate and returns its result.
func call(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return res
}

// refusal is the agent code and fields the gate put on a refused call.
func refusal(t *testing.T, res *mcp.CallToolResult) (code string, fields map[string]any, text string) {
	t.Helper()
	if !res.IsError || len(res.Content) != 1 {
		t.Fatalf("want one error result, got %+v", res)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content = %T", res.Content[0])
	}
	r, ok := res.Meta["open-approval/refusal"].(map[string]any)
	if !ok {
		t.Fatalf("no refusal in _meta: %+v", res.Meta)
	}
	code, _ = r["code"].(string)
	return code, r, tc.Text
}

func TestGate_HoldsAToolCallUntilItIsApproved(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	alice := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)

	code, fields, text := refusal(t, call(t, alice, "contacts.update", map[string]any{"id": "c-1", "email": "dana@example.com"}))

	if code != "approval_pending" {
		t.Fatalf("code = %q, want approval_pending: %s", code, text)
	}
	url, _ := fields["url"].(string)
	if !strings.HasPrefix(url, oatest.PublicURL+"/requests/") || !strings.Contains(text, url) {
		t.Fatalf("the request's page %q isn't in %q", url, text)
	}
	if got := crm.Changes(); len(got) != 0 {
		t.Fatalf("the CRM changed before approval: %v", got)
	}
}

func decisionForm(t *testing.T, oa *oatest.Instance, subject string, pending *mcp.CallToolResult) *oatest.Form {
	t.Helper()
	code, fields, text := refusal(t, pending)
	url, _ := fields["url"].(string)
	if code != "approval_pending" || url == "" {
		t.Fatalf("not a pending call: %s %s", code, text)
	}
	b := oa.Browser(t)
	b.SignIn(subject)
	page := b.Get(strings.TrimPrefix(url, oatest.PublicURL))
	form := page.Form("decision")
	if form == nil {
		t.Fatalf("%s has no decision form on %s (%d):\n%s", subject, page.URL, page.Status, page.Body)
	}
	return form
}

// approve has the Person sign in and approve the request behind a pending call.
func approve(t *testing.T, oa *oatest.Instance, subject string, pending *mcp.CallToolResult) {
	t.Helper()
	form := decisionForm(t, oa, subject, pending)
	if done := form.Set("verdict", "approve").Submit(); done.Status != http.StatusOK {
		t.Fatalf("approving: %d\n%s", done.Status, done.Body)
	}
}

func TestGate_ServiceLeaseCoversASiblingRead(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	tools := map[string]gate.Tool{"contacts.update": {Permission: "write"}, "contacts.list": {Permission: "read"}}
	alice := connect(t, startGate(t, oa.APIURL, crm.URL, tools), "fakecrm", aliceToken)
	update := map[string]any{"id": "c-1", "email": "dana@example.org"}
	form := decisionForm(t, oa, "alice-subject", call(t, alice, "contacts.update", update))
	page := form.Set("verdict", "approve").Set("shape", "lease").Set("ceiling", "write").Submit()
	if page.Text("state") != "Approved" || crm.toolCalls() != 0 {
		t.Fatal("expected a lease with no provider execution yet")
	}
	if res := call(t, alice, "contacts.update", update); res.IsError {
		t.Fatalf("approved update failed: %+v", res.Content)
	}
	if res := call(t, alice, "contacts.list", nil); res.IsError {
		t.Fatalf("sibling read under the lease failed: %+v", res.Content)
	}
	oa.CheckReviews(oatest.ReviewCounts{Requests: 1, Decisions: 1, Grants: 1, Authorizations: 2})
	if n := crm.toolCalls(); n != 2 || !slices.Equal(crm.Changes(), []string{"c-1 email=dana@example.org"}) {
		t.Fatalf("provider saw %d calls, changes %v", n, crm.Changes())
	}
}

func TestGate_LiveDenialKeepsRepeatedCallsOffTheProvider(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	alice := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)
	form := decisionForm(t, oa, "alice-subject", call(t, alice, "contacts.list", nil))
	if page := form.Set("verdict", "deny").Submit(); page.Text("state") != "Denied" {
		t.Fatalf("denial returned %d with state %q", page.Status, page.Text("state"))
	}
	if code, _, text := refusal(t, call(t, alice, "contacts.list", nil)); code != "approval_denied" {
		t.Fatalf("repeated read: %s %s", code, text)
	}
	oa.CheckReviews(oatest.ReviewCounts{Requests: 1, Decisions: 1})
	if n := crm.toolCalls(); n != 0 {
		t.Fatalf("provider saw %d calls after denial", n)
	}
}

func TestGate_LetsTheIdenticalCallThroughOnceApproved_ForThatRuntimeOnly(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	gateURL := startGate(t, oa.APIURL, crm.URL)
	alice := connect(t, gateURL, "fakecrm", aliceToken)
	bob := connect(t, gateURL, "fakecrm", bobToken)
	update := map[string]any{"id": "c-1", "email": "dana@example.com"}

	request := call(t, alice, "contacts.update", update)
	oa.CheckReviews(oatest.ReviewCounts{Requests: 1})
	approve(t, oa, "alice-subject", request)
	oa.CheckReviews(oatest.ReviewCounts{Requests: 1, Decisions: 1, Grants: 1})
	if n := crm.toolCalls(); n != 0 {
		t.Fatalf("provider saw %d calls before resubmission", n)
	}
	done := call(t, alice, "contacts.update", update)

	if done.IsError {
		t.Fatalf("the approved call failed: %+v", done.Content)
	}
	if got := crm.Changes(); !slices.Equal(got, []string{"c-1 email=dana@example.com"}) {
		t.Fatalf("changes = %v", got)
	}
	// Alice's approval is Alice's: Bob's assistant asks afresh.
	if code, _, text := refusal(t, call(t, bob, "contacts.update", update)); code != "approval_pending" {
		t.Fatalf("Bob's identical call: %s %s", code, text)
	}
	// The CRM only ever saw the gate's own credential.
	for _, a := range crm.Auth() {
		if a != "Bearer "+crmSecret {
			t.Fatalf("the CRM saw %q", a)
		}
	}
	if got := crm.Changes(); len(got) != 1 {
		t.Fatalf("changes = %v", got)
	}
	oa.CheckReviews(oatest.ReviewCounts{Requests: 2, Decisions: 1, Grants: 1, Consumed: 1, Authorizations: 1})
	if n := crm.toolCalls(); n != 1 {
		t.Fatalf("provider saw %d calls, want only Alice's approved update", n)
	}
}

// outcomes are the Outcomes reported so far, oldest first.
func outcomes(oa *oatest.Instance) []string {
	var got []string
	for _, ev := range oa.AuditEvents() {
		if ev["type"] == "outcome.reported" {
			got = append(got, ev["data"].(map[string]any)["outcome"].(string))
		}
	}
	return got
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestGate_ReportsHowEachApprovedWriteEnded(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	alice := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)
	ran := map[string]any{"id": "c-1", "email": "dana@example.com"}
	failed := map[string]any{"id": "c-2", "email": ""}

	approve(t, oa, "alice-subject", call(t, alice, "contacts.update", ran))
	call(t, alice, "contacts.update", ran)
	waitFor(t, "the first Outcome", func() bool { return len(outcomes(oa)) == 1 })
	approve(t, oa, "alice-subject", call(t, alice, "contacts.update", failed))
	if res := call(t, alice, "contacts.update", failed); !res.IsError {
		t.Fatalf("the failing call succeeded: %+v", res)
	}
	waitFor(t, "the second Outcome", func() bool { return len(outcomes(oa)) == 2 })

	// A tool that reports an error may still have written part of it.
	if got := outcomes(oa); !slices.Equal(got, []string{"executed", "unknown"}) {
		t.Fatalf("outcomes = %v", got)
	}
	if code, _, text := refusal(t, call(t, alice, "contacts.update", failed)); code != "outcome_unsettled" {
		t.Fatalf("repeated uncertain write: %s %s", code, text)
	}
	oa.CheckReviews(oatest.ReviewCounts{Requests: 2, Decisions: 2, Grants: 2, Consumed: 2, Authorizations: 2})
	if n := crm.toolCalls(); n != 2 {
		t.Fatalf("provider saw %d calls, want one successful and one uncertain write", n)
	}
}

// readsOnly lets the assistants ask only for reads.
var readsOnly = strings.Replace(household, `      action: "fakecrm.*"`, `      action: "fakecrm.*"
      permission: read`, 1)

func TestGate_DeclaresEachToolsPermission_FromItsConfigurationElseTheServersAnnotations(t *testing.T) {
	oa := oatest.Start(t, readsOnly)
	crm := startCRM(t)
	alice := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)

	// The server marks contacts.list read-only, and says nothing of contacts.update.
	if code, _, text := refusal(t, call(t, alice, "contacts.list", nil)); code != "approval_pending" {
		t.Fatalf("a read: %s %s", code, text)
	}
	// With no level declared, open-approval counts a tool as destructive.
	if code, _, text := refusal(t, call(t, alice, "contacts.update", map[string]any{"id": "c-1", "email": "x@example.com"})); code != "not_permitted" {
		t.Fatalf("a tool with no annotations: %s %s", code, text)
	}

	// The operator's word wins over the server's.
	bob := connect(t, startGate(t, oa.APIURL, crm.URL, map[string]gate.Tool{"contacts.list": {Permission: "write"}}), "fakecrm", bobToken)
	if code, _, text := refusal(t, call(t, bob, "contacts.list", nil)); code != "not_permitted" {
		t.Fatalf("a read the operator declares a write: %s %s", code, text)
	}
}

// rawPost sends one JSON-RPC body to a gated server and returns the status and body.
func rawPost(t *testing.T, url, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close() //nolint:errcheck // a test response
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(data)
}

func TestGate_RefusesRequestsWithoutAKnownGateToken_AndEverythingButDiscoveryAndToolCalls(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	endpoint := startGate(t, oa.APIURL, crm.URL) + "/fakecrm/mcp"
	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`
	seen := len(crm.Auth())

	for _, token := range []string{"", "not-a-gate-token", crmSecret} {
		if status, _ := rawPost(t, endpoint, token, initialize); status != http.StatusUnauthorized {
			t.Fatalf("token %q: %d, want 401", token, status)
		}
	}
	if got := len(crm.Auth()); got != seen {
		t.Fatalf("unauthenticated requests reached the CRM: %d", got-seen)
	}

	for _, body := range []string{
		`{"jsonrpc":"2.0","id":7,"method":"resources/list","params":{}}`,
		`{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"x"}}`,
		`[{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"contacts.update","arguments":{"id":"c-1","email":"x@example.com"}}}]`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"contacts.update","arguments":{"id":"c-1","email":"x@example.com"}}}`,
		`not json`,
	} {
		status, answer := rawPost(t, endpoint, aliceToken, body)
		if status != http.StatusOK || !strings.Contains(answer, `"error"`) || strings.Contains(answer, `"result"`) {
			t.Fatalf("%s: %d %s, want a JSON-RPC error", body, status, answer)
		}
	}
	for _, m := range crm.Methods() {
		if m != "initialize" && m != "notifications/initialized" && m != "tools/list" {
			t.Fatalf("%q reached the CRM", m)
		}
	}

	req, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	req.Header.Set("Authorization", "Bearer "+aliceToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d, want 405", res.StatusCode)
	}
}

func TestGate_RefusesArgumentsItCantSignExactly_WithoutAsking(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	endpoint := startGate(t, oa.APIURL, crm.URL) + "/fakecrm/mcp"
	callWith := func(tool, args string) string {
		t.Helper()
		_, answer := rawPost(t, endpoint, aliceToken,
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`)
		var res struct {
			Result mcp.CallToolResult `json:"result"`
		}
		if err := json.Unmarshal([]byte(answer), &res); err != nil {
			t.Fatalf("%s: %v", answer, err)
		}
		code, _, _ := refusal(t, &res.Result)
		return code
	}

	for _, args := range []string{
		`{"id":"c-1","n":9007199254740992}`, // 2^53 can't be told from a rounded 2^53 + 1
		`{"id":"c-1","n":-1e300}`,
		`{"id":"a\ud800b"}`,
		`{"\udc00":"c-1"}`,
		`{"id":"c-1","id":"c-2"}`,
	} {
		if code := callWith("contacts.update", args); code != "not_permitted" {
			t.Fatalf("%s: %s, want not_permitted", args, code)
		}
	}
	if code := callWith("contacts/update", `{}`); code != "not_permitted" {
		t.Fatalf("a tool name that isn't an action id: %s", code)
	}
	// The largest exact integer, and a surrogate pair, are fine.
	if code := callWith("contacts.update", `{"id":"😀","n":9007199254740991}`); code != "approval_pending" {
		t.Fatalf("exact input: %s", code)
	}
}

// preview is what a Reviewer sees of a pending call's arguments, label → value.
func preview(t *testing.T, oa *oatest.Instance, subject string, pending *mcp.CallToolResult) map[string]string {
	t.Helper()
	_, fields, text := refusal(t, pending)
	url, ok := fields["url"].(string)
	if !ok {
		t.Fatalf("not pending: %s", text)
	}
	b := oa.Browser(t)
	b.SignIn(subject)
	page := b.Get(strings.TrimPrefix(url, oatest.PublicURL))
	shown := map[string]string{}
	dl := page.ByID("preview")
	if dl == nil {
		return shown
	}
	label := ""
	for n := dl.FirstChild; n != nil; n = n.NextSibling {
		switch n.Data {
		case "dt":
			label = oatest.Text(n)
		case "dd":
			shown[label] = oatest.Text(n)
		}
	}
	return shown
}

func TestGate_ShowsReviewersOnlyTheAllowlistedArguments_NeverASecret(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	tools := map[string]gate.Tool{"contacts.update": {Preview: []string{
		"/id", "/fields", "/tags/1", "/absent", "/apiKey", "/auth/password", "/note", "/site", "/login", "/spaced", "/unparsed",
		"/slash", "/slashed", "/bare",
	}}}
	alice := connect(t, startGate(t, oa.APIURL, crm.URL, tools), "fakecrm", aliceToken)

	shown := preview(t, oa, "alice-subject", call(t, alice, "contacts.update", map[string]any{
		"id":       "c-1",
		"fields":   map[string]any{"vip": true, "score": 7},
		"tags":     []any{"a", "b"},
		"apiKey":   "k",
		"auth":     map[string]any{"password": "p"},
		"note":     "Bearer abc.def",
		"site":     "https://crm.example/contacts/42?tab=notes",
		"login":    "https://dana:hunter2@crm.example/",
		"spaced":   " https://dana:hunter2@crm.example/p?token=abc",
		"unparsed": "https://crm.example:bad/private-path",
		"slash":    "https:/crm.example/p?token=abc",
		"slashed":  "https:/dana:hunter2@crm.example/x",
		"bare":     "https:crm.example/private-path",
		"email":    "dana@example.com", // not listed
	}))

	want := map[string]string{
		"/id":     "c-1",
		"/fields": `{"score":7,"vip":true}`,
		"/tags/1": "b",
		"/site":   "https://crm.example",
		"/bare":   "https://crm.example",
	}
	if !maps.Equal(shown, want) {
		t.Fatalf("preview = %v\nwant      %v", shown, want)
	}
}

func TestGate_ReportsAWriteThatNeverReachedTheServerAsNotExecuted(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	alice := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)
	update := map[string]any{"id": "c-1", "email": "dana@example.com"}
	approve(t, oa, "alice-subject", call(t, alice, "contacts.update", update))

	crm.Stop()
	if _, err := alice.CallTool(context.Background(), &mcp.CallToolParams{Name: "contacts.update", Arguments: update}); err == nil {
		t.Fatal("a call to a stopped server succeeded")
	}

	waitFor(t, "the Outcome", func() bool { return len(outcomes(oa)) == 1 })
	if got := outcomes(oa); got[0] != "not-executed" {
		t.Fatalf("outcomes = %v", got)
	}
}

func TestGate_AsksAgainForACallWhoseArgumentsChanged(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	alice := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)
	approved := map[string]any{"id": "c-1", "email": "dana@example.com"}
	approve(t, oa, "alice-subject", call(t, alice, "contacts.update", approved))

	for _, changed := range []map[string]any{
		{"id": "c-1", "email": "mallory@example.com"},
		{"id": "c-2", "email": "dana@example.com"},
		{"id": "c-1", "email": "dana@example.com", "notify": true},
	} {
		if code, _, text := refusal(t, call(t, alice, "contacts.update", changed)); code != "approval_pending" {
			t.Fatalf("%v: %s %s", changed, code, text)
		}
	}
	// The same arguments in another order are the same call.
	if res := call(t, alice, "contacts.update", map[string]any{"email": "dana@example.com", "id": "c-1"}); res.IsError {
		t.Fatalf("the approved call: %+v", res.Content)
	}
	if got := crm.Changes(); !slices.Equal(got, []string{"c-1 email=dana@example.com"}) {
		t.Fatalf("changes = %v", got)
	}
}

func TestGate_EndsTheSessionAtTheServerWhenTheClientDoes(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	alice := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)
	if _, err := alice.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}

	if err := alice.Close(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(crm.Methods(), http.MethodDelete) {
		t.Fatalf("the CRM saw %v, no DELETE", crm.Methods())
	}
}

func TestGate_AnswersAToolCallOnceItsResponseArrives_EvenIfTheStreamStaysOpen(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	alice := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)
	update := map[string]any{"id": "c-1", "email": "dana@example.com"}
	approve(t, oa, "alice-subject", call(t, alice, "contacts.update", update))
	crm.HoldStreamsOpen()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := alice.CallTool(ctx, &mcp.CallToolParams{Name: "contacts.update", Arguments: update})
	if err != nil || res.IsError {
		t.Fatalf("the call: %v %+v", err, res)
	}
	waitFor(t, "the Outcome", func() bool { return len(outcomes(oa)) == 1 })
	if got := outcomes(oa); got[0] != "executed" {
		t.Fatalf("outcomes = %v", got)
	}
}

func TestGate_RefusesAMessageWhoseKeysCouldBeReadTwoWays(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	endpoint := startGate(t, oa.APIURL, crm.URL) + "/fakecrm/mcp"
	call := `"params":{"name":"contacts.update","arguments":{"id":"c-1","email":"x@example.com"}}`

	for _, body := range []string{
		// Go's decoder matches keys in any case; a server may match them exactly.
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"ping",` + call + `}`,
		`{"jsonrpc":"2.0","id":1,"Method":"tools/list",` + call + `}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call",` + call + `}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"contacts.list","Name":"contacts.update","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"contacts.list","arguments":{},"Arguments":{"id":"c-1"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call",` + call + `,"PARAMS":{}}`,
	} {
		status, answer := rawPost(t, endpoint, aliceToken, body)
		if status != http.StatusOK || !strings.Contains(answer, `"error"`) || strings.Contains(answer, `"result"`) {
			t.Fatalf("%s: %d %s, want a JSON-RPC error", body, status, answer)
		}
	}
	for _, m := range crm.Methods() {
		if m != "initialize" && m != "notifications/initialized" && m != "tools/list" && m != http.MethodDelete {
			t.Fatalf("%q reached the CRM", m)
		}
	}
}

// stream posts one JSON-RPC body to a gated server, giving up after d, and
// returns the answer to read as it arrives. It is closed when the test ends.
func stream(t *testing.T, d time.Duration, url, token, body string) *bufio.Reader {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := (&http.Client{Timeout: d}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return bufio.NewReader(res.Body)
}

func TestGate_KnowsTheResponseToItsCall_HoweverTheServerWritesTheID(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	endpoint := startGate(t, oa.APIURL, crm.URL)
	alice := connect(t, endpoint, "fakecrm", aliceToken)
	approve(t, oa, "alice-subject", call(t, alice, "contacts.update", map[string]any{"id": "c-1", "email": "dana@example.com"}))
	crm.HoldStreamsOpen()

	// "a\u0062" and "ab" are the same id.
	answer, err := io.ReadAll(stream(t, 5*time.Second, endpoint+"/fakecrm/mcp", aliceToken,
		`{"jsonrpc":"2.0","id":"a\u0062","method":"tools/call","params":{"name":"contacts.update","arguments":{"id":"c-1","email":"dana@example.com"}}}`))
	if err != nil || !strings.Contains(string(answer), `"text":"done"`) {
		t.Fatalf("answer %q: %v", answer, err)
	}
	waitFor(t, "the Outcome", func() bool { return len(outcomes(oa)) == 1 })
	if got := outcomes(oa); got[0] != "executed" {
		t.Fatalf("outcomes = %v", got)
	}
}

func TestGate_PassesProgressOnWhileAnApprovedCallRuns(t *testing.T) {
	oa := oatest.Start(t, household)
	crm := startCRM(t)
	endpoint := startGate(t, oa.APIURL, crm.URL)
	alice := connect(t, endpoint, "fakecrm", aliceToken)
	approve(t, oa, "alice-subject", call(t, alice, "contacts.update", map[string]any{"id": "c-1", "email": "dana@example.com"}))
	finish := crm.ReportProgress()
	defer finish()

	answer := stream(t, 10*time.Second, endpoint+"/fakecrm/mcp", aliceToken,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"contacts.update","arguments":{"id":"c-1","email":"dana@example.com"}}}`)
	got := make(chan string, 1)
	go func() {
		for {
			line, err := answer.ReadString('\n')
			if err != nil || strings.HasPrefix(line, "data:") {
				got <- line
				return
			}
		}
	}()
	select {
	case line := <-got:
		if !strings.Contains(line, "notifications/progress") {
			t.Fatalf("first message: %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no progress reached the client while the call ran")
	}
}

func TestGate_RetiredCredentialCannotSpendAGrantDuringRollout(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_POLICY_RELOAD_INTERVAL", "50ms"))
	crm := startCRM(t)
	old := connect(t, startGate(t, oa.APIURL, crm.URL), "fakecrm", aliceToken)
	const replacement = "gate_replacement-for-alice-012345678901234"
	updated := gateWithTokens(t, oa.APIURL, crm.URL, []string{oatest.Hash(aliceToken), oatest.Hash(replacement)})
	current := connect(t, updated, "fakecrm", replacement)
	args := map[string]any{"id": "c-1", "email": "dana@example.com"}
	// Gate first. The new credential has no authority yet.
	if code, _, _ := refusal(t, call(t, current, "contacts.update", args)); code != "not_permitted" {
		t.Fatalf("premature rotation: %s", code)
	}
	approve(t, oa, "alice-subject", call(t, old, "contacts.update", args))
	id := func(token string) string {
		return oatest.Hash("open-approval/gate-credential/v1:" + oatest.Hash(token))
	}
	doc := strings.Replace(household, id(aliceToken), id(replacement), 1)
	doc = strings.Replace(doc, "runtime_revision: 1", "runtime_revision: 2", 1)
	if err := os.WriteFile(filepath.Join(oa.PolicyDir, "tenant.yaml"), []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(oa.Logs(), `"msg":"policy loaded"`) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("reload: %s", oa.Logs())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Both the stale Gate and a Gate accepting both credentials must report
	// which token actually matched, even when the other token is valid.
	for _, client := range []*mcp.ClientSession{old, connect(t, updated, "fakecrm", aliceToken)} {
		if code, _, _ := refusal(t, call(t, client, "contacts.update", args)); code != "not_permitted" {
			t.Fatalf("old credential: %s", code)
		}
	}
	if done := call(t, current, "contacts.update", args); done.IsError || len(crm.Changes()) != 1 {
		t.Fatal("current credential did not spend the original Grant exactly once")
	}
}
