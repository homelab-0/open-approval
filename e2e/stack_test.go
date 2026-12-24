//go:build e2e

// The end-to-end suite runs the Compose demo, with e2e/compose.yaml over it,
// and drives it from outside: the demo agent through the MCP Gate, people
// through the real Dex login form, the fake CRM's page for evidence, and
// docker compose to restart and stop services. Run it from the repo root:
//
//	go test -tags e2e ./e2e/
//
// It needs Docker Engine 26+ with Compose v2, and the localhost ports the
// demo publishes, so it can't run beside the demo. OA_E2E_KEEP=1 leaves the
// stack running afterwards. OA_E2E_IMAGE runs that open-approval image, pulled
// if it isn't local, instead of building the checkout.
package e2e

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

const (
	project  = "open-approval-e2e"
	inboxURL = "http://localhost:8080"
	dexURL   = "http://localhost:5556"
	apiURL   = "http://localhost:8081"
	pageURL  = "http://localhost:8001"
)

func TestMain(m *testing.M) {
	// Listing the tests, as the acceptance check does, needs no stack.
	flag.Parse()
	if flag.Lookup("test.list").Value.String() != "" {
		os.Exit(m.Run())
	}
	os.Exit(run(m))
}

// run brings the stack up, runs the tests on it and tears it down, unless
// OA_E2E_KEEP is set, however far it got.
func run(m *testing.M) int {
	// A stack left by an earlier run would carry its Grants into this one.
	if _, err := compose("down", "--volumes"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() {
		if os.Getenv("OA_E2E_KEEP") != "" {
			return
		}
		if _, err := compose("down", "--volumes"); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}()
	code := 1
	if _, err := compose("up", "--detach", "--build", "--wait"); err != nil {
		fmt.Fprintln(os.Stderr, err)
	} else if err := until(time.Minute, inboxReady); err != nil {
		fmt.Fprintln(os.Stderr, "the stack never became ready:", err)
	} else {
		code = m.Run()
	}
	if code != 0 {
		logs, _ := compose("logs", "--no-color", "--timestamps")
		fmt.Fprintln(os.Stderr, logs)
	}
	return code
}

// compose runs docker compose on the e2e stack and returns its stdout.
func compose(args ...string) (string, error) {
	files := []string{"-p", project, "-f", filepath.Join("..", "demo", "compose.yaml"), "-f", "compose.yaml"}
	if imageUnderTest() != checkoutImage {
		files = append(files, "-f", "image.yaml")
	}
	cmd := exec.Command("docker", append(append([]string{"compose"}, files...), args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("docker compose %s: %w\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String(), nil
}

func mustCompose(t *testing.T, args ...string) string {
	t.Helper()
	out, err := compose(args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// until retries check every half second until it passes or time runs out,
// returning its last error.
func until(limit time.Duration, check func() error) error {
	deadline := time.Now().Add(limit)
	for {
		err := check()
		if err == nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// inboxReady passes once the inbox sends a visitor to Dex to sign in, which
// takes open-approval, its database, its Policy and Dex.
func inboxReady() error {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(inboxURL + "/login")
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
		return fmt.Errorf("GET /login: %d", res.StatusCode)
	}
	return nil
}

// waitForInbox waits for open-approval to serve again, after a restart.
func waitForInbox(t *testing.T) {
	t.Helper()
	if err := until(time.Minute, inboxReady); err != nil {
		t.Fatalf("open-approval didn't come back: %v", err)
	}
}

// toolResult is what the demo agent prints: the tool result a model gets.
type toolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

// agent runs the demo agent once as the Runtime and returns what it printed.
// It starts nothing else: a stopped service stays stopped.
func agent(t *testing.T, runtime, tool string, args ...string) (string, toolResult) {
	t.Helper()
	printed := mustCompose(t, append([]string{"run", "--rm", "--no-deps", "-T", "agent", runtime, tool}, args...)...)
	var res toolResult
	if err := json.Unmarshal([]byte(printed), &res); err != nil {
		t.Fatalf("the agent printed no tool result: %v\n%s", err, printed)
	}
	return printed, res
}

var requestURL = regexp.MustCompile(regexp.QuoteMeta(inboxURL) + `/requests/[0-9a-f-]+`)

// asksForApproval runs the call and fails the test unless it was told to
// wait for approval. It returns the Approval Request's link it was given.
func asksForApproval(t *testing.T, runtime, tool string, args ...string) string {
	t.Helper()
	printed, res := agent(t, runtime, tool, args...)
	request := requestURL.FindString(printed)
	if !res.IsError || request == "" {
		t.Fatalf("%s's %s should wait for approval:\n%s", runtime, tool, printed)
	}
	return request
}

// goesThrough runs the call and fails the test unless the tool ran. It
// returns what the agent printed.
func goesThrough(t *testing.T, runtime, tool string, args ...string) string {
	t.Helper()
	printed, res := agent(t, runtime, tool, args...)
	if res.IsError {
		t.Fatalf("%s's %s should go through:\n%s", runtime, tool, printed)
	}
	return printed
}

// signIn signs the person in to the inbox through Dex's login form, with the
// password every demo person has.
func signIn(t *testing.T, person string) *oatest.Browser {
	t.Helper()
	b := oatest.NewBrowser(t)
	login := b.Get(inboxURL + "/login")
	if !strings.HasPrefix(login.URL.String(), dexURL+"/") || login.Status != http.StatusOK {
		t.Fatalf("the inbox didn't send %s to Dex's login form: %d at %s", person, login.Status, login.URL)
	}
	inbox := b.PostForm(login.URL.String(), url.Values{"login": {person + "@example.com"}, "password": {"demo"}}, login.Origin())
	if !strings.HasPrefix(inbox.URL.String(), inboxURL+"/") || inbox.Status != http.StatusOK {
		t.Fatalf("signing %s in ended at %d at %s:\n%s", person, inbox.Status, inbox.URL, inbox.Body)
	}
	return b
}

// decide has the person sign in, open the Approval Request and decide it,
// setting the form's fields first.
func decide(t *testing.T, person, request, verdict string, fields map[string]string) {
	t.Helper()
	page := signIn(t, person).Get(request)
	form := page.Form("decision")
	if form == nil {
		t.Fatalf("no decision form for %s on %s (%d):\n%s", person, page.URL, page.Status, page.Body)
	}
	for k, v := range fields {
		form.Set(k, v)
	}
	if done := form.Set("verdict", verdict).Submit(); done.Status != http.StatusOK {
		t.Fatalf("%s's %s: %d\n%s", person, verdict, done.Status, done.Body)
	}
}

// changeLog is the change log on the fake CRM's page, as anyone sees it:
// a row per field the gate changed, with the value it had and was given.
func changeLog(t *testing.T) string {
	t.Helper()
	res, err := http.Get(pageURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	_, log, found := strings.Cut(string(body), "<h2>Change log</h2>")
	if !found {
		t.Fatalf("the fake CRM's page has no change log:\n%s", body)
	}
	return html.UnescapeString(log)
}

// revokeEveryGrantAfterwards has Sam, the admin, revoke every Grant of both
// Runtimes when the test ends, so no test leaves a Grant to the next.
func revokeEveryGrantAfterwards(t *testing.T) {
	t.Cleanup(func() {
		grants := signIn(t, "sam").Get(inboxURL + "/grants")
		for _, runtime := range []string{"alice-assistant", "bob-assistant"} {
			if form := grants.Form("kill-mcp-gate-" + runtime); form != nil {
				if done := form.Submit(); done.Status != http.StatusOK {
					t.Errorf("revoking every Grant of %s: %d\n%s", runtime, done.Status, done.Body)
				}
			}
		}
	})
}

// readState reads a file the seed wrote, through the seed's container.
func readState(t *testing.T, name string) string {
	t.Helper()
	archive := mustCompose(t, "cp", "seed:/state/"+name, "-")
	tr := tar.NewReader(strings.NewReader(archive))
	if _, err := tr.Next(); err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	content, err := io.ReadAll(tr)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// writeState replaces a file the seed wrote, as an operator editing it would.
func writeState(t *testing.T, name, content string) {
	t.Helper()
	local := filepath.Join(t.TempDir(), filepath.Base(name))
	if err := os.WriteFile(local, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	mustCompose(t, "cp", local, "seed:/state/"+name)
}
