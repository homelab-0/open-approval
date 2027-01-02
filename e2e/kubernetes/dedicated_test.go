//go:build dedicated

package acceptance

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func fixture(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "python3", append([]string{"dedicated.py"}, args...)...)
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	check(t, err)
	return strings.TrimSpace(string(data))
}

func probeCmd(t *testing.T, pod, mode, id string, ip ...string) *exec.Cmd {
	return exec.CommandContext(t.Context(), "kubectl", append([]string{"-n", "agents", "exec", pod, "--", "/probe", mode, id}, ip...)...)
}

func probe(t *testing.T, pod, mode, id string, ip ...string) string {
	t.Helper()
	cmd := probeCmd(t, pod, mode, id, ip...)
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s probe failed in %s", mode, pod)
	}
	return strings.TrimSpace(string(data))
}

func assignment(t *testing.T, b browser, op string, form url.Values) string {
	t.Helper()
	page := b.request(inbox+"/agents", nil, 200)
	pattern := regexp.MustCompile(`(?s)<form id="` + op + `-tools-alice-personal".*?</form>`)
	controls := pattern.FindString(page)
	if controls == "" || !strings.Contains(page, "spiffe://example.org/ns/agents/sa/research") ||
		!strings.Contains(page, "fakecrm.contacts.read") {
		t.Fatalf("missing assignment or %s form", op)
	}
	for _, m := range regexp.MustCompile(`type="hidden" name="([a-z]+)" value="([^"]+)"`).FindAllStringSubmatch(controls, -1) {
		form.Set(m[1], m[2])
	}
	return b.request(inbox+"/agents/tools/alice-personal/"+op, form, 200)
}

func waitHealthy(t *testing.T, ip ...string) {
	t.Helper()
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		if data, err := probeCmd(t, "research", "health", "", ip...).Output(); err == nil && string(data) == "healthy\n" {
			return
		}
	}
	t.Fatal("no authenticated Gate to service health response")
}

// Use the same metrics listener throughout. A failed port forward or a
// different error does not demonstrate withdrawal of workload authority.
func readiness(t *testing.T, metrics string, want int) {
	t.Helper()
	response, err := client.Get("http://" + metrics + "/readyz/workload")
	check(t, err)
	defer response.Body.Close()
	if response.StatusCode != want {
		t.Fatalf("workload readiness was %d, expected %d", response.StatusCode, want)
	}
}

func TestDedicated(t *testing.T) {
	fixture(t, "install")
	setupBrowser(t)
	sam := login(t, inbox, "sam")
	alice := login(t, inbox, "alice")
	counts := observe(t)
	if counts != (effects{}) {
		t.Fatal("expected unused fixture")
	}
	var report strings.Builder
	step := func(name string, want effects) {
		t.Helper()
		counts = counts.expect(t, "dedicated-"+name, want)
		fmt.Fprintf(&report, "%s requests=%d consumed=%d calls=%d\n", name, want.requests, want.consumed, want.calls)
	}
	fmt.Fprintln(&report, "PASS node attestation, image selector and pod UID")
	fixture(t, "network")
	step("network-isolation", effects{})
	proposal := assignment(t, sam, "propose", url.Values{"action": {"fakecrm.contacts.read"}, "ceiling": {"read"}, "days": {"30"}})
	ref := regexp.MustCompile(`id="reference-tools-alice-personal">([a-f0-9-]{36})<`).FindStringSubmatch(proposal)
	if len(ref) != 2 {
		t.Fatal("missing proposal")
	}
	ip := fixture(t, "bind", ref[1])
	waitHealthy(t, ip)
	metrics := forward(t, "deployment/oa-approval-protected-gate", "9090")
	readiness(t, metrics, 503)
	if probe(t, "research", "call", uuid.NewString(), ip) != "refused" {
		t.Fatal("request admitted before consent")
	}

	step("before-consent", effects{})
	active := assignment(t, alice, "accept", url.Values{})
	if !strings.Contains(active, `id="active-tools-alice-personal">`+ref[1]+"<") {
		t.Fatal("consent does not match proposal")
	}
	fixture(t, "ready")
	cluster(t, "running")
	waitHealthy(t)
	readiness(t, metrics, 200)
	step("alice-accepted", effects{})

	// Reuse the same logical operation across callers, including while there
	// is a pending request or an active Grant to disclose or spend.
	deny := func(stage, id string) {
		t.Helper()
		for _, c := range []struct{ label, pod, mode, want string }{
			{"wrong-valid", "other", "wrong", "tls-denied"},
			{"unregistered", "unregistered", "unregistered", "tls-denied"},
			{"copied-credential", "unregistered", "copied", "tls-denied"},
			{"registration-reuse", "reuse", "unregistered", "tls-denied"},
			{"mixed-credential", "research", "mixed", "refused"},
			{"fallback", "research", "fallback", "refused"},
			{"builtin", "research", "builtin", "refused"},
		} {
			if probe(t, c.pod, c.mode, id) != c.want {
				t.Fatalf("%s: expected explicit refusal", c.label)
			}
			step(stage+"-"+c.label, effects{})
		}
	}
	request, execution := uuid.NewString(), uuid.NewString()
	deny("empty", request)
	path := probe(t, "research", "call", request)
	if path == "" || requestPath.FindString(path) != path {
		t.Fatal("expected pending request")
	}
	step("request", effects{requests: 1})
	page := identity(t, sam, path, "alice-personal", "alice")
	verifyAssignment(t, page, "agents/sa/research", "Standing")
	if strings.Contains(page, `id="gateway-id"`) || strings.Contains(page, `id="session-ref"`) {
		t.Fatal("dedicated call displayed shared or interactive evidence")
	}
	first := expiry(t)
	deny("pending", request)
	if probe(t, "research", "pool", "") != "renewed-twice" || expiry(t) <= first {
		t.Fatal("missing pooled certificate renewals during review")
	}
	step("pooled-two-renewals", effects{})
	if probe(t, "research", "call", request) != path {
		t.Fatal("pending request changed across renewal")
	}
	step("renewed-during-review", effects{})
	sam.decide(path, "approve", 200)
	grant(t, sam, path, "active")
	step("sam-approved", effects{})
	deny("active", execution)

	// Let the original peer expire while SPIRE is healthy. Verify the exact
	// connection is refused and a freshly authenticated caller still works.
	old := hold(t, execution, func() {})
	if expiry(t) <= old {
		t.Fatal("original client did not rotate")
	}
	waitHealthy(t)
	step("expired-same-connection", effects{})

	// Repeat with the actual issuing server offline, preserving its volume.
	old = hold(t, execution, func() {
		fixture(t, "down")
		if probe(t, "research", "call", request) != "observed" {
			t.Fatal("valid cached credentials unavailable")
		}
		step("outage-still-valid", effects{})
	})
	fixture(t, "expired")
	readiness(t, metrics, 503)
	step("outage-expired", effects{})
	fixture(t, "up")
	fixture(t, "ready")
	waitHealthy(t)
	if expiry(t) <= old {
		t.Fatal("old certificate after recovery")
	}
	grant(t, sam, path, "active")
	step("recovered", effects{})
	if probe(t, "research", "call", execution) != "executed" {
		t.Fatal("expected the synthetic read")
	}
	step("execute", effects{consumed: 1, calls: 1})
	grant(t, sam, path, "consumed")
	if probe(t, "research", "call", execution) != "refused" {
		t.Fatal("duplicate returned data")
	}
	step("duplicate", effects{})
	cluster(t, "read-audit", path)
	fixture(t, "audit", path, ref[1])
	assignment(t, alice, "revoke", url.Values{})
	readiness(t, metrics, 503)
	waitHealthy(t, ip)
	if probe(t, "research", "call", uuid.NewString(), ip) != "refused" {
		t.Fatal("request admitted after revocation")
	}
	fixture(t, "revoked", ref[1])
	step("revoked", effects{})
	if counts != (effects{requests: 1, consumed: 1, calls: 1}) {
		t.Fatal("unexpected totals")
	}
	fmt.Fprintf(&report, "PASS dedicated SPIRE %s requests=1 consumed=1 calls=1\n", os.Getenv("OA_SPIRE_VERSION"))
	check(t, os.WriteFile(filepath.Join(os.Getenv("WORK"), "dedicated-passed"), []byte(report.String()), 0600))
}

func expiry(t *testing.T) int64 {
	t.Helper()
	n, err := strconv.ParseInt(probe(t, "research", "expiry", ""), 10, 64)
	check(t, err)
	return n
}

func hold(t *testing.T, id string, during func()) int64 {
	t.Helper()
	cmd := probeCmd(t, "research", "hold", id)
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdoutPipe()
	check(t, err)
	check(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	scan := bufio.NewScanner(pipe)
	if !scan.Scan() {
		t.Fatal("missing authenticated connection")
	}
	var end int64
	_, err = fmt.Sscanf(scan.Text(), "held %d", &end)
	check(t, err)
	during()
	if !scan.Scan() || scan.Text() != "refused" || scan.Scan() {
		t.Fatal("expected an explicit refusal over the original connection")
	}
	check(t, scan.Err())
	check(t, cmd.Wait())
	return end
}
