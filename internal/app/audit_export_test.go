package app_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// stdoutEvents parses the audit lines a service wrote to stdout.
func stdoutEvents(t *testing.T, out string) []map[string]any {
	t.Helper()
	var events []map[string]any
	for line := range strings.Lines(out) {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("stdout line %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

func TestAuditStdout_CopiesEachEventOnceAsATaggedJSONLine(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_AUDIT_STDOUT", "true"))
	// A second replica on the same database also copies the trail.
	replica := oatest.Start(t, household, oatest.WithIssuer(oa.Issuer), oatest.WithDatabase(oa.DatabaseURL), oatest.WithEnv("OA_AUDIT_STDOUT", "true"))
	gw := oa.Integration(gatewayToken)
	authorize(gw, "alice-assistant", "one", "k1")
	authorize(replica.Integration(gatewayToken), "bob-assistant", "two", "k2")

	stored := oa.AuditEvents()
	waitFor(t, func() bool { return len(stdoutEvents(t, oa.Stdout()+replica.Stdout())) >= len(stored) })
	copied := stdoutEvents(t, oa.Stdout()+replica.Stdout())
	if len(copied) != len(stored) {
		t.Fatalf("%d lines for %d events", len(copied), len(stored))
	}
	seen := map[string]bool{}
	for _, ev := range copied {
		if ev["audit"] != true {
			t.Errorf("an untagged line: %v", ev)
		}
		delete(ev, "audit")
		seen[ev["id"].(string)] = true
		found := false
		for _, s := range stored {
			if s["id"] == ev["id"] {
				found = reflect.DeepEqual(s, ev)
			}
		}
		if !found {
			t.Errorf("a line that isn't its stored event: %v", ev)
		}
	}
	if len(seen) != len(stored) {
		t.Errorf("%d distinct events copied of %d", len(seen), len(stored))
	}
}

func TestAuditStdout_IsOffByDefault(t *testing.T) {
	oa := oatest.Start(t, household)
	authorize(oa.Integration(gatewayToken), "alice-assistant", "one", "k1")
	if out := oa.Stdout(); out != "" {
		t.Errorf("stdout: %q", out)
	}
}

// anchoring logs each chain head often, so a test sees an anchor soon.
func anchoring() oatest.Option { return oatest.WithEnv("OA_AUDIT_ANCHOR_INTERVAL", "50ms") }

// anchorsFor are the anchor lines the service logged for the Tenant.
func anchorsFor(t *testing.T, logs, tenant string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(logs) {
		var l map[string]any
		if json.Unmarshal([]byte(line), &l) == nil && l["msg"] == "audit anchor" && l["tenant"] == tenant {
			out = append(out, l)
		}
	}
	return out
}

func TestAuditAnchors_TheChainHeadIsLoggedEveryInterval(t *testing.T) {
	oa := oatest.Start(t, household, anchoring())
	authorize(oa.Integration(gatewayToken), "alice-assistant", "one", "k1")
	chain := oa.AuditChain()
	head := chain[len(chain)-1]

	waitFor(t, func() bool {
		for _, a := range anchorsFor(t, oa.Logs(), "household") {
			if a["seq"] == float64(head.Seq) && a["hash"] == hex.EncodeToString(head.Hash) {
				return true
			}
		}
		return false
	})
}

func TestAuditVerify_ChecksTheChainAgainstItsAnchors(t *testing.T) {
	oa := oatest.Start(t, household, anchoring())
	gw := oa.Integration(gatewayToken)
	authorize(gw, "alice-assistant", "one", "k1")
	authorize(gw, "alice-assistant", "two", "k2")
	chain := oa.AuditChain()
	head := chain[len(chain)-1]
	waitFor(t, func() bool {
		as := anchorsFor(t, oa.Logs(), "household")
		return len(as) > 0 && as[len(as)-1]["seq"] == float64(head.Seq)
	})
	logFile := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(logFile, []byte(oa.Logs()), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}

	if code, out, stderr := run(t, env, "audit", "verify", "--anchors", logFile); code != 0 || !strings.Contains(out, "anchors") {
		t.Fatalf("with its anchors: exit %d\n%s%s", code, out, stderr)
	}
	if code, out, stderr := runWithStdin(t, env, oa.Logs(), "audit", "verify", "--anchors", "-"); code != 0 {
		t.Fatalf("with its anchors on stdin: exit %d\n%s%s", code, out, stderr)
	}
	// An anchor the chain doesn't match.
	forged := strings.ReplaceAll(oa.Logs(), hex.EncodeToString(head.Hash), strings.Repeat("ab", 32))
	if code, _, stderr := runWithStdin(t, env, forged, "audit", "verify", "--anchors", "-"); code != 1 || !strings.Contains(stderr, fmt.Sprintf("seq %d", head.Seq)) {
		t.Errorf("with a forged anchor: exit %d\n%s", code, stderr)
	}

	// Deleting the newest events leaves a valid chain, but not its anchor.
	if err := oa.AsDatabaseAdmin(`ALTER TABLE audit_events DISABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if err := oa.AsDatabaseAdmin(`DELETE FROM audit_events WHERE seq > $1`, head.Seq-2); err != nil {
		t.Fatal(err)
	}
	if code, out, stderr := run(t, env, "audit", "verify"); code != 0 {
		t.Fatalf("the shortened chain alone: exit %d\n%s%s", code, out, stderr)
	}
	code, _, stderr := run(t, env, "audit", "verify", "--anchors", logFile)
	if code != 1 || !strings.Contains(stderr, `tenant "household"`) || !strings.Contains(stderr, fmt.Sprintf("seq %d", head.Seq)) {
		t.Errorf("the shortened chain against its anchors: exit %d\n%s", code, stderr)
	}

	// Deleting the whole Tenant's chain leaves nothing to verify, but not
	// its anchors.
	if err := oa.AsDatabaseAdmin(`DELETE FROM audit_events WHERE tenant = 'household'`); err != nil {
		t.Fatal(err)
	}
	if code, out, stderr := run(t, env, "audit", "verify"); code != 0 {
		t.Fatalf("without the Tenant, alone: exit %d\n%s%s", code, out, stderr)
	}
	code, _, stderr = run(t, env, "audit", "verify", "--anchors", logFile)
	if code != 1 || !strings.Contains(stderr, `tenant "household"`) || !strings.Contains(stderr, "chain is gone") {
		t.Errorf("without the Tenant, against its anchors: exit %d\n%s", code, stderr)
	}
}

func TestAuditAnchors_AreLoggedWhateverTheLogLevel(t *testing.T) {
	oa := oatest.Start(t, household, anchoring(), oatest.WithEnv("OA_LOG_LEVEL", "error"))
	authorize(oa.Integration(gatewayToken), "alice-assistant", "one", "k1")
	chain := oa.AuditChain()
	waitFor(t, func() bool {
		as := anchorsFor(t, oa.Logs(), "household")
		return len(as) > 0 && as[len(as)-1]["seq"] == float64(chain[len(chain)-1].Seq)
	})
	if strings.Contains(oa.Logs(), `"policy loaded"`) {
		t.Error("an info line other than an anchor was logged at level error")
	}
}

func TestAuditStdout_ATenantWithNothingNewHoldsUpNoOther(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_AUDIT_STDOUT", "true"))
	// The _deployment chain sorts first; once it is copied it has nothing new.
	oa.Browser(t).SignIn("stranger-subject")
	waitFor(t, func() bool { return len(stdoutEvents(t, oa.Stdout())) == len(oa.AuditEvents()) })
	authorize(oa.Integration(gatewayToken), "alice-assistant", "later", "k1")
	waitFor(t, func() bool { return len(stdoutEvents(t, oa.Stdout())) == len(oa.AuditEvents()) })
}

func TestAuditVerify_RefusesAnchorsItCannotUse(t *testing.T) {
	oa := oatest.Start(t, household, anchoring())
	authorize(oa.Integration(gatewayToken), "alice-assistant", "one", "k1")
	chain := oa.AuditChain()
	head := chain[len(chain)-1]
	waitFor(t, func() bool {
		as := anchorsFor(t, oa.Logs(), "household")
		return len(as) > 0 && as[len(as)-1]["seq"] == float64(head.Seq)
	})
	env := map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}
	anchor := func(seq any, hash string) string {
		return fmt.Sprintf(`{"msg":"audit anchor","tenant":"household","seq":%v,"hash":%q}`+"\n", seq, hash)
	}
	good := hex.EncodeToString(head.Hash)
	for name, c := range map[string]struct{ logs, want string }{
		"no anchors at all":          {"", "no audit anchor"},
		"an anchor with a bad seq":   {anchor(`"1"`, good), "malformed anchor"},
		"anchors that disagree":      {anchor(head.Seq, good) + anchor(head.Seq, strings.Repeat("ab", 32)), "disagree"},
		"only lines of another kind": {`{"msg":"policy loaded"}` + "\n", "no audit anchor"},
	} {
		if code, _, stderr := runWithStdin(t, env, c.logs, "audit", "verify", "--anchors", "-"); code != 1 || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: exit %d\n%s", name, code, stderr)
		}
	}
	// The same anchor logged twice, by two replicas, is one anchor.
	if code, out, stderr := runWithStdin(t, env, anchor(head.Seq, good)+anchor(head.Seq, good), "audit", "verify", "--anchors", "-"); code != 0 {
		t.Errorf("a repeated anchor: exit %d\n%s%s", code, out, stderr)
	}
}
