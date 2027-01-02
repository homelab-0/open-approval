package acceptance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Snapshots cover the entire isolated installation. Keep these steps serial
// so an unexpected call under a different Runtime is counted too.
type effects struct {
	requests, consumed, calls                                    int
	decisions, issued, policy, grant, claims, writes, credential int
}

func observe(t *testing.T) effects {
	t.Helper()
	// JSON null must never be interpreted as evidence of zero activity.
	var counts []*int
	check(t, json.Unmarshal([]byte(cluster(t, "effects")), &counts))
	width := 3
	if os.Getenv("OA_SUITE") == "activation" {
		width = 10
	}
	if len(counts) != width {
		t.Fatal("incomplete effect counts")
	}
	for _, n := range counts {
		if n == nil || *n < 0 {
			t.Fatal("invalid effect count")
		}
	}
	result := effects{requests: *counts[0], consumed: *counts[1], calls: *counts[2]}
	if width == 10 {
		result.decisions, result.issued, result.policy = *counts[3], *counts[4], *counts[5]
		result.grant, result.claims, result.writes = *counts[6], *counts[7], *counts[8]
		result.credential = *counts[9]
	}
	return result
}

func (before effects) expect(t *testing.T, step string, want effects) effects {
	t.Helper()
	after := observe(t)
	got := effects{
		requests: after.requests - before.requests, consumed: after.consumed - before.consumed, calls: after.calls - before.calls,
		decisions: after.decisions - before.decisions, issued: after.issued - before.issued, policy: after.policy - before.policy,
		grant: after.grant - before.grant, claims: after.claims - before.claims, writes: after.writes - before.writes,
		credential: after.credential - before.credential,
	}
	if got != want {
		t.Fatalf("%s: got %+v, want %+v", step, got, want)
	}
	// Persist measured deltas only. Logs and provider responses never enter the report.
	f, err := os.OpenFile(filepath.Join(os.Getenv("WORK"), "effects.jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	check(t, err)
	row := []any{step, got.requests, got.consumed, got.calls}
	if os.Getenv("OA_SUITE") == "activation" {
		row = append(row, got.decisions, got.issued, got.policy, got.grant, got.claims, got.writes, got.credential)
	}
	err = json.NewEncoder(f).Encode(row)
	check(t, f.Close())
	check(t, err)
	t.Logf("%s %+v", step, got)
	return after
}

// This exercises the credential route. The mismatched connection must be
// refused by the Connector even while a matching Grant exists.
func checkCredentialRead(t *testing.T, alice, bob, sam browser) {
	t.Helper()
	const result = "synthetic-contact-42"
	refuse := func(before effects, step string) effects {
		t.Helper()
		body := bob.call("read", "42", 403)
		if requestPath.MatchString(body) || strings.Contains(body, result) {
			t.Fatal("refusal disclosed a request or provider result")
		}
		return before.expect(t, step, effects{})
	}
	counts := refuse(observe(t), "v1-read-before-request")
	path := pending(t, alice.call("read", "42", 500))
	identity(t, sam, path, "alice-personal", "alice")
	counts = counts.expect(t, "v1-read-admission", effects{requests: 1})
	counts = refuse(counts, "v1-read-while-pending")
	if pending(t, alice.call("read", "42", 500)) != path {
		t.Fatal("identical read lost its pending request")
	}
	counts = counts.expect(t, "v1-read-wait", effects{})
	sam.decide(path, "approve", 200)
	grant(t, sam, path, "active")
	counts = counts.expect(t, "v1-read-decision", effects{})
	counts = refuse(counts, "v1-read-with-grant")
	grant(t, sam, path, "active")
	if !strings.Contains(alice.call("read", "42", 200), result) {
		t.Fatal("expected the authorized synthetic result")
	}
	counts.expect(t, "v1-read-execution", effects{consumed: 1, calls: 1})
	grant(t, sam, path, "consumed")
	cluster(t, "read-audit", path)
}
