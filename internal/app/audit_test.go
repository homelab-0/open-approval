package app_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

// eventsOfType returns the audit events of one type.
func eventsOfType(events []map[string]any, typ string) []map[string]any {
	var out []map[string]any
	for _, e := range events {
		if e["type"] == typ {
			out = append(out, e)
		}
	}
	return out
}

// withoutPolicyEvents drops the policy.* events every start records, for
// tests about the events that follow.
func withoutPolicyEvents(events []map[string]any) []map[string]any {
	var out []map[string]any
	for _, e := range events {
		if !strings.HasPrefix(e["type"].(string), "policy.") {
			out = append(out, e)
		}
	}
	return out
}

func TestAudit_OpeningARequestRecordsWhoAskedForWhom(t *testing.T) {
	oa := oatest.Start(t, household)
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))

	events := withoutPolicyEvents(oa.AuditEvents())
	created := eventsOfType(events, "approval_request.created")
	denied := eventsOfType(events, "authorization.denied")
	if len(created) != 1 || len(denied) != 1 || len(events) != 2 {
		t.Fatalf("events = %v", events)
	}
	e := created[0]
	want := map[string]any{
		"tenant": "household", "schema_version": float64(1), "seq": float64(2), // after policy.loaded
		"requester": "alice-assistant", "represented_user": "alice", "integration": "gateway",
		"approval_request_id": ref.Id.String(),
		"occurred_at":         oatest.Epoch.Format("2006-01-02T15:04:05Z"),
	}
	for k, v := range want {
		if e[k] != v {
			t.Errorf("created[%s] = %v, want %v", k, e[k], v)
		}
	}
	if _, ok := e["reviewer"]; ok {
		t.Error("no Reviewer acted, but the event names one")
	}
	if actor, _ := e["actor"].(map[string]any); actor["kind"] != "runtime" || actor["id"] != "alice-assistant" {
		t.Errorf("actor = %v", e["actor"])
	}
	scope, _ := e["scope"].(map[string]any)
	if scope["connection"] != "conn-household-crm" || scope["account"] != "acct-42" ||
		scope["action"] != "fakecrm.contacts.update" || scope["permission"] != "write" {
		t.Errorf("scope = %v", e["scope"])
	}
	if d, _ := e["digest"].(map[string]any); d["value"] != oatest.Hash("dana-phone") {
		t.Errorf("digest = %v", e["digest"])
	}

	d := denied[0]
	if d["code"] != "approval_pending" || d["reason"] != "Approval was requested." ||
		d["approval_request_id"] != ref.Id.String() || d["seq"] != float64(3) {
		t.Errorf("authorization.denied = %v", d)
	}
}

func TestAudit_ExpiringARequestIsRecorded(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	first := pendingRef(t, authorize(gw, "alice-assistant", "x", "k1"))
	oa.Clock.Advance(2 * time.Hour)
	second := pendingRef(t, authorize(gw, "alice-assistant", "x", "k2"))

	expired := eventsOfType(oa.AuditEvents(), "approval_request.expired")
	if len(expired) != 1 {
		t.Fatalf("expired events = %v", expired)
	}
	e := expired[0]
	actor, _ := e["actor"].(map[string]any)
	if e["approval_request_id"] != first.Id.String() || actor["kind"] != "system" ||
		e["requester"] != "alice-assistant" || e["represented_user"] != "alice" ||
		e["occurred_at"] != oatest.Epoch.Add(2*time.Hour).Format("2006-01-02T15:04:05Z") {
		t.Errorf("approval_request.expired = %v", e)
	}
	if second.Id == first.Id {
		t.Fatal("the expired request was returned again")
	}
}

func TestAudit_RefusalsAreRecordedButDedupeHitsAndBadTokensAreNot(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)

	gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("mallory-assistant", "x")}, "k1")
	unmatched := invocation("alice-assistant", "mail")
	unmatched["action"] = map[string]any{"id": "mail.send", "title": "Send mail"}
	authorize(gw, "alice-assistant", "", "k2") // opens a request
	gw.Post("/v1/authorizations", map[string]any{"invocation": unmatched}, "k3")
	gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "")}, "k4") // dedupe hit
	authorize(oa.Integration("oai_wrong"), "alice-assistant", "x", "k5")                                    // 401

	var got []string
	for _, e := range withoutPolicyEvents(oa.AuditEvents()) {
		got = append(got, fmt.Sprintf("%s %v", e["type"], e["code"]))
	}
	want := []string{
		"approval_request.refused unknown_runtime",
		"approval_request.created <nil>",
		"authorization.denied approval_pending",
		"authorization.denied no_matching_rule",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestAudit_NeverHoldsInputPreviewsOrTokens(t *testing.T) {
	oa := oatest.Start(t, household)
	authorize(oa.Integration(gatewayToken), "alice-assistant", "x", "k1")

	raw, _ := json.Marshal(oa.AuditEvents())
	for _, secret := range []string{"Dana", gatewayToken, oatest.Hash(gatewayToken), "alice-subject"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("the audit trail contains %q: %s", secret, raw)
		}
	}
}

func TestAudit_AFailedAppendRollsBackTheChange(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	body := map[string]any{"invocation": invocation("alice-assistant", "x")}

	if err := oa.AsDatabaseAdmin(`ALTER TABLE audit_events ADD CONSTRAINT refuse_created CHECK (type <> 'approval_request.created')`); err != nil {
		t.Fatal(err)
	}
	if res := gw.Post("/v1/approval-requests", body, "k1"); res.Status != http.StatusServiceUnavailable {
		t.Fatalf("with the append failing: %d %s", res.Status, res.Body)
	}
	if err := oa.AsDatabaseAdmin(`ALTER TABLE audit_events DROP CONSTRAINT refuse_created`); err != nil {
		t.Fatal(err)
	}
	// Had the request survived, this would find it (200) instead of opening one.
	if res := gw.Post("/v1/approval-requests", body, "k2"); res.Status != http.StatusCreated {
		t.Fatalf("after the failed append: %d %s", res.Status, res.Body)
	}
}

func TestAudit_AFailedChangeWritesNoEvent(t *testing.T) {
	oa := oatest.Start(t, household)
	if err := oa.AsDatabaseAdmin(`ALTER TABLE approval_requests ADD CONSTRAINT refuse_all CHECK (false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	res := oa.Integration(gatewayToken).Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "x")}, "k1")
	if res.Status != http.StatusServiceUnavailable {
		t.Fatalf("with the change failing: %d %s", res.Status, res.Body)
	}
	if events := withoutPolicyEvents(oa.AuditEvents()); len(events) != 0 {
		t.Fatalf("a failed change left events: %v", events)
	}
}

func TestAudit_TheServiceCannotRewriteTheTrail(t *testing.T) {
	oa := oatest.Start(t, household)
	authorize(oa.Integration(gatewayToken), "alice-assistant", "x", "k1")

	for _, sql := range []string{
		`UPDATE audit_events SET type = 'forged'`,
		`DELETE FROM audit_events`,
		`TRUNCATE audit_events`,
		// Powers an owner of the table would have.
		`DO $$ BEGIN GRANT UPDATE ON audit_events TO CURRENT_USER; UPDATE audit_events SET type = 'forged'; END $$`,
		`ALTER TABLE audit_events DISABLE TRIGGER USER`,
		`DROP TRIGGER audit_events_append_only_rows ON audit_events`,
		`DROP TABLE audit_events`,
		// The retention prune's switch gives the service nothing.
		`DO $$ BEGIN PERFORM set_config('open_approval.audit_retention', 'on', true); DELETE FROM audit_events; END $$`,
	} {
		if err := oa.AsService(sql); err == nil {
			t.Errorf("the service role ran %q", sql)
		}
	}
	// Even a database admin is stopped by the trigger unless they disable it.
	if err := oa.AsDatabaseAdmin(`DELETE FROM audit_events`); err == nil {
		t.Error("the trigger let a database admin delete events")
	}
	if n := len(oa.AuditEvents()); n != 3 { // the Policy load, then the Authorization's two
		t.Fatalf("%d events left, want 3", n)
	}
}

func TestAuditVerify_DetectsTampering(t *testing.T) {
	for name, tc := range map[string]struct {
		tamper string
		at     string // the first broken link verify must name
	}{
		"edited event":  {`UPDATE audit_events SET event = jsonb_set(event, '{code}', '"approval_denied"') WHERE seq = 3`, "seq 3"},
		"edited column": {`UPDATE audit_events SET type = 'approval_request.cancelled' WHERE seq = 3`, "seq 3"},
		"deleted event": {`DELETE FROM audit_events WHERE seq = 3`, "seq 3"},
		"forged hash":   {`UPDATE audit_events SET hash = sha256('forged') WHERE seq = 4`, "seq 4"},
		"relinked":      {`UPDATE audit_events SET prev_hash = sha256('forged') WHERE seq = 4`, "seq 4"},
	} {
		t.Run(name, func(t *testing.T) {
			oa := oatest.Start(t, household)
			gw := oa.Integration(gatewayToken)
			// seq 1 is policy.loaded.
			authorize(gw, "alice-assistant", "one", "k1") // seq 2, 3
			authorize(gw, "alice-assistant", "two", "k2") // seq 4, 5
			env := map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}

			if code, out, stderr := run(t, env, "audit", "verify"); code != 0 || !strings.Contains(out, "5 events") {
				t.Fatalf("before tampering: exit %d\n%s%s", code, out, stderr)
			}
			if err := oa.AsDatabaseAdmin(`ALTER TABLE audit_events DISABLE TRIGGER USER`); err != nil {
				t.Fatal(err)
			}
			if err := oa.AsDatabaseAdmin(tc.tamper); err != nil {
				t.Fatal(err)
			}
			code, out, stderr := run(t, env, "audit", "verify")
			if code != 1 || !strings.Contains(stderr, `tenant "household": chain broken at `+tc.at+":") {
				t.Fatalf("after tampering: exit %d\n%s%s", code, out, stderr)
			}
		})
	}
}

// An outside verifier must be able to check the chain from ADR-0004 alone:
// hash = SHA-256(prev_hash || JCS(event)), starting from 32 zero bytes.
func TestAudit_ChainFollowsThePublishedFormula(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	authorize(gw, "alice-assistant", "one", "k1")
	authorize(gw, "alice-assistant", "two", "k2")

	links := oa.AuditChain()
	if len(links) != 5 { // the Policy load, then two per Authorization
		t.Fatalf("%d events, want 5", len(links))
	}
	prev := make([]byte, 32)
	for _, l := range links {
		if !bytes.Equal(l.PrevHash, prev) {
			t.Fatalf("seq %d: prev_hash %x, want %x", l.Seq, l.PrevHash, prev)
		}
		canonical, err := jcs.Transform(l.Event)
		if err != nil {
			t.Fatal(err)
		}
		want := sha256.Sum256(append(append([]byte{}, prev...), canonical...))
		if !bytes.Equal(l.Hash, want[:]) {
			t.Fatalf("seq %d: hash %x, want SHA-256(prev_hash || JCS(event)) = %x", l.Seq, l.Hash, want)
		}
		prev = l.Hash
	}
}

func TestAudit_ConcurrentAppendsKeepOneValidChain(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithPolicyFile("neighbours.yaml", neighbours))
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime, token := "alice-assistant", gatewayToken
			switch i % 3 {
			case 1:
				runtime = "bob-assistant"
			case 2:
				runtime, token = "carol-assistant", otherToken
			}
			authorize(oa.Integration(token), runtime, fmt.Sprint(i), fmt.Sprint("k", i))
		}()
	}
	wg.Wait()

	events := oa.AuditEvents()
	if len(events) != 42 { // a Policy load per Tenant, then a created and a denied event per authorization
		t.Fatalf("%d events, want 42: concurrent appends were lost", len(events))
	}
	seqs := map[string][]float64{}
	for _, e := range events {
		seqs[e["tenant"].(string)] = append(seqs[e["tenant"].(string)], e["seq"].(float64))
	}
	for tenant, s := range seqs {
		for i, seq := range s {
			if seq != float64(i+1) {
				t.Fatalf("tenant %s: seqs %v are not 1..n", tenant, s)
			}
		}
	}
	if code, out, stderr := run(t, map[string]string{"OA_DATABASE_URL": oa.DatabaseURL}, "audit", "verify"); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, stderr)
	}
}

func TestStart_WarnsWhenTheServiceCouldRewriteTheTrail(t *testing.T) {
	const warning = "set OA_MIGRATION_DATABASE_URL"
	if logs := oatest.Start(t, household).Logs(); strings.Contains(logs, warning) {
		t.Errorf("warned with separate owner and service roles:\n%s", logs)
	}
	single := oatest.Start(t, household, oatest.WithDatabase(pgtest.NewEmptyDatabase(t)))
	if logs := single.Logs(); !strings.Contains(logs, warning) {
		t.Errorf("no warning when the service owns the trail:\n%s", logs)
	}
}

// Postgres cannot store U+0000, so it is refused as invalid input rather than
// failing the audit append (or the request insert) with a 503.
func TestAPI_RejectsNULInStrings(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	for i, runtime := range []string{"alice-assistant", "mallory-assistant"} {
		inv := invocation(runtime, "x")
		inv["resource"] = "contacts/\x00"
		for j, path := range []string{"/v1/authorizations", "/v1/approval-requests"} {
			res := gw.Post(path, map[string]any{"invocation": inv}, fmt.Sprint("k", i, j))
			if p := res.Problem(t); res.Status != http.StatusUnprocessableEntity || p.Code != "invalid_request" {
				t.Errorf("%s as %s: %d %s", path, runtime, res.Status, res.Body)
			}
		}
	}
	if events := withoutPolicyEvents(oa.AuditEvents()); len(events) != 0 {
		t.Fatalf("events = %v", events)
	}
}

func TestStart_WarnsWhenTheServiceOwnsTheSchema(t *testing.T) {
	oa := oatest.Start(t, household)
	if err := oa.AsDatabaseAdmin("ALTER SCHEMA public OWNER TO " + pgtest.ServiceRole); err != nil {
		t.Fatal(err)
	}
	again := oatest.Start(t, household, oatest.WithIssuer(oa.Issuer), oatest.WithDatabase(oa.DatabaseURL),
		oatest.WithEnv("OA_MIGRATION_DATABASE_URL", pgtest.OwnerURL(t, oa.DatabaseURL)))
	if logs := again.Logs(); !strings.Contains(logs, "set OA_MIGRATION_DATABASE_URL") {
		t.Errorf("no warning when the service could drop the schema:\n%s", logs)
	}
}
