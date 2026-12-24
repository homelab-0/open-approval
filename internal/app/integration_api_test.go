package app_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

const (
	gatewayToken = "oai_test-gateway-token-0123456789abcdef"
	otherToken   = "oai_test-other-integration-token-987654"
)

// household is the walking skeleton's Tenant: two Persons with one Runtime
// each, a third with none, a disabled Runtime, and one rule that lets each
// Person approve their own Runtime's fake-CRM calls. Alice is the admin.
var household = fmt.Sprintf(`
tenant: household
people:
  alice:
    subject: alice-subject
  bob:
    subject: bob-subject
  sam:
    subject: sam-subject
admins: [alice]
integrations:
  gateway:
    token_sha256: [%q]
runtime_revision: 1
runtimes:
  gateway:
    alice-assistant:
      person: alice
      type: personal
      credential_ids: [%q]
    bob-assistant:
      person: bob
      type: personal
      credential_ids: [%q]
    retired-assistant:
      person: bob
      type: personal
      credential_ids: [%q]
      enabled: false
rules:
  - match:
      action: "fakecrm.*"
    requirements:
      - [represented_user]
`, oatest.Hash(gatewayToken), oatest.Hash("alice-assistant"), oatest.Hash("bob-assistant"), oatest.Hash("retired-assistant"))

// neighbours is a second Tenant with its own Integration.
var neighbours = fmt.Sprintf(`
tenant: neighbours
people:
  carol:
    subject: carol-subject
integrations:
  other-gateway:
    token_sha256: [%q]
runtime_revision: 1
runtimes:
  other-gateway:
    carol-assistant:
      person: carol
      type: personal
      credential_ids: [%q]
rules:
  - match:
      action: "fakecrm.*"
    requirements:
      - [represented_user]
`, oatest.Hash(otherToken), oatest.Hash("carol-assistant"))

func TestIntegrationAPI_RejectsMissingOrWrongToken(t *testing.T) {
	oa := oatest.Start(t, household)

	for name, token := range map[string]string{
		"missing": "",
		"wrong":   "oai_not-a-registered-token",
	} {
		t.Run(name, func(t *testing.T) {
			res := oa.Integration(token).Get("/v1/approval-requests/0195f6a0-0000-7000-8000-000000000000")
			if res.Status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401: %s", res.Status, res.Body)
			}
			if p := res.Problem(t); p.Code != "unauthorized" {
				t.Fatalf("code = %q, want unauthorized", p.Code)
			}
		})
	}
	if strings.Contains(oa.Logs(), "oai_not-a-registered-token") {
		t.Fatal("a presented token was written to the logs")
	}
}

// invocation builds an Invocation body for the fake CRM's update action.
// seed varies the digest, as a change of payload would.
func invocation(runtime, seed string) map[string]any {
	return map[string]any{
		"digest":     map[string]any{"version": 1, "value": oatest.Hash(seed)},
		"runtime_id": runtime, "credential_id": oatest.Hash(runtime),
		"connection": map[string]any{
			"id": "conn-household-crm", "label": "Household CRM",
			"account": map[string]any{"id": "acct-42", "verified": true},
		},
		"action": map[string]any{
			"id": "fakecrm.contacts.update", "title": "Update a contact",
			"declared_permission": "write",
		},
		"preview": []map[string]any{{"label": "Contact", "value": "Dana"}},
	}
}

func authorize(c *oatest.Client, runtime, seed, key string) *oatest.Response {
	return c.Post("/v1/authorizations", map[string]any{"invocation": invocation(runtime, seed)}, key)
}

func TestAuthorize_WithoutGrant_OpensApprovalRequest(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)

	res := authorize(gw, "alice-assistant", "dana-phone", "key-1")
	if res.Status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", res.Status, res.Body)
	}
	p := res.Problem(t)
	if p.Code != "approval_pending" {
		t.Fatalf("code = %q, want approval_pending", p.Code)
	}
	if p.Type != "urn:open-approval:problem:approval_pending" || p.Status != 403 {
		t.Fatalf("problem type/status = %q/%d", p.Type, p.Status)
	}
	ref := p.ApprovalRequest
	if ref == nil {
		t.Fatal("approval_request extension missing")
	}
	wantExpiry := oatest.Epoch.Add(time.Hour)
	if ref.State != "pending" || !ref.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("approval_request = %+v, want pending until %s", ref, wantExpiry)
	}
	if want := oatest.PublicURL + "/requests/" + ref.Id.String(); ref.Url != want {
		t.Fatalf("url = %q, want %q", ref.Url, want)
	}

	status := gw.Get("/v1/approval-requests/" + ref.Id.String())
	if status.Status != http.StatusOK {
		t.Fatalf("status call = %d: %s", status.Status, status.Body)
	}
	var got gen.ApprovalRequest
	status.JSON(t, &got)
	if got.Id != ref.Id || got.State != "pending" || got.UnmetRequirements != 1 || !got.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("approval request = %+v", got)
	}
}

func pendingRef(t *testing.T, res *oatest.Response) *gen.ApprovalRequestRef {
	t.Helper()
	p := res.Problem(t)
	if res.Status != http.StatusForbidden || p.Code != "approval_pending" || p.ApprovalRequest == nil {
		t.Fatalf("want 403 approval_pending with a request, got %d %q: %s", res.Status, p.Code, res.Body)
	}
	return p.ApprovalRequest
}

func TestApprovalRequests_AreVisibleOnlyToTheirIntegration(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithPolicyFile("neighbours.yaml", neighbours))
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "dana-phone", "k1"))

	if res := oa.Integration(otherToken).Get("/v1/approval-requests/" + ref.Id.String()); res.Status != http.StatusNotFound || res.Problem(t).Code != "not_found" {
		t.Fatalf("another Integration got %d: %s", res.Status, res.Body)
	}
	if res := oa.Integration(gatewayToken).Get("/v1/approval-requests/0195f6a0-0000-7000-8000-000000000000"); res.Status != http.StatusNotFound {
		t.Fatalf("unknown id got %d: %s", res.Status, res.Body)
	}
	// The other Tenant's Integration cannot act as this Tenant's Runtime.
	if res := authorize(oa.Integration(otherToken), "alice-assistant", "dana-phone", "k1"); res.Problem(t).Code != "unknown_runtime" {
		t.Fatalf("cross-Tenant runtime got %d: %s", res.Status, res.Body)
	}
}

func TestAuthorize_RefusesUnknownDisabledAndUnmatched(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)

	unmatched := invocation("alice-assistant", "mail")
	unmatched["action"] = map[string]any{"id": "mail.send", "title": "Send mail", "declared_permission": "write"}

	for name, tc := range map[string]struct {
		body map[string]any
		code string
	}{
		"unknown runtime":  {invocation("mallory-assistant", "x"), "unknown_runtime"},
		"disabled runtime": {invocation("retired-assistant", "x"), "runtime_disabled"},
		"no matching rule": {unmatched, "no_matching_rule"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{"/v1/authorizations", "/v1/approval-requests"} {
				res := gw.Post(path, map[string]any{"invocation": tc.body}, "key-"+name+path)
				if res.Status != http.StatusForbidden || string(res.Problem(t).Code) != tc.code {
					t.Fatalf("%s: got %d: %s", path, res.Status, res.Body)
				}
			}
		})
	}
}

func TestIntegrationAPI_ValidatesAgainstTheContract(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)

	withField := func(mutate func(inv map[string]any)) map[string]any {
		inv := invocation("alice-assistant", "x")
		mutate(inv)
		return map[string]any{"invocation": inv}
	}
	tooMany := make([]map[string]any, 21)
	for i := range tooMany {
		tooMany[i] = map[string]any{"label": "f", "value": "v"}
	}
	for name, body := range map[string]any{
		"unknown field":          withField(func(inv map[string]any) { inv["effective_permission"] = "read" }),
		"malformed digest":       withField(func(inv map[string]any) { inv["digest"] = map[string]any{"version": 1, "value": "abc"} }),
		"unknown digest version": withField(func(inv map[string]any) { inv["digest"] = map[string]any{"version": 2, "value": oatest.Hash("x")} }),
		"overlong permission": withField(func(inv map[string]any) {
			inv["action"].(map[string]any)["declared_permission"] = strings.Repeat("w", 33)
		}),
		"unknown suggested shape": map[string]any{"invocation": invocation("alice-assistant", "x"), "suggested_shape": "forever"},
		"too many previews":       withField(func(inv map[string]any) { inv["preview"] = tooMany }),
		"long preview value": withField(func(inv map[string]any) {
			inv["preview"] = []map[string]any{{"label": "f", "value": strings.Repeat("v", 201)}}
		}),
		"missing invocation": map[string]any{},
		"not json":           "{",
	} {
		t.Run(name, func(t *testing.T) {
			res := gw.Post("/v1/authorizations", body, "key-"+name)
			if res.Status != http.StatusUnprocessableEntity || res.Problem(t).Code != "invalid_request" {
				t.Fatalf("got %d: %s", res.Status, res.Body)
			}
		})
	}
	t.Run("wait out of range", func(t *testing.T) {
		res := gw.Get("/v1/approval-requests/0195f6a0-0000-7000-8000-000000000000?wait=51")
		if res.Status != http.StatusUnprocessableEntity {
			t.Fatalf("got %d: %s", res.Status, res.Body)
		}
	})
	t.Run("missing Idempotency-Key", func(t *testing.T) {
		res := authorize(gw, "alice-assistant", "x", "")
		if res.Status != http.StatusBadRequest || res.Problem(t).Code != "invalid_request" {
			t.Fatalf("got %d: %s", res.Status, res.Body)
		}
	})
}

// Acceptance: the same call under a new Idempotency-Key joins its pending
// Approval Request rather than opening another.
func TestAcceptance_TheSameCallUnderANewKeyJoinsItsPendingRequest(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)

	created := gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "lease")}, "k1")
	if created.Status != http.StatusCreated {
		t.Fatalf("create = %d: %s", created.Status, created.Body)
	}
	var first gen.ApprovalRequest
	created.JSON(t, &first)

	again := gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "lease")}, "k2")
	var second gen.ApprovalRequest
	again.JSON(t, &second)
	if again.Status != http.StatusOK || second.Id != first.Id {
		t.Fatalf("re-ask = %d %s, want 200 with request %s", again.Status, second.Id, first.Id)
	}
	if ref := pendingRef(t, authorize(gw, "alice-assistant", "lease", "k3")); ref.Id != first.Id {
		t.Fatalf("authorize opened %s, want the pending %s", ref.Id, first.Id)
	}
	// The same call from another Runtime is its own request.
	if ref := pendingRef(t, authorize(gw, "bob-assistant", "lease", "k4")); ref.Id == first.Id {
		t.Fatal("bob's Runtime reused alice's Approval Request")
	}
	// A different payload is a different request.
	if ref := pendingRef(t, authorize(gw, "alice-assistant", "other-payload", "k5")); ref.Id == first.Id {
		t.Fatal("a changed payload reused the pending request")
	}
}

func TestApprovalRequests_ConcurrentIdenticalAsksShareOneRequest(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)

	const n = 20
	ids := make(chan string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := authorize(gw, "alice-assistant", "same-call", fmt.Sprintf("race-%d", i))
			p := res.Problem(t)
			if p.ApprovalRequest == nil {
				t.Errorf("no request: %d %s", res.Status, res.Body)
				return
			}
			ids <- p.ApprovalRequest.Id.String()
		}()
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	if len(seen) != 1 {
		t.Fatalf("%d concurrent identical asks opened %d requests, want 1", n, len(seen))
	}
}

func TestApprovalRequests_PendingCapPerRuntime(t *testing.T) {
	oa := oatest.Start(t, household, oatest.WithEnv("OA_MAX_PENDING_PER_RUNTIME", "2"))
	gw := oa.Integration(gatewayToken)

	pendingRef(t, authorize(gw, "alice-assistant", "one", "k1"))
	pendingRef(t, authorize(gw, "alice-assistant", "two", "k2"))
	res := authorize(gw, "alice-assistant", "three", "k3")
	if res.Status != http.StatusTooManyRequests || res.Problem(t).Code != "too_many_pending" {
		t.Fatalf("third = %d: %s", res.Status, res.Body)
	}
	// Re-asking for an already pending request still answers.
	pendingRef(t, authorize(gw, "alice-assistant", "one", "k4"))
	// The cap is per Runtime.
	pendingRef(t, authorize(gw, "bob-assistant", "three", "k5"))
	// Expired requests free the cap.
	oa.Clock.Advance(time.Hour)
	pendingRef(t, authorize(gw, "alice-assistant", "three", "k6"))
}

func TestIdempotencyKey_ReplaysOrConflicts(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)

	first := authorize(gw, "alice-assistant", "call", "same-key")
	replay := authorize(gw, "alice-assistant", "call", "same-key")
	if replay.Status != first.Status || string(replay.Body) != string(first.Body) || replay.Header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("replay = %d %s, want the original %d %s", replay.Status, replay.Body, first.Status, first.Body)
	}

	conflict := authorize(gw, "alice-assistant", "different-call", "same-key")
	if conflict.Status != http.StatusConflict || conflict.Problem(t).Code != "idempotency_conflict" {
		t.Fatalf("different body = %d: %s", conflict.Status, conflict.Body)
	}
	// Keys are scoped per Integration... and per endpoint.
	other := gw.Post("/v1/approval-requests", map[string]any{"invocation": invocation("alice-assistant", "call")}, "same-key")
	if other.Status != http.StatusConflict {
		t.Fatalf("same key on another endpoint = %d: %s", other.Status, other.Body)
	}
	// After 24 hours a key may be reused.
	oa.Clock.Advance(24 * time.Hour)
	fresh := authorize(gw, "alice-assistant", "different-call", "same-key")
	if fresh.Header.Get("Idempotent-Replayed") != "" {
		t.Fatal("a 24-hour-old key was replayed")
	}
	pendingRef(t, fresh)
}

func TestIdempotencyKey_AnswerThatCouldNotBeStoredIsUnavailable(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, pgtest.SuperuserURL(t, oa.DatabaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx) //nolint:errcheck // a test connection
	// Storing the answer for this one key fails, which rolls back its work.
	if _, err := admin.Exec(ctx, `
		CREATE FUNCTION fail_storing() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'storage failed'; END $$;
		CREATE TRIGGER fail_storing BEFORE UPDATE ON idempotency_keys
		FOR EACH ROW WHEN (NEW.retry_key = 'unstored') EXECUTE FUNCTION fail_storing();`); err != nil {
		t.Fatal(err)
	}

	res := authorize(gw, "alice-assistant", "call", "unstored")
	if res.Status != http.StatusServiceUnavailable || res.Problem(t).Code != "unavailable" {
		t.Fatalf("answer that wasn't stored = %d: %s", res.Status, res.Body)
	}
	// Nothing was kept, so the same key runs again rather than replaying.
	if _, err := admin.Exec(ctx, `DROP TRIGGER fail_storing ON idempotency_keys`); err != nil {
		t.Fatal(err)
	}
	retry := authorize(gw, "alice-assistant", "call", "unstored")
	if retry.Header.Get("Idempotent-Replayed") != "" {
		t.Fatal("an answer that wasn't stored was replayed")
	}
	pendingRef(t, retry)
}

func TestApprovalRequests_ExpireAfterTheirPendingLifetime(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	ref := pendingRef(t, authorize(gw, "alice-assistant", "call", "k1"))

	oa.Clock.Advance(time.Hour)
	var got gen.ApprovalRequest
	gw.Get("/v1/approval-requests/"+ref.Id.String()).JSON(t, &got)
	if got.State != "expired" || got.UnmetRequirements != 0 {
		t.Fatalf("after its lifetime: %+v, want expired with nothing unmet", got)
	}
	if again := pendingRef(t, authorize(gw, "alice-assistant", "call", "k2")); again.Id == ref.Id {
		t.Fatal("asking again returned the expired request")
	}
}

func TestIdempotencyKey_ConcurrentSameKeyRunsOnce(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	body := map[string]any{"invocation": invocation("alice-assistant", "call")}

	const n = 10
	results := make(chan *oatest.Response, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- gw.Post("/v1/approval-requests", body, "one-key")
		}()
	}
	wg.Wait()
	close(results)
	var first string
	originals := 0
	for res := range results {
		if res.Status != http.StatusCreated {
			t.Fatalf("a duplicate got %d: %s", res.Status, res.Body)
		}
		if first == "" {
			first = string(res.Body)
		} else if string(res.Body) != first {
			t.Fatalf("duplicates disagree:\n%s\n%s", first, res.Body)
		}
		if res.Header.Get("Idempotent-Replayed") == "" {
			originals++
		}
	}
	if originals != 1 {
		t.Fatalf("%d requests ran, want exactly 1 (the rest replayed)", originals)
	}
}

func TestIntegrationAPI_AcceptsTheLargestValidInvocation(t *testing.T) {
	oa := oatest.Start(t, household)
	inv := invocation("alice-assistant", "big")
	scopes := make([]string, 50)
	for i := range scopes {
		scopes[i] = strings.Repeat("\U0001D11E", 256) // 4 bytes each in UTF-8
	}
	action := inv["action"].(map[string]any)
	action["declared_scopes"] = scopes
	action["description"] = strings.Repeat("\U0001D11E", 2000)
	previews := make([]map[string]any, 20)
	for i := range previews {
		previews[i] = map[string]any{"label": strings.Repeat("\U0001D11E", 100), "value": strings.Repeat("\U0001D11E", 200)}
	}
	inv["preview"] = previews
	pendingRef(t, oa.Integration(gatewayToken).Post("/v1/authorizations", map[string]any{"invocation": inv}, "k1"))
}

func TestPolicy_AcceptsRuntimeIDsAsLongAsTheAPI(t *testing.T) {
	long := strings.Repeat("r", 256)
	oa := oatest.Start(t, strings.Replace(strings.Replace(household, oatest.Hash("alice-assistant"), oatest.Hash(long), 1), "    alice-assistant:\n", "    "+long+":\n", 1))
	pendingRef(t, authorize(oa.Integration(gatewayToken), long, "x", "k1"))
}

func TestIdempotencyKey_RetryWithDifferentWaitReplays(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	body := map[string]any{"invocation": invocation("alice-assistant", "call")}

	first := gw.Post("/v1/authorizations?wait=0", body, "k1")
	retry := gw.Post("/v1/authorizations?wait=5", body, "k1")
	if retry.Header.Get("Idempotent-Replayed") != "true" || string(retry.Body) != string(first.Body) {
		t.Fatalf("retry = %d %s", retry.Status, retry.Body)
	}
}
