package gate_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// stubReply is how the stub Integration API answers one request.
type stubReply struct {
	status int
	body   any
	delay  time.Duration
	// drop closes the connection instead of answering, after delay.
	drop bool
	// truncate sends the status and half the body, then closes the connection.
	truncate bool
}

// stubAPI is a stand-in for open-approval's Integration API.
type stubAPI struct {
	URL string

	mu      sync.Mutex
	replies []stubReply
	keys    []string
	// outcomeDelay is how long an Outcome report takes; delivered counts
	// those that weren't given up on meanwhile.
	outcomeDelay time.Duration
	delivered    int
}

func startStubAPI(t *testing.T) *stubAPI {
	t.Helper()
	s := &stubAPI{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		key := r.Header.Get("Idempotency-Key")
		s.keys = append(s.keys, key)
		if isOutcomeKey(key) {
			// Outcome reports run in the background, so they never take a
			// reply queued for an Authorization.
			delay := s.outcomeDelay
			s.mu.Unlock()
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
			s.mu.Lock()
			s.delivered++
			s.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		reply := authorizedReply()
		if len(s.replies) > 0 {
			reply, s.replies = s.replies[0], s.replies[1:]
		}
		s.mu.Unlock()
		select {
		case <-time.After(reply.delay):
		case <-r.Context().Done():
			return
		}
		if reply.drop {
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		data, _ := json.Marshal(reply.body)
		w.Header().Set("Content-Type", "application/json")
		if reply.truncate {
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(reply.status)
			_, _ = w.Write(data[:len(data)/2])
			w.(http.Flusher).Flush()
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		w.WriteHeader(reply.status)
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// answer queues replies to Authorizations; once they run out, every call is
// authorized. Outcome reports are always accepted.
func (s *stubAPI) answer(replies ...stubReply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies = append(s.replies, replies...)
}

// authorizations are the Idempotency-Keys of the Authorize calls so far.
func (s *stubAPI) authorizations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys []string
	for _, k := range s.keys {
		if k != "" && !isOutcomeKey(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

func isOutcomeKey(k string) bool { return len(k) > 8 && k[len(k)-8:] == ":outcome" }

func authorizedReply() stubReply {
	return stubReply{status: http.StatusOK, body: map[string]any{
		"id":             "11111111-1111-4111-8111-111111111111",
		"grant":          map[string]any{"id": "22222222-2222-4222-8222-222222222222", "shape": "exact", "expires_at": "2999-01-01T00:00:00Z"},
		"outcome_due_by": "2999-01-01T00:00:00Z",
	}}
}

func problem(status int, code string) stubReply {
	return stubReply{status: status, body: map[string]any{"type": "urn:open-approval:problem:" + code, "title": code, "status": status, "code": code}}
}

// allowance is how long the stubbed gate gives open-approval to answer on top of `wait`.
const allowance = 400 * time.Millisecond

// gateOnStub runs a gate that asks the stub, in front of a fake CRM.
func gateOnStub(t *testing.T, api *stubAPI, c clock.Clock) (gateURL string, crmChanges func() []string) {
	t.Helper()
	crm := startCRM(t)
	g, err := gate.New(gate.Config{
		Service: gate.Service{URL: api.URL, Token: gateToken},
		Servers: map[string]gate.Server{"fakecrm": {URL: crm.URL, Credential: crmSecret, Account: "household-crm"}},
		Runtimes: map[string]gate.Runtime{
			"alice-assistant": {TokenSHA256: []string{oatest.Hash(aliceToken)}},
		},
	}, gate.Options{Clock: c, AnswerAllowance: allowance})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(func() {
		srv.Close()
		g.Close()
	})
	return srv.URL, crm.Changes
}

var update = map[string]any{"id": "c-1", "email": "dana@example.com"}

func TestGate_OnTheStub_GivesUpAtWaitPlusTheAllowance_WithoutARetry(t *testing.T) {
	api := startStubAPI(t)
	gateURL, changes := gateOnStub(t, api, nil)
	api.answer(stubReply{status: http.StatusOK, body: authorizedReply().body, delay: 5 * time.Second})
	alice := connect(t, gateURL, "fakecrm", aliceToken)

	started := time.Now()
	code, _, _ := refusal(t, call(t, alice, "contacts.update", update))
	elapsed := time.Since(started)

	if code != "approval_unavailable" {
		t.Fatalf("code = %s", code)
	}
	if elapsed < allowance || elapsed > allowance+time.Second {
		t.Fatalf("gave up after %v, want about %v", elapsed, allowance)
	}
	if got := len(api.authorizations()); got != 1 {
		t.Fatalf("%d Authorize calls, want 1", got)
	}
	if got := changes(); len(got) != 0 {
		t.Fatalf("the CRM changed: %v", got)
	}
}

func TestGate_OnTheStub_GivesTheRetryOnlyWhatIsLeft(t *testing.T) {
	api := startStubAPI(t)
	gateURL, _ := gateOnStub(t, api, nil)
	api.answer(
		stubReply{drop: true, delay: allowance / 2},
		stubReply{status: http.StatusOK, body: authorizedReply().body, delay: 5 * time.Second},
	)
	alice := connect(t, gateURL, "fakecrm", aliceToken)

	started := time.Now()
	res := call(t, alice, "contacts.update", update)
	elapsed := time.Since(started)
	if !res.IsError {
		api.mu.Lock()
		t.Fatalf("authorized after %v; the stub saw keys %v", elapsed, api.keys)
	}
	code, _, _ := refusal(t, res)

	if code != "approval_unavailable" || len(api.authorizations()) != 2 {
		t.Fatalf("code = %s after %d calls", code, len(api.authorizations()))
	}
	if elapsed > allowance+500*time.Millisecond {
		t.Fatalf("the retry got a whole new deadline: %v", elapsed)
	}
}

func TestGate_OnTheStub_RetriesOnceAtOnceWithTheSameKey_AfterA503OrADroppedConnection(t *testing.T) {
	api := startStubAPI(t)
	gateURL, changes := gateOnStub(t, api, nil)
	alice := connect(t, gateURL, "fakecrm", aliceToken)

	api.answer(problem(http.StatusServiceUnavailable, "unavailable"))
	if res := call(t, alice, "contacts.update", update); res.IsError {
		t.Fatalf("after a 503: %+v", res.Content)
	}
	api.answer(stubReply{drop: true})
	if res := call(t, alice, "contacts.update", update); res.IsError {
		t.Fatalf("after a drop: %+v", res.Content)
	}

	keys := api.authorizations()
	if len(keys) != 4 || keys[0] != keys[1] || keys[2] != keys[3] || keys[0] == keys[2] {
		t.Fatalf("keys = %v: want each call's retry to reuse its key, and calls not to share one", keys)
	}
	if got := changes(); len(got) != 2 {
		t.Fatalf("changes = %v", got)
	}

	// Twice unavailable is unavailable; a 4xx is never retried.
	api.answer(problem(http.StatusServiceUnavailable, "unavailable"), problem(http.StatusServiceUnavailable, "unavailable"))
	if code, _, _ := refusal(t, call(t, alice, "contacts.update", update)); code != "approval_unavailable" {
		t.Fatalf("after two 503s: %s", code)
	}
	api.answer(problem(http.StatusBadRequest, "invalid_request"))
	if code, _, _ := refusal(t, call(t, alice, "contacts.update", update)); code != "approval_unavailable" {
		t.Fatalf("after a 400: %s", code)
	}
	if got := len(api.authorizations()); got != 7 {
		t.Fatalf("%d Authorize calls, want 7", got)
	}
}

func TestGate_OnTheStub_NeverRetriesA4xxWhoseAnswerWasCutOff(t *testing.T) {
	api := startStubAPI(t)
	gateURL, _ := gateOnStub(t, api, nil)
	alice := connect(t, gateURL, "fakecrm", aliceToken)
	cut := problem(http.StatusBadRequest, "invalid_request")
	cut.truncate = true
	api.answer(cut)

	if code, _, _ := refusal(t, call(t, alice, "contacts.update", update)); code != "approval_unavailable" {
		t.Fatalf("code = %s", code)
	}
	if got := len(api.authorizations()); got != 1 {
		t.Fatalf("%d Authorize calls, want 1", got)
	}
}

func TestGate_OnTheStub_FailsFastFor10sAfter5CallsInARowFail(t *testing.T) {
	api := startStubAPI(t)
	fake := clock.NewFake(oatest.Epoch)
	gateURL, _ := gateOnStub(t, api, fake)
	alice := connect(t, gateURL, "fakecrm", aliceToken)
	fail := func(n int) {
		for range n {
			api.answer(problem(http.StatusBadGateway, "unavailable"))
			if code, _, _ := refusal(t, call(t, alice, "contacts.update", update)); code != "approval_unavailable" {
				t.Fatalf("code = %s", code)
			}
		}
	}

	// Any answer, even a refusal, resets the count.
	fail(4)
	api.answer(problem(http.StatusForbidden, "no_matching_rule"))
	if code, _, _ := refusal(t, call(t, alice, "contacts.update", update)); code != "not_permitted" {
		t.Fatalf("code = %s", code)
	}
	fail(5)
	asked := len(api.authorizations())
	if code, _, _ := refusal(t, call(t, alice, "contacts.update", update)); code != "approval_unavailable" {
		t.Fatalf("code = %s", code)
	}
	if got := len(api.authorizations()); got != asked {
		t.Fatalf("the open breaker still asked open-approval")
	}

	fake.Advance(10 * time.Second)
	if res := call(t, alice, "contacts.update", update); res.IsError {
		t.Fatalf("after 10 s: %+v", res.Content)
	}
	if got := api.authorizations(); !slices.Contains(got[asked:], got[len(got)-1]) || len(got) != asked+1 {
		t.Fatalf("after 10 s the gate didn't ask again: %d calls", len(got)-asked)
	}

	// Once it has opened, one more failure after the 10 s opens it again.
	fail(5)
	fake.Advance(10 * time.Second)
	fail(1)
	asked = len(api.authorizations())
	if code, _, _ := refusal(t, call(t, alice, "contacts.update", update)); code != "approval_unavailable" {
		t.Fatalf("code = %s", code)
	}
	if got := len(api.authorizations()); got != asked {
		t.Fatalf("a failure after the 10 s didn't open the breaker again")
	}
}

func TestGate_OnTheStub_ShutsDownOnlyOnceItsOutcomeReportsAreIn(t *testing.T) {
	api := startStubAPI(t)
	api.outcomeDelay = 300 * time.Millisecond
	crm := startCRM(t)
	g, err := gate.New(gate.Config{
		Service:  gate.Service{URL: api.URL, Token: gateToken},
		Servers:  map[string]gate.Server{"fakecrm": {URL: crm.URL, Credential: crmSecret, Account: "household-crm"}},
		Runtimes: map[string]gate.Runtime{"alice-assistant": {TokenSHA256: []string{oatest.Hash(aliceToken)}}},
	}, gate.Options{AnswerAllowance: allowance})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	alice := connect(t, srv.URL, "fakecrm", aliceToken)
	if res := call(t, alice, "contacts.update", update); res.IsError {
		t.Fatalf("the call: %+v", res.Content)
	}

	// As the command does: the HTTP server first, then the gate.
	_ = alice.Close()
	srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g.Shutdown(ctx)

	api.mu.Lock()
	defer api.mu.Unlock()
	if api.delivered != 1 {
		t.Fatalf("%d Outcomes delivered before shutdown, want 1", api.delivered)
	}
}
