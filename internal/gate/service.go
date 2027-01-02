package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/clock"
)

// service is open-approval's Integration API, as the gate calls it.
type service struct {
	url   string
	token string
	wait  int
	http  *http.Client
	// allowance is how long open-approval may take to answer, on top of wait.
	allowance time.Duration
	breaker   *breaker
}

// answer is what open-approval said about a tool call.
type answer struct {
	// authorization is set when the call may go ahead.
	authorization *gen.Authorization
	refusal       refusal
}

// apiResponse is one answer from the Integration API.
type apiResponse struct {
	status int
	body   []byte
}

// notPermittedCodes are refusals the agent can't change by asking again.
var notPermittedCodes = map[gen.ProblemCode]bool{
	gen.NoMatchingRule:     true,
	gen.DeniedByRule:       true,
	gen.NoEligibleReviewer: true,
	gen.UnknownRuntime:     true,
	gen.RuntimeDisabled:    true,
	gen.TooManyPending:     true,
}

// errBreakerOpen is a call refused at once because open-approval kept failing.
var errBreakerOpen = errors.New("circuit breaker open")

// authorize asks open-approval whether inv may run, under a fresh key. One
// deadline of wait + the allowance covers the call and its one retry, which
// follows at once, with the same key, a network error or a 503.
func (s *service) authorize(ctx context.Context, inv gen.Invocation, key string) (answer, error) {
	if s.breaker.open() {
		return answer{}, errBreakerOpen
	}
	client := ctx
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.wait)*time.Second+s.allowance)
	defer cancel()
	path := "/v1/authorizations?wait=" + strconv.Itoa(s.wait)
	body := gen.AuthorizeRequest{Invocation: inv}
	res, err := s.post(ctx, path, key, body)
	if (err != nil && ctx.Err() == nil) || (err == nil && res.status == http.StatusServiceUnavailable) {
		res, err = s.post(ctx, path, key, body)
	}
	if client.Err() != nil {
		return answer{}, client.Err() // the client went away: no fault of open-approval's
	}
	if err != nil || res.status >= 500 {
		s.breaker.failed()
		if err == nil {
			err = fmt.Errorf("answered %d", res.status)
		}
		return answer{}, err
	}
	s.breaker.succeeded()
	return readAnswer(res)
}

// readAnswer maps an Authorize response to the call's fate. An answer the
// gate can't act on is an error: the call fails closed.
func readAnswer(res apiResponse) (answer, error) {
	if res.status == http.StatusOK {
		var a gen.Authorization
		if err := json.Unmarshal(res.body, &a); err != nil || a.Grant.Id == uuid.Nil {
			return answer{}, fmt.Errorf("malformed Authorization")
		}
		return answer{authorization: &a}, nil
	}
	var p gen.Problem
	if err := json.Unmarshal(res.body, &p); err != nil {
		return answer{}, fmt.Errorf("answered %d without a problem", res.status)
	}
	switch p.Code {
	case gen.ApprovalPending:
		if p.ApprovalRequest == nil {
			return answer{refusal: approvalPending("", "")}, nil
		}
		return answer{refusal: approvalPending(p.ApprovalRequest.Url, stamp(&p.ApprovalRequest.ExpiresAt))}, nil
	case gen.ApprovalDenied:
		return answer{refusal: approvalDenied(stamp(p.DeniedUntil))}, nil
	case gen.OutcomeUnsettled:
		return answer{refusal: outcomeUnsettled(deref(p.SettleUrl))}, nil
	}
	if notPermittedCodes[p.Code] {
		return answer{refusal: notPermitted}, nil
	}
	return answer{}, fmt.Errorf("answered %d %s", res.status, p.Code)
}

func (s *service) post(ctx context.Context, path, key string, body any) (apiResponse, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return apiResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(s.url, "/")+path, bytes.NewReader(payload))
	if err != nil {
		return apiResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, application/problem+json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	} else {
		// The enrolled protocol carries its operation key in the body.
		// Never let the HTTP transport replay a dispatch claim.
		req.GetBody = nil
	}
	res, err := s.http.Do(req)
	if err != nil {
		return apiResponse{}, err
	}
	defer res.Body.Close() //nolint:errcheck // a response body
	reader := io.LimitReader(res.Body, 1<<20)
	if key == "" {
		// A truncated operation reply must never validate as a permit.
		reader = &limitedReader{r: res.Body, left: 1 << 20}
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		if res.StatusCode >= 400 && res.StatusCode < 500 {
			// A 4xx is an answer even if its body is cut off, and isn't retried.
			return apiResponse{status: res.StatusCode}, nil
		}
		return apiResponse{}, err
	}
	return apiResponse{status: res.StatusCode, body: data}, nil
}

func stamp(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// breaker fails calls fast for a while after enough in a row fail, so an
// outage is answered at once rather than at every call's deadline.
type breaker struct {
	clock     clock.Clock
	threshold int
	openFor   time.Duration

	mu        sync.Mutex
	failures  int
	openUntil time.Time
}

func (b *breaker) open() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.clock.Now().Before(b.openUntil)
}

func (b *breaker) failed() {
	b.mu.Lock()
	defer b.mu.Unlock()
	// The count carries on past the threshold, so once open, the first call
	// that fails after it reopens opens it again.
	b.failures++
	if b.failures >= b.threshold {
		b.openUntil = b.clock.Now().Add(b.openFor)
	}
}

func (b *breaker) succeeded() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = 0
}
