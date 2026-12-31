package app_test

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	"github.com/homelab-0/open-approval/internal/workload"
	"github.com/homelab-0/open-approval/shared"
)

// Drop one successful reply between the service and a Gate. The service
// must commit before the connection closes. No production fault switches.
func loseReply(t *testing.T, l *sharedLab, path string) (string, *atomic.Bool) {
	t.Helper()
	socket := spiffetest.Start(t, l.ca.Issue(t, serviceIdentity, time.Now().Add(time.Hour)))
	s, err := workload.NewSPIFFE(t.Context(), workload.Config{Socket: socket.Endpoint, ID: serviceIdentity, Peers: []string{gateIdentity}}, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	waitFor(t, s.Ready)
	var lost atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), r.Method, l.oa.WorkloadURL+r.URL.Path, r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := l.gate.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer res.Body.Close()
		if r.URL.Path == path && res.StatusCode == http.StatusOK && lost.CompareAndSwap(false, true) {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	server.Listener = tls.NewListener(server.Listener, s.ServerTLS())
	server.Start()
	t.Cleanup(server.Close)
	return "https://" + server.Listener.Addr().String(), &lost
}

func TestLostResultAfterDispatch(t *testing.T) {
	checkUnavailableResult(t, func(l *sharedLab) *sharedLab {
		addr, lost := loseReply(t, l, "/v2/result")
		t.Cleanup(func() {
			if !lost.Load() {
				t.Error("expected a lost result check")
			}
		})
		return l.replica(t, addr)
	})
}

func TestSessionBackendUnavailableAfterDispatch(t *testing.T) {
	checkUnavailableResult(t, func(l *sharedLab) *sharedLab {
		// Authorization and dispatch each verify the session before admission
		// and before commit. Fail the next lookup while the authority stays up.
		l.availableFor(4)
		return l
	})
}

func checkUnavailableResult(t *testing.T, inject func(*sharedLab) *sharedLab) {
	t.Helper()
	l := newSharedLab(t)
	s := l.login(t, "chat-alice")
	ask := l.prepare(t, s, uuid.New())
	out, err := ask.Confirm(t.Context(), l.runtime(t), l.challenge(t, string(ask.Arguments())))
	id := regexp.MustCompile(`/requests/([0-9a-f-]{36})`).FindSubmatch(out)
	if err != nil || len(id) != 2 {
		t.Fatal("missing review", err)
	}
	l.approve(t, string(id[1]))

	fault := inject(l)
	key := uuid.New()
	run := l.prepare(t, s, key)
	out, err = run.Confirm(t.Context(), fault.runtime(t), fault.challenge(t, string(run.Arguments())))
	l.availableFor(-1)
	if err != nil || l.calls.Load() != 1 {
		t.Fatal("expected one execution and an unavailable result check", err)
	}
	body := string(out)
	if strings.Contains(body, "private-answer") || strings.Contains(body, "/requests/") {
		t.Fatal("protected data escaped without a result check")
	}
	if strings.Contains(body, "not_permitted") {
		t.Fatal("provider ran once but the Gate replied not_permitted")
	}
	if !strings.Contains(body, "result_unavailable") || !strings.Contains(body, "may have run") || !strings.Contains(body, "Don't retry") {
		t.Fatal("missing execution warning")
	}
	duplicate := l.prepare(t, s, key)
	out, err = duplicate.Confirm(t.Context(), l.runtime(t), l.challenge(t, string(duplicate.Arguments())))
	if err != nil || !strings.Contains(string(out), "not_permitted") || strings.Contains(string(out), "private-answer") || l.calls.Load() != 1 {
		t.Fatal("expected replay to be refused without another execution or result", err)
	}
}

func TestConcurrentSharedRecoveryAfterLostAuthorization(t *testing.T) {
	l := newSharedLab(t)
	s := l.login(t, "chat-alice")
	client := l.runtime(t)
	ask := l.prepare(t, s, uuid.New())
	out, err := ask.Confirm(t.Context(), client, l.challenge(t, string(ask.Arguments())))
	id := regexp.MustCompile(`/requests/([0-9a-f-]{36})`).FindSubmatch(out)
	if err != nil || len(id) != 2 {
		t.Fatal("missing review", err)
	}
	l.approve(t, string(id[1]))

	addr, lost := loseReply(t, l, "/v2/authorizations")
	fault := l.replica(t, addr)
	key := uuid.New()
	first := l.prepare(t, s, key)
	out, err = first.Confirm(t.Context(), fault.runtime(t), fault.challenge(t, string(first.Arguments())))
	if !lost.Load() || l.calls.Load() != 0 || len(eventsOfType(l.oa.AuditEvents(), "grant.consumed")) != 1 {
		t.Fatal("did not interrupt a committed Authorization before dispatch")
	}
	if !errors.Is(err, shared.ErrUnavailable) || len(out) != 0 {
		t.Fatal("an interrupted Authorization was reported as a definitive refusal")
	}

	peer := l.oa.Replica()
	waitFor(t, func() bool { return probe(t, peer, "/readyz/identity") == 200 })
	second := l.replica(t, peer.WorkloadURL)
	secondClient := second.runtime(t)
	unrelated := l.prepare(t, l.login(t, "chat-alice"), key)
	out, err = unrelated.Confirm(t.Context(), secondClient, second.challenge(t, string(unrelated.Arguments())))
	if err != nil || !strings.Contains(string(out), "not_permitted") || strings.Contains(string(out), "private-answer") || strings.Contains(string(out), "/requests/") || l.calls.Load() != 0 {
		t.Fatal("a second session could recover the first session's operation")
	}

	// Each Gate must own its local challenge. Two fresh Attempts race
	// for the same operation on different Gate and service processes.
	var winners atomic.Int32
	t.Run("race", func(t *testing.T) {
		for _, target := range []struct {
			gate   *sharedLab
			client *shared.Client
		}{{l, client}, {second, secondClient}} {
			p := l.prepare(t, s, key)
			ch := target.gate.challenge(t, string(p.Arguments()))
			for range 2 {
				t.Run("confirm", func(t *testing.T) {
					t.Parallel()
					reply, err := p.Confirm(t.Context(), target.client, ch)
					switch {
					case err == nil && strings.Contains(string(reply), "private-answer"):
						winners.Add(1)
					case errors.Is(err, shared.ErrRefused) && len(reply) == 0:
					case err == nil && strings.Contains(string(reply), "not_permitted") && !strings.Contains(string(reply), "/requests/"):
					default:
						t.Error("inconclusive confirmation")
					}
				})
			}
		}
	})
	retry := second.prepare(t, s, key)
	out, err = retry.Confirm(t.Context(), secondClient, second.challenge(t, string(retry.Arguments())))
	if err != nil || !strings.Contains(string(out), "not_permitted") || strings.Contains(string(out), "private-answer") || winners.Load() != 1 || l.calls.Load() != 1 {
		t.Fatal("recovery did not have exactly one dispatch and delivery")
	}
	events := l.oa.AuditEvents()
	for _, kind := range []string{"approval_request.created", "grant.consumed", "authorization.allowed"} {
		if len(eventsOfType(events, kind)) != 1 {
			t.Errorf("expected exactly one %s", kind)
		}
	}
}
