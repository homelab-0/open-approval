//go:build capacity

package capacity

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Stop a real request on either side of the claim commit. After commit,
// buffer the acknowledgement so the Gate still cannot have dispatched.
type claimBarrier struct {
	committed        bool
	reached, release chan struct{}
}

func (b *claimBarrier) intercept(w http.ResponseWriter, r *http.Request, h http.Handler) {
	reply := httptest.NewRecorder()
	if b.committed {
		h.ServeHTTP(reply, r)
	}
	close(b.reached)
	select {
	case <-r.Context().Done():
		return
	case <-b.release:
	}
	if !b.committed {
		h.ServeHTTP(w, r)
		return
	}
	for k, v := range reply.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(reply.Code)
	_, _ = w.Write(reply.Body.Bytes())
}

func TestClaimOrder(t *testing.T) {
	if baseline {
		t.Skip("requires the dispatch contract")
	}
	for _, committed := range []bool{false, true} {
		name := "pause-first"
		if committed {
			name = "claim-first"
		}
		t.Run(name, func(t *testing.T) {
			l := start(t, false)
			for _, actor := range []string{"robot", "desk", "sam"} {
				t.Run(actor, func(t *testing.T) {
					c := fresh(actor, "edit")
					before := l.counts(t)
					b := &claimBarrier{committed, make(chan struct{}), make(chan struct{})}
					l.hold.Store(b)
					finished := make(chan string, 1)
					go func() { finished <- l.send(t.Context(), c) }()
					func() {
						defer close(b.release)
						select {
						case <-b.reached:
						case result := <-finished:
							t.Fatalf("ended before claim: %s", result)
						case <-time.After(5 * time.Second):
							t.Fatal("claim not reached")
						}
						if l.counts(t).delta(before) != (effects{Policy: 1}) {
							t.Fatal("effect before acknowledgement")
						}
						check(t, l.svc.KillSwitch(t.Context(), l.tenant, "jo", c.integration(), actor))
					}()
					result := <-finished
					answer, outcome := "not_permitted", "not-executed"
					want := effects{Policy: 1}
					if committed {
						answer, outcome, want.Attempts = "result_unavailable", "executed", 1
						last := l.provider.snapshot()
						if len(last) == 0 || last[len(last)-1].marker != c.marker || !last[len(last)-1].accepted {
							t.Fatal("wrong provider effect")
						}
					}
					if got := l.counts(t).delta(before); got != want || result != answer {
						t.Fatalf("result=%q effects=%+v", result, got)
					}
					digest, err := c.digest()
					check(t, err)
					var valid bool
					check(t, l.db.QueryRow(t.Context(), `SELECT replay_blocked AND (dispatched_at IS NOT NULL)=$2 AND outcome=$3
 AND (SELECT count(*) FROM audit_events WHERE type='dispatch.claimed' AND event->>'authorization_id'=a.id::text)=$4
 AND (SELECT count(*) FROM audit_events WHERE type='outcome.reported' AND event->>'authorization_id'=a.id::text AND event#>>'{data,outcome}'='executed')=$4
 FROM authorizations a WHERE digest=$1`, digest, committed, outcome, want.Attempts).Scan(&valid))
					if !valid {
						t.Fatal("claim and outcome disagree")
					}
					before = l.counts(t)
					if l.send(t.Context(), c) == "ok" || l.counts(t) != before {
						t.Fatal("redelivery after pause")
					}
				})
			}
			if got := l.send(t.Context(), fresh("pat", "lookup")); got != "ok" {
				t.Fatalf("unrelated runtime: %s", got)
			}
			l.verifyTrail(t)
		})
	}
}
