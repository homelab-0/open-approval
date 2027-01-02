//go:build capacity

package capacity

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/approval"
)

type sample struct {
	call
	start, end time.Time
	result     string
}

func fresh(actor, tool string) call { return call{actor, tool, uuid.NewString(), uuid.NewString()} }
func (l *lab) execute(t *testing.T, c call) sample {
	start := time.Now()
	result := l.send(t.Context(), c)
	return sample{c, start, time.Now(), result}
}

func (l *lab) decide(t *testing.T, card approval.Card) {
	t.Helper()
	in, err := l.svc.Inbox(t.Context(), l.tenant, "jo")
	check(t, err)
	if len(in.NeedsYou) != 1 {
		t.Fatalf("got %d pending, want 1", len(in.NeedsYou))
	}
	check(t, l.svc.Decide(t.Context(), l.tenant, "jo", in.NeedsYou[0].ID, approval.Approve, approval.Choice{Card: card}))
}

func (l *lab) setupControl(t *testing.T) []time.Duration {
	var waits []time.Duration
	if baseline {
		for _, actor := range []string{"robot", "desk", "sam", "pat"} {
			for _, tool := range []string{"lookup", "edit"} {
				if result := l.send(t.Context(), fresh(actor, tool)); result != "approval_pending" {
					t.Fatalf("setup %s %s: %s", actor, tool, result)
				}
				start := time.Now()
				l.decide(t, approval.CardNamedReusable)
				waits = append(waits, time.Since(start))
			}
		}
	}
	return waits
}

// Exercise the three public MCP entry points and observe each call outside
// the Gate. No customer configuration, issuer, token or database is accepted.
func TestRoutes(t *testing.T) {
	l := start(t, false)
	l.setupControl(t)
	var calls []sample
	for _, actor := range []string{"robot", "desk", "sam", "pat"} {
		for _, tool := range []string{"lookup", "edit"} {
			s := l.execute(t, fresh(actor, tool))
			if s.result != "ok" {
				t.Fatalf("%s %s: %s", actor, tool, s.result)
			}
			calls = append(calls, s)
		}
	}
	e := l.evidence(t)
	_, err := e.verify(calls)
	check(t, err)
	for name, mutate := range map[string]func(*evidence){
		"missing authorization":  func(x *evidence) { x.records = x.records[1:] },
		"duplicate event":        func(x *evidence) { x.events = append(x.events, x.events[0]) },
		"misattributed":          func(x *evidence) { x.events[0].Requester = "different" },
		"substituted effect":     func(x *evidence) { x.attempts[0] = x.attempts[1] },
		"extra provider attempt": func(x *evidence) { a := x.attempts[0]; a.marker = uuid.NewString(); x.attempts = append(x.attempts, a) },
	} {
		t.Run(name, func(t *testing.T) {
			x := e
			x.events = slices.Clone(e.events)
			x.attempts = slices.Clone(e.attempts)
			mutate(&x)
			if _, err := x.verify(calls); err == nil {
				t.Fatal("corruption accepted")
			}
		})
	}
}
