//go:build capacity

package capacity

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/approval"
)

// Compare the exact delta after every transition. No later approval or
// retry is allowed to make up for a missing record in an earlier step.
func TestEffectMatrix(t *testing.T) {
	if baseline {
		t.Skip("requires the dispatch contract")
	}
	l := start(t, false)
	var calls []sample
	before := l.counts(t)
	expect := func(t *testing.T, want effects) {
		t.Helper()
		now := l.counts(t)
		if got := now.delta(before); got != want {
			t.Fatalf("effects %+v, want %+v", got, want)
		}
		before = now
	}
	for _, actor := range []string{"robot", "desk", "sam", "pat"} {
		t.Run(actor, func(t *testing.T) {
			send := func(c call, want string, delta effects) {
				t.Helper()
				s := l.execute(t, c)
				if s.result != want {
					t.Fatalf("%s got %q, want %q", c.tool, s.result, want)
				}
				if s.result == "ok" {
					calls = append(calls, s)
				}
				expect(t, delta)
			}
			for _, tool := range []string{"lookup", "edit"} {
				c := fresh(actor, tool)
				send(c, "ok", effects{Policy: 1, Attempts: 1})
				send(c, "result_unavailable", effects{})
			}
			refusal := "not_permitted"
			if l.actors[actor] != nil {
				refusal = "offer_forbidden"
				l.offline.Store(true)
				send(fresh(actor, "lookup"), "approval_unavailable", effects{})
				l.offline.Store(false)
				send(fresh(actor, "lookup"), "ok", effects{Policy: 1, Attempts: 1})
			}
			send(fresh(actor, "blocked"), refusal, effects{})
			for _, tool := range []string{"review", "unlisted", "repeat"} {
				c := fresh(actor, tool)
				send(c, "approval_pending", effects{Requests: 1})
				card := approval.CardExact
				delta := effects{Consumed: 1, Grant: 1, Attempts: 1}
				if tool == "repeat" {
					card = approval.CardNamedReusable
					delta.Consumed = 0
				}
				l.decide(t, card)
				expect(t, effects{Decisions: 1, Issued: 1})
				c.key = uuid.NewString()
				send(c, "ok", delta)
				if tool == "repeat" {
					send(fresh(actor, tool), "ok", delta)
				}
			}
			check(t, l.svc.KillSwitch(t.Context(), l.tenant, "jo", fresh(actor, "lookup").integration(), actor))
			expect(t, effects{})
			send(fresh(actor, "lookup"), refusal, effects{})
		})
		if t.Failed() {
			return
		}
	}
	_, err := l.evidence(t).verify(calls)
	check(t, err)
	l.checkActivationProof(t, before)
	l.verifyTrail(t)
}

// Exercise the public installation verifier against the same rows. Feed it
// inconsistent projections without mutating any stored audit history.
func (l *lab) checkActivationProof(t *testing.T, want effects) {
	t.Helper()
	raw, err := os.ReadFile("../kubernetes/activation_effects.sql")
	check(t, err)
	for name, projection := range map[string]string{
		"original":      "SELECT * FROM public.audit_events",
		"missing":       "SELECT * FROM public.audit_events WHERE type<>'dispatch.claimed'",
		"duplicated":    "SELECT * FROM public.audit_events UNION ALL SELECT * FROM public.audit_events WHERE type='authorization.allowed'",
		"misattributed": `SELECT type,tenant,CASE WHEN type='authorization.allowed' THEN jsonb_set(event,'{data,source}','"grant"') ELSE event END AS event FROM public.audit_events`,
		"extra":         "SELECT * FROM public.audit_events UNION ALL (SELECT * FROM public.audit_events WHERE type='outcome.reported' LIMIT 1)",
	} {
		t.Run(name, func(t *testing.T) {
			query := strings.Replace(string(raw), "WITH facts AS", "WITH audit_events AS ("+projection+"), facts AS", 1)
			var got effects
			var discrepancies, claims, writes, total int
			check(t, l.owner.QueryRow(t.Context(), query).Scan(&discrepancies, &got.Requests, &got.Consumed, &got.Decisions, &got.Issued, &got.Policy, &got.Grant, &claims, &writes, &total))
			got.Attempts = len(l.provider.snapshot())
			if got != want || claims != want.Attempts || writes != 4 || total != want.Attempts || (discrepancies == 0) != (name == "original") {
				t.Fatal("incorrect activation evidence")
			}
		})
	}
}
