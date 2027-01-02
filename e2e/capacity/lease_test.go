//go:build capacity && !control

package capacity

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/approval"
)

// Exercise a real, already issued service lease. Merely checking which
// cards the inbox offers cannot prove the lease's behavior at admission.
func TestReviewedLeaseMembership(t *testing.T) {
	l := start(t, false)
	var calls []sample
	for _, actor := range []string{"robot", "desk", "sam", "pat"} {
		t.Run(actor, func(t *testing.T) {
			before := l.counts(t)
			if got := l.send(t.Context(), fresh(actor, "review")); got != "approval_pending" {
				t.Fatalf("lease setup returned %s", got)
			}
			l.decide(t, approval.CardLease)
			for _, tool := range []string{"review", "repeat"} {
				s := l.execute(t, fresh(actor, tool))
				if s.result != "ok" {
					t.Fatalf("listed %s returned %s", tool, s.result)
				}
				calls = append(calls, s)
			}
			sibling := fresh(actor, "unlisted")
			if got := l.send(t.Context(), sibling); got != "approval_pending" {
				t.Fatalf("unlisted sibling returned %s", got)
			}
			in, err := l.svc.Inbox(t.Context(), l.tenant, "jo")
			check(t, err)
			if len(in.NeedsYou) != 1 {
				t.Fatal("expected one exact review")
			}
			err = l.svc.Decide(t.Context(), l.tenant, "jo", in.NeedsYou[0].ID, approval.Approve, approval.Choice{Card: approval.CardNamedReusable})
			if !errors.Is(err, approval.ErrNotAllowed) {
				t.Fatalf("fallback allowed a wider Grant: %v", err)
			}
			if delta := l.counts(t).delta(before); delta != (effects{Requests: 2, Decisions: 1, Issued: 1, Grant: 2, Attempts: 2}) {
				t.Fatalf("lease effects %+v", delta)
			}
			l.decide(t, approval.CardExact)
			sibling.key = uuid.NewString()
			calls = append(calls, l.execute(t, sibling))
			var matches bool
			check(t, l.owner.QueryRow(t.Context(), `SELECT count(*)=3 AND count(DISTINCT g.id)=2
 AND count(*) FILTER(WHERE g.shape='lease' AND g.state='active' AND a.action_id IN ('crm.review','crm.repeat'))=2
 AND count(*) FILTER(WHERE g.shape='exact' AND g.state='consumed' AND a.action_id='crm.unlisted')=1
 FROM authorizations a JOIN grants g ON g.id=a.grant_id WHERE a.runtime_id=$1 AND a.runtime_id=g.runtime_id`, actor).Scan(&matches))
			if !matches {
				t.Fatal("incorrect lease or one-time Grant membership")
			}
		})
		if t.Failed() {
			return
		}
	}
	_, err := l.evidence(t).verify(calls)
	check(t, err)
	l.verifyTrail(t)
}
