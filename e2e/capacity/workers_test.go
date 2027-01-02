//go:build capacity

package capacity

import (
	"context"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/announce"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/testsupport/channeltest"
)

const interval = 100 * time.Millisecond

// No event bodies leave this process. Stall a single write while admissions
// continue and wait for both independent readers to catch up afterwards.
type sink struct {
	slow  atomic.Bool
	lines atomic.Int64
}

func (w *sink) Write(b []byte) (int, error) {
	if w.slow.Swap(false) {
		time.Sleep(2 * time.Second)
	}
	for _, c := range b {
		if c == '\n' {
			w.lines.Add(1)
		}
	}
	return len(b), nil
}

type delayed struct{ *channeltest.Fake }

func (d delayed) DirectMessage(ctx context.Context, user string, m channel.Message) (channel.MessageRef, error) {
	select {
	case <-ctx.Done():
		return channel.MessageRef{}, ctx.Err()
	case <-time.After(50 * time.Millisecond):
		return d.Fake.DirectMessage(ctx, user, m)
	}
}

type readers struct {
	writer        sink
	notifications delayed
	wg            sync.WaitGroup
}

func (l *lab) workers(t *testing.T, mixed bool) *readers {
	r := &readers{notifications: delayed{channeltest.Start(t)}}
	if mixed {
		_, err := l.db.Exec(t.Context(), `INSERT INTO linked_accounts (id,tenant,person,channel,platform_user_id,mfa_at_link,linked_at) VALUES(gen_random_uuid(),'example','jo','discord','sample',true,now())`)
		check(t, err)
	}
	public, _ := url.Parse("https://approval.example.org")
	a := announce.New(announce.Deps{Pool: l.db, Clock: realClock, Policies: l.live, Approvals: l.svc, Channels: []channel.Channel{r.notifications}, PublicURL: public, Log: logger})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() { cancel(); r.wg.Wait() })
	r.wg.Go(func() { audit.CopyToStdout(ctx, l.db, &r.writer, interval, logger) })
	r.wg.Go(func() { a.Run(ctx, interval) })
	return r
}

type lag struct{ Export, Channel, LockWaiters int64 }

func (l *lab) backlog(t *testing.T) lag {
	var v lag
	check(t, l.owner.QueryRow(t.Context(), `WITH heads AS (
 SELECT tenant,(SELECT max(seq) FROM audit_events e WHERE e.tenant=p.tenant) AS head FROM (SELECT DISTINCT tenant FROM policy_versions) p
 )
 SELECT coalesce(sum(head-coalesce(a.seq,0)),0)::bigint,coalesce(sum(head-coalesce(c.seq,0)),0)::bigint,
 (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')
 FROM heads LEFT JOIN audit_export_cursors a USING(tenant) LEFT JOIN channel_cursors c USING(tenant)`).Scan(&v.Export, &v.Channel, &v.LockWaiters))
	return v
}

func (l *lab) drain(t *testing.T, r *readers) float64 {
	start := time.Now()
	waitFor(t, "export and notification backlogs to drain", func() bool {
		v := l.backlog(t)
		if v.Export != 0 || v.Channel != 0 {
			return false
		}
		var n int64
		var done bool
		check(t, l.owner.QueryRow(t.Context(), `SELECT count(*), NOT EXISTS(SELECT FROM channel_messages WHERE sent_version<version) FROM audit_events`).Scan(&n, &done))
		return done && n == r.writer.lines.Load()
	})
	return ms(time.Since(start))
}

type extras struct {
	work             []sample
	delivery, review []time.Duration
}

// One reviewed operation at a time, on a separate schedule from the load.
// Time to first delivery and simulated review are excluded from call latency.
func (l *lab) review(t *testing.T, r *readers, e *extras) {
	c := fresh("robot", "unlisted")
	start := time.Now()
	if result := l.send(t.Context(), c); result != "approval_pending" {
		t.Fatalf("review: %s", result)
	}
	waitFor(t, "review notification", func() bool { return len(r.notifications.Messages("sample")) == len(e.work)+1 })
	e.delivery = append(e.delivery, time.Since(start))
	start = time.Now()
	l.decide(t, approval.CardExact)
	e.review = append(e.review, time.Since(start))
	c.key = uuid.NewString()
	e.work = append(e.work, l.execute(t, c))
}
