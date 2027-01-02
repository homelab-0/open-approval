//go:build capacity

package capacity

import (
	"encoding/json"
	"math"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/store/db"
)

type storage struct{ Tables, Indexes, WAL int64 }

func (l *lab) size(t *testing.T) storage {
	var v storage
	check(t, l.owner.QueryRow(t.Context(), `SELECT sum(pg_table_size(relid))::bigint,sum(pg_indexes_size(relid))::bigint,
 pg_wal_lsn_diff(pg_current_wal_insert_lsn(),'0/0')::bigint FROM pg_stat_user_tables`).Scan(&v.Tables, &v.Indexes, &v.WAL))
	return v
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

type quantiles struct{ P50, P95, P99 float64 }

func distribution(d []time.Duration) *quantiles {
	if len(d) == 0 {
		return nil
	}
	slices.Sort(d)
	rank := func(p int) float64 { return ms(d[(len(d)*p+99)/100-1]) }
	return &quantiles{rank(50), rank(95), rank(99)}
}

type throughput struct {
	Offered, Completed, Refused, Failed, OutstandingAtCutoff int
	PerSecond                                                float64
	AuthorizationMS, DispatchMS, CompleteMS                  *quantiles
}

type report struct {
	Effects                                           effects
	Scenario, PostgreSQL, Fsync, Go, Arch             string
	Rate, Seconds, Procs                              int
	Routes                                            map[string]throughput
	GrowthBytes                                       storage
	Peak                                              lag
	LockWaitSamples, Samples, Reviewed, VerifiedCalls int
	NotificationMS, SimulatedDecisionMS               *quantiles
	DrainMS, VerifyMS, PauseMS, PruneMS               float64
	AuditEvents, PrunedAuthorizations                 int64
}

var routes = []string{"credential", "dedicated", "shared"}

func planned(route, n int, mixed bool) call {
	actors := []string{"robot", "desk", []string{"sam", "pat"}[n%2]}
	if mixed {
		actors[0] = []string{"robot", "assistant", "remote"}[n%3]
	}
	tool := "lookup"
	if n%5 == 4 {
		tool = "edit"
	}
	return fresh(actors[route], tool)
}

// Drive all routes from a wall-clock schedule independent of responses.
// Index by schedule slot, never by completion order.
func (l *lab) traffic(t *testing.T, mixed bool, rate, seconds int) ([]sample, time.Time) {
	var wg sync.WaitGroup
	work := make([]sample, seconds*rate*len(routes))
	start := time.Now()
	for i := range rate * seconds {
		if t.Context().Err() != nil {
			break
		}
		time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / time.Duration(rate))))
		for route := range routes {
			wg.Go(func() { work[i*len(routes)+route] = l.execute(t, planned(route, i, mixed)) })
		}
	}
	end := start.Add(time.Duration(seconds) * time.Second)
	if t.Context().Err() == nil {
		time.Sleep(time.Until(end))
	}
	wg.Wait()
	return work, end
}

func (l *lab) workload(t *testing.T, r *readers, out *report) ([]sample, extras, time.Time) {
	mixed := out.Scenario == "mixed"
	var e extras
	before := l.size(t)
	var steady []sample
	var cutoff time.Time
	done := make(chan struct{})
	t.Cleanup(func() { <-done })
	go func() { defer close(done); steady, cutoff = l.traffic(t, mixed, out.Rate, out.Seconds) }()
	if mixed {
		r.writer.slow.Store(true)
	}
	next := time.Now().Add(time.Second)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-done:
			out.DrainMS = l.drain(t, r)
			after := l.size(t)
			out.GrowthBytes = storage{after.Tables - before.Tables, after.Indexes - before.Indexes, after.WAL - before.WAL}
			if mixed && (len(e.work) != (out.Seconds+28)/30 || r.writer.slow.Load() || len(r.notifications.Messages("sample")) != len(e.work)) {
				t.Fatal("review traffic or exporter stall did not run as planned")
			}
			return steady, e, cutoff
		case now := <-tick.C:
			v := l.backlog(t)
			out.Peak.Export = max(out.Peak.Export, v.Export)
			out.Peak.Channel = max(out.Peak.Channel, v.Channel)
			out.Peak.LockWaiters = max(out.Peak.LockWaiters, v.LockWaiters)
			out.Samples++
			if v.LockWaiters > 0 {
				out.LockWaitSamples++
			}
			if mixed && now.After(next) {
				l.review(t, r, &e)
				next = next.Add(30 * time.Second)
			}
		}
	}
}

func (out *report) summarize(work []sample, cutoff time.Time, times map[string]timing) {
	for i, name := range routes {
		var auth, dispatch, complete []time.Duration
		v := throughput{}
		last := cutoff
		for j := i; j < len(work); j += len(routes) {
			s := work[j]
			v.Offered++
			if s.end.After(cutoff) {
				v.OutstandingAtCutoff++
			}
			if s.end.After(last) {
				last = s.end
			}
			switch s.result {
			case "ok":
				v.Completed++
				m := times[s.marker]
				auth = append(auth, m.authorization)
				dispatch = append(dispatch, m.dispatch)
				complete = append(complete, m.complete)
			case "not_permitted", "approval_pending", "approval_observed", "result_unavailable":
				v.Refused++
			default:
				v.Failed++
			}
		}
		v.PerSecond = math.Round(float64(v.Completed)/(float64(out.Seconds)+last.Sub(cutoff).Seconds())*1000) / 1000
		v.AuthorizationMS, v.DispatchMS, v.CompleteMS = distribution(auth), distribution(dispatch), distribution(complete)
		out.Routes[name] = v
	}
}

func (l *lab) verifyTrail(t *testing.T) int64 {
	result, err := audit.Verify(t.Context(), db.New(l.db), nil)
	check(t, err)
	return result.Events
}

func (l *lab) cleanupHistory(t *testing.T, out *report, old call) {
	ctx := t.Context()
	later := approval.New(l.db, clock.NewFake(time.Now().Add(91*24*time.Hour)), approval.Options{})
	if baseline {
		check(t, later.Sweep(ctx, l.live.Current()))
	}
	start := time.Now()
	_, err := later.Prune(ctx)
	check(t, err)
	out.PruneMS = ms(time.Since(start))
	var left int64
	check(t, l.owner.QueryRow(ctx, "SELECT count(*) FROM authorizations").Scan(&left))
	if left != 0 {
		t.Fatalf("%d authorizations survived retention", left)
	}
	out.PrunedAuthorizations = int64(out.VerifiedCalls)
	if !baseline {
		if got := l.send(ctx, old); (got != "not_permitted" && got != "result_unavailable") || len(l.provider.snapshot()) != out.VerifiedCalls {
			t.Fatalf("unexpected delivery after pruning: %s", got)
		}
	}
	if l.verifyTrail(t) < out.AuditEvents {
		t.Fatal("pruning lost audit history")
	}
}

func TestCapacity(t *testing.T) {
	scenario := os.Getenv("CAPACITY_CASE")
	if scenario == "" {
		t.Skip("use e2e/capacity/run")
	}
	mixed := scenario == "mixed"
	rate, err := strconv.Atoi(os.Getenv("CAPACITY_RATE"))
	check(t, err)
	seconds, err := strconv.Atoi(os.Getenv("CAPACITY_SECONDS"))
	check(t, err)
	if baseline != (scenario == "control") || !baseline && !mixed && scenario != "direct" || rate != 1 && rate != 10 || seconds != 6 && seconds != 600 {
		t.Fatal("invalid workload")
	}
	out := report{Scenario: scenario, Go: runtime.Version(), Arch: runtime.GOARCH, Procs: runtime.GOMAXPROCS(0), Rate: rate, Seconds: seconds, Routes: map[string]throughput{}}
	l := start(t, mixed)
	check(t, l.owner.QueryRow(t.Context(), "SELECT current_setting('server_version'),current_setting('fsync')").Scan(&out.PostgreSQL, &out.Fsync))
	if out.Fsync != "on" {
		t.Fatal("fsync disabled")
	}
	decisions := l.setupControl(t)
	if mixed {
		l.delay.Store(int64(5 * time.Millisecond))
	}
	r := l.workers(t, mixed)
	warm, _ := l.traffic(t, mixed, rate, 3)
	l.drain(t, r)
	before := l.counts(t)
	t.Log("warm-up complete")
	steady, extra, cutoff := l.workload(t, r, &out)
	out.Reviewed = len(extra.work)
	out.Effects = l.counts(t).delta(before)
	n := out.Reviewed
	want := effects{n, n, n, n, len(steady), n, len(steady) + n}
	if baseline {
		want.Policy, want.Grant = 0, len(steady)
	}
	if out.Effects != want {
		out.summarize(steady, cutoff, nil)
		t.Fatalf("got %+v want %+v, counts %+v", out.Effects, want, out.Routes)
	}
	out.NotificationMS = distribution(extra.delivery)
	out.SimulatedDecisionMS = distribution(append(decisions, extra.review...))
	all := append(append(warm, steady...), extra.work...)
	if !baseline {
		start := time.Now()
		check(t, l.svc.KillSwitch(t.Context(), l.tenant, "jo", "gate", "robot"))
		out.PauseMS = ms(time.Since(start))
		if got := l.send(t.Context(), fresh("robot", "lookup")); got != "not_permitted" {
			t.Fatalf("paused runtime returned %s", got)
		}
		all = append(all, l.execute(t, fresh("desk", "lookup")))
	}
	out.VerifiedCalls = len(all)
	l.drain(t, r)
	times, err := l.evidence(t).verify(all)
	out.summarize(steady, cutoff, times)
	if err != nil {
		t.Fatalf("%v, counts %+v", err, out.Routes)
	}
	start := time.Now()
	out.AuditEvents = l.verifyTrail(t)
	out.VerifyMS = ms(time.Since(start))
	l.cleanupHistory(t, &out, steady[1].call)
	raw, err := json.MarshalIndent(out, "", "  ")
	check(t, err)
	check(t, os.WriteFile(os.Getenv("CAPACITY_OUTPUT"), append(raw, '\n'), 0600))
}
