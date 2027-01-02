package httpx

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/clock"
)

// RegisterEvidence adds database gauges to the service metrics listener.
// All label values are constants. Never derive a label from an audit field.
func RegisterEvidence(reg prometheus.Registerer, pool *pgxpool.Pool, clk clock.Clock, stdout bool) {
	reg.MustRegister(&evidenceCollector{pool, clk, stdout})
}

type evidenceCollector struct {
	pool   *pgxpool.Pool
	clk    clock.Clock
	stdout bool
}

var (
	allowed       = prometheus.NewDesc("open_approval_authorizations_last_5m", "Committed authorizations in the last five minutes across replicas.", []string{"source"}, nil)
	refused       = prometheus.NewDesc("open_approval_refusals_last_5m", "Audited refusals in the last five minutes, excluding pending reviews.", []string{"stage"}, nil)
	unknown       = prometheus.NewDesc("open_approval_unsettled_writes", "Dispatched writes with unknown or overdue outcomes awaiting settlement.", []string{"source"}, nil)
	lagEvents     = prometheus.NewDesc("open_approval_audit_export_lag_events", "Retained events awaiting stdout export across all audit chains.", nil, nil)
	scrapeSuccess = prometheus.NewDesc("open_approval_evidence_scrape_success", "Whether the last scrape could read all enabled evidence gauges.", nil, nil)
)

func (c *evidenceCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- allowed
	ch <- refused
	ch <- unknown
	ch <- scrapeSuccess
	if c.stdout {
		ch <- lagEvents
	}
}

func (c *evidenceCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	gauge := func(d *prometheus.Desc, value int64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, float64(value), labels...)
	}
	e, err := audit.ReadEvidence(ctx, c.pool, c.clk.Now())
	if err != nil {
		gauge(scrapeSuccess, 0)
		return
	}
	gauge(allowed, e.Policy, "policy")
	gauge(allowed, e.Grant, "grant")
	gauge(refused, e.AuthorizationRefused, "authorization")
	gauge(refused, e.RequestRefused, "request")
	gauge(refused, e.DecisionRefused, "decision")
	gauge(unknown, e.PolicyUnknown, "policy")
	gauge(unknown, e.GrantUnknown, "grant")
	if c.stdout {
		lag, err := audit.ExportLag(ctx, c.pool, nil)
		if err != nil {
			gauge(scrapeSuccess, 0)
			return
		}
		gauge(lagEvents, lag)
	}
	gauge(scrapeSuccess, 1)
}
