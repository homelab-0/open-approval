// Package httpx holds the HTTP plumbing every open-approval listener shares:
// request ids, access logs, metrics, panic recovery and RFC 9457 problems.
package httpx

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
)

type ctxKey int

const (
	requestIDKey ctxKey = iota
	routeKey
	attrsKey
)

// Metrics are the HTTP metrics shared by every listener.
type Metrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

// NewMetrics registers the HTTP metrics on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "open_approval_http_requests_total",
			Help: "HTTP requests served, by listener, route pattern and status.",
		}, []string{"listener", "route", "status"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "open_approval_http_request_duration_seconds",
			Help:    "HTTP request duration, by listener and route pattern.",
			Buckets: prometheus.DefBuckets,
		}, []string{"listener", "route"}),
	}
	reg.MustRegister(m.requests, m.duration)
	return m
}

// Wrap gives every request an id, recovers panics as 503 problems (failing
// closed), records metrics and writes one access-log line.
func Wrap(next http.Handler, listener string, log *slog.Logger, m *Metrics) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := uuid.NewString()
		route := new(string)
		attrs := &logAttrs{}
		ctx := context.WithValue(r.Context(), requestIDKey, id)
		ctx = context.WithValue(ctx, routeKey, route)
		ctx = context.WithValue(ctx, attrsKey, attrs)
		w.Header().Set("X-Request-Id", id)
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}

		defer func() {
			if p := recover(); p != nil {
				log.Error("panic serving request", "request_id", id, "listener", listener, "error", panicString(p))
				if !sw.wrote {
					WriteProblem(sw, http.StatusServiceUnavailable, "unavailable", "The service could not decide.", nil)
				}
			}
			pattern := *route
			if pattern == "" {
				pattern = "unmatched"
			}
			status := strconv.Itoa(sw.status)
			m.requests.WithLabelValues(listener, pattern, status).Inc()
			m.duration.WithLabelValues(listener, pattern).Observe(time.Since(start).Seconds())
			args := []any{
				"request_id", id, "listener", listener, "method", r.Method,
				"route", pattern, "status", sw.status,
				"duration_ms", time.Since(start).Milliseconds(),
			}
			args = append(args, attrs.list...)
			log.Info("request", args...)
		}()
		next.ServeHTTP(sw, r.WithContext(ctx))
	})
}

// RecordRoute notes the matched route pattern for logs and metrics. Call it
// from inside a ServeMux handler, where r.Pattern is set.
func RecordRoute(r *http.Request) { SetRoute(r.Context(), r.Pattern) }

// SetRoute notes a route template, such as "GET /v1/approval-requests/{id}",
// for logs and metrics. Never pass a raw path.
func SetRoute(ctx context.Context, pattern string) {
	if p, ok := ctx.Value(routeKey).(*string); ok {
		*p = pattern
	}
}

// AddLogAttrs adds allowlisted attributes to the request's access-log line.
func AddLogAttrs(ctx context.Context, args ...any) {
	if a, ok := ctx.Value(attrsKey).(*logAttrs); ok {
		a.list = append(a.list, args...)
	}
}

// RequestID returns the request's id.
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey).(string)
	return id
}

type logAttrs struct{ list []any }

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

// Unwrap lets http.ResponseController reach the connection, to flush a stream.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.wrote = true
	}
	return w.ResponseWriter.Write(b)
}

func panicString(p any) string {
	if err, ok := p.(error); ok {
		return err.Error()
	}
	if s, ok := p.(string); ok {
		return s
	}
	return "panic"
}

// ProblemTypePrefix prefixes every problem's type URI.
const ProblemTypePrefix = "urn:open-approval:problem:"

var titles = map[string]string{
	"approval_pending":     "Approval pending",
	"approval_denied":      "Approval denied",
	"outcome_unsettled":    "Outcome unsettled",
	"result_unavailable":   "Result unavailable",
	"no_matching_rule":     "No matching rule",
	"denied_by_rule":       "Denied by rule",
	"no_eligible_reviewer": "No eligible reviewer",
	"unknown_runtime":      "Unknown runtime",
	"runtime_disabled":     "Runtime disabled",
	"too_many_pending":     "Too many pending requests",
	"unavailable":          "Unavailable",
	"unauthorized":         "Unauthorized",
	"invalid_request":      "Invalid request",
	"not_found":            "Not found",
	"idempotency_conflict": "Idempotency conflict",
	"outcome_reported":     "Outcome already reported",
}

// WriteProblem writes an RFC 9457 problem. extra adds extension members.
func WriteProblem(w http.ResponseWriter, status int, code, detail string, extra map[string]any) {
	body := map[string]any{
		"type":   ProblemTypePrefix + code,
		"title":  titles[code],
		"status": status,
		"code":   code,
	}
	if detail != "" {
		body["detail"] = detail
	}
	for k, v := range extra {
		body[k] = v
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// WriteJSON writes a JSON body.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
