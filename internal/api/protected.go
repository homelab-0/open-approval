package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/workload"
)

// ProtectedHandler is mounted only on the workload listener. Authentication
// is repeated against the actual TLS connection after blocking operations.
func ProtectedHandler(d Deps, v workload.Verifier, audience string) http.Handler {
	s := server{d}
	return workload.Require(v, func(w http.ResponseWriter, r *http.Request, peer workload.Peer) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == "GET" && r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		i, ok := d.Policies.Current().IntegrationByGate(peer.ID)
		op, v2 := strings.CutPrefix(r.URL.Path, "/v2/")
		if !ok && op != "outcomes" || !v2 || r.Method != "POST" || r.URL.RawQuery != "" {
			http.Error(w, "protected operations unavailable", http.StatusServiceUnavailable)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			http.Error(w, "invalid protected request", http.StatusForbidden)
			return
		}
		verify := func() bool { p, err := v.VerifyPeer(r.TLS); return err == nil && p.ID == peer.ID }
		if d.Service.ProtectedOperationsEnabled() {
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) == nil && (fields["capability"] != nil || op == "attempts") {
				s.protectedOperation(w, r, peer.ID, audience, i, op, raw, verify)
				return
			}
		}
		if op == "ready" {
			var route protected.Route
			if protected.Decode(raw, &route) != nil || !d.Service.WorkloadReady(r.Context(), i, &route) || !verify() {
				http.Error(w, "protected operations unavailable", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var out protected.Reply
		if op == "outcomes" {
			var report protected.Outcome
			if protected.Decode(raw, &report) != nil {
				http.Error(w, "invalid protected report", http.StatusForbidden)
				return
			}
			err = d.Service.ProtectedOutcome(r.Context(), d.Policies.Current(), peer.ID, report, verify)
			if err == nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		} else {
			var c protected.Call
			if protected.Decode(raw, &c) != nil || !c.Valid(audience, op) {
				http.Error(w, "invalid protected request", http.StatusForbidden)
				return
			}
			out, err = d.Service.Protected(r.Context(), i, op, c, verify)
		}
		switch {
		case errors.Is(err, approval.ErrOperationConflict):
			http.Error(w, "protected operation conflict", http.StatusConflict)
		case errors.Is(err, approval.ErrNotPermitted):
			http.Error(w, "protected request refused", http.StatusForbidden)
		case err != nil:
			s.unavailable(w, r, "protected operation failed", err)
		default:
			if out.State != "" {
				out.URL = s.requestURL(out.RequestID)
			}
			httpx.WriteJSON(w, http.StatusOK, out)
		}
	})
}
