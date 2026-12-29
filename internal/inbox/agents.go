package inbox

import (
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/policy"
)

type agentsPage struct {
	shellPage
	Agents []policy.Agent
	Limits policy.DelegationLimits
	Source string
	Query  string
	Total  int
	Single bool
}

func (s *server) agentsPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	integration, id := r.PathValue("integration"), r.PathValue("runtime")
	agents, err := v.tenant.Agents(r.Context(), s.Pool, v.person.Handle, integration, id, s.Clock)
	if err != nil {
		s.assignmentError(w, err)
		return
	}
	single := id != ""
	if single && len(agents) != 1 {
		s.problem(w, http.StatusNotFound, "no-agent", "Agent unavailable", "Check your access or return to the Agents page.")
		return
	}
	total := len(agents)
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if !single && query != "" {
		needle := strings.ToLower(query)
		agents = slices.DeleteFunc(agents, func(a policy.Agent) bool {
			fields := []string{a.ID, a.Name, a.Integration, a.Person, a.Workload.Origin, a.Workload.ID, a.Workload.Route, a.Workload.Gateway, a.Workload.GatewayRoute, a.GateID}
			for _, value := range fields {
				if strings.Contains(strings.ToLower(value), needle) {
					return false
				}
			}
			return true
		})
	}
	s.render(w, "agents", agentsPage{
		Query: query, Total: total, Single: single,
		shellPage: shellPage{Title: "Agents", Nav: "agents", Viewer: v.view(), NeedsCount: s.needsCount(r, v)},
		Agents:    agents, Limits: v.tenant.Delegation, Source: filepath.Base(v.tenant.Version().Source),
	})
}

func (s *server) changeAssignment(w http.ResponseWriter, r *http.Request, v *viewer) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		s.assignmentError(w, policy.ErrAssignment)
		return
	}
	f := r.PostForm
	ch := policy.AssignmentChange{SessionHash: v.tokenHash, IdleTimeout: s.Sessions.IdleTimeout, Integration: r.PathValue("integration"), RuntimeID: r.PathValue("runtime"), Operation: r.PathValue("operation")}
	for name, values := range f {
		allowed := name == "revision" || name == "generation" || name == "reference" ||
			(ch.Operation == "propose" || ch.Operation == "narrow") && (name == "action" || name == "ceiling") ||
			ch.Operation == "propose" && name == "days"
		if !allowed || len(values) > 1 && name != "action" {
			s.assignmentError(w, policy.ErrAssignment)
			return
		}
	}
	ch.Revision, _ = strconv.ParseInt(f.Get("revision"), 10, 64)
	ch.Generation, _ = strconv.ParseInt(f.Get("generation"), 10, 64)
	ch.Reference, _ = uuid.Parse(f.Get("reference"))
	ch.Days, _ = strconv.Atoi(f.Get("days"))
	ch.Ceiling = policy.Permission(f.Get("ceiling"))
	ch.Actions = f["action"]
	if err := v.tenant.ChangeAssignment(r.Context(), s.Pool, s.Clock, v.person.Handle, ch); err != nil {
		s.assignmentError(w, err)
		return
	}
	http.Redirect(w, r, "/agents", http.StatusSeeOther)
}

func (s *server) assignmentError(w http.ResponseWriter, err error) {
	if errors.Is(err, policy.ErrAssignment) {
		s.refused(w, http.StatusForbidden, "assignment-refused", "Assignment unavailable", "Check your access and review the current assignment before trying again.", "/agents")
		return
	}
	s.unavailable(w, err)
}
