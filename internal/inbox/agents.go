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
	Agents          []policy.Agent
	Limits          policy.DelegationLimits
	Source          string
	Query           string
	Total           int
	Single          bool
	PolicyVersion   int64
	RuntimeRevision int64
	Recent          bool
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
			fields := []string{a.ID, a.Name, a.Integration, a.Person, v.view().PersonLabel(a.Person)}
			if b := a.Workload; b != nil {
				fields = append(fields, b.Origin, b.ID, b.Route, b.Gateway, b.GatewayRoute, a.GateID)
			}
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
		PolicyVersion: v.tenant.Version().Number, RuntimeRevision: v.tenant.RuntimeRevision, Recent: v.authenticatedSince(s.Clock.Now().Add(-recentAuth)),
		shellPage: shellPage{Title: "Agents", Nav: "agents", Viewer: v.view(), NeedsCount: s.needsCount(r, v)},
		Agents:    agents, Limits: v.tenant.Delegation, Source: filepath.Base(v.tenant.Version().Source),
	})
}

func (s *server) changeControl(w http.ResponseWriter, r *http.Request, v *viewer) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	ch := policy.ControlChange{SessionHash: v.tokenHash, Integration: r.PathValue("integration"), RuntimeID: r.PathValue("runtime"), Operation: r.PathValue("operation")}
	if err := r.ParseForm(); err != nil || !parseControl(r.PostForm, &ch) {
		s.assignmentError(w, policy.ErrAssignment)
		return
	}
	next := "/agents/" + ch.Integration + "/" + ch.RuntimeID
	if ch.Operation == "reauth" {
		c, err := v.tenant.Control(r.Context(), s.Pool, s.Clock, v.person.Handle, ch.Integration, ch.RuntimeID)
		if err != nil {
			s.assignmentError(w, err)
			return
		}
		if len(c.Offers()) == 0 {
			s.assignmentError(w, policy.ErrAssignment)
			return
		}
		p, err := s.identity.discover(r.Context())
		if err != nil {
			s.signInUnavailable(w, err)
			return
		}
		// A fresh sign-in returns to the terms. Never submit consent as
		// a side effect of completing authentication.
		s.beginSignIn(w, r, p, next, recentAuth)
		return
	}
	if err := v.tenant.ChangeControl(r.Context(), s.Pool, s.Clock, v.person.Handle, ch); err != nil {
		s.assignmentError(w, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func parseControl(f map[string][]string, ch *policy.ControlChange) bool {
	for name, values := range f {
		if len(values) != 1 && name != "term" {
			return false
		}
		var err error
		switch {
		case name == "revision":
			ch.Revision, err = strconv.ParseInt(values[0], 10, 64)
		case name == "generation":
			ch.Generation, err = strconv.ParseInt(values[0], 10, 64)
		case (ch.Operation == "consent" || ch.Operation == "withdraw") && name == "consent_revision":
			ch.ConsentRevision, err = strconv.ParseInt(values[0], 10, 64)
		case (ch.Operation == "consent" || ch.Operation == "withdraw") && name == "reference":
			ch.Reference, err = uuid.Parse(values[0])
			if ch.Reference == uuid.Nil {
				return false
			}
		case ch.Operation == "consent" && name == "policy_version":
			ch.PolicyVersion, err = strconv.ParseInt(values[0], 10, 64)
		case ch.Operation == "consent" && name == "days":
			ch.Days, err = strconv.Atoi(values[0])
		case ch.Operation == "consent" && name == "account":
			ch.Account = values[0]
		case ch.Operation == "consent" && name == "term":
			// Only the connection can contain a slash. The service checks
			// each complete tuple against current offers under lock.
			for _, value := range values {
				parts := strings.SplitN(value, "/", 3)
				if len(parts) != 3 {
					return false
				}
				ch.Terms = append(ch.Terms, policy.DirectPermission{Permission: policy.Permission(parts[0]), Action: parts[1], Connection: parts[2]})
			}
		default:
			return false
		}
		if err != nil {
			return false
		}
	}
	return ch.Generation > 0 && ch.Revision > 0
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
