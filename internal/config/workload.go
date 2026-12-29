package config

import (
	"net/url"
	"slices"
	"strings"
)

// Workload configures an isolated listener. Peers authorize connections,
// never a Runtime, a Person, or a tool call.
type Workload struct {
	SessionURL, SessionID string
	GateConfig            string
	Addr                  string
	Socket                string
	ID                    string
	Peers                 []string
	ServiceURL            string
	ServiceID             string
}

func (r *reader) workload(gate bool) *Workload {
	c := &Workload{
		SessionURL: r.str("OA_SESSION_AUTHORITY_URL", ""),
		SessionID:  r.str("OA_SESSION_AUTHORITY_ID", ""),
		GateConfig: r.str("OA_PROTECTED_GATE_CONFIG", ""),
		Addr:       r.str("OA_WORKLOAD_ADDR", ""),
		Socket:     r.str("SPIFFE_ENDPOINT_SOCKET", ""),
		ID:         r.str("OA_SPIFFE_ID", ""),
		ServiceURL: r.str("OA_WORKLOAD_SERVICE_URL", ""),
		ServiceID:  r.str("OA_SPIFFE_SERVICE_ID", ""),
	}
	peers := r.str("OA_SPIFFE_PEERS", "")
	// A platform-injected socket alone must not change the command's mode.
	if c.SessionURL == "" && c.SessionID == "" && c.Addr == "" && c.ID == "" && peers == "" && c.ServiceURL == "" && c.ServiceID == "" && c.GateConfig == "" {
		return nil
	}
	if c.Addr == "" || c.ID == "" || peers == "" || c.Socket == "" {
		r.fail("set OA_WORKLOAD_ADDR, OA_SPIFFE_ID, OA_SPIFFE_PEERS and SPIFFE_ENDPOINT_SOCKET together")
	}
	for p := range strings.SplitSeq(peers, ",") {
		c.Peers = append(c.Peers, strings.TrimSpace(p))
	}
	if c.SessionURL != "" || c.SessionID != "" {
		if gate || c.SessionID == "" || c.SessionID == c.ID || slices.Contains(c.Peers, c.SessionID) {
			r.fail("OA_SESSION_AUTHORITY_ID must identify a separate outbound peer on the service")
		}
		c.SessionURL = r.origin("OA_SESSION_AUTHORITY_URL", c.SessionURL)
	}
	if !gate {
		if c.GateConfig != "" {
			r.fail("OA_PROTECTED_GATE_CONFIG is only used by a protected Gate")
		}
		if c.ServiceURL != "" || c.ServiceID != "" {
			r.fail("OA_WORKLOAD_SERVICE_URL and OA_SPIFFE_SERVICE_ID are only used by the Gate")
		}
		return c
	}
	if r.str("OA_GATE_CONFIG", "") != "" || r.str("OA_GATE_ADDR", "") != "" {
		r.fail("a protected Gate cannot also configure OA_GATE_CONFIG or OA_GATE_ADDR")
	}
	if c.ServiceID == "" || slices.Contains(c.Peers, c.ServiceID) || c.ServiceID == c.ID {
		r.fail("OA_SPIFFE_SERVICE_ID must identify a distinct service")
	}
	c.ServiceURL = r.origin("OA_WORKLOAD_SERVICE_URL", c.ServiceURL)
	return c
}

func (r *reader) origin(name, value string) string {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		r.fail("%s must be an HTTPS origin", name)
		return ""
	}
	return "https://" + u.Host
}
