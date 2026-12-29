package app_test

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

func TestIdentityViewCredentialOnly(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	for _, tc := range []struct {
		key, want string
		verified  bool
	}{
		{"label", "Configured label · unverified", false},
		{"reported", "Reported verified by the integration", true},
	} {
		ref := pendingRef(t, gw.Post("/v1/authorizations", onAccount(tc.key, "Example CRM", "sample", tc.verified), tc.key))
		page := b.Get(requestPath(ref))
		if page.Text("account-trust") != tc.want || page.Text("account") != "sample" {
			t.Errorf("unclear provider account source %q", page.Text("connection"))
		}
		if !strings.Contains(page.Text("identity"), "Credential only") || !strings.Contains(page.Text("identity"), "No workload or chat session was verified") || page.Has("assignment-link") || strings.Contains(page.Body, "spiffe://") {
			t.Errorf("missing credential boundary %q", page.Text("identity"))
		}
		if !strings.Contains(b.Get("/").Text("request-"+ref.Id.String()), "Credential only") {
			t.Error("missing credential-only notice in inbox")
		}
	}
}

func TestIdentityViewOriginalStandingAssignment(t *testing.T) {
	doc := strings.Replace(personalPolicy(), "people:", "people:\n  bob: {subject: bob-subject}", 1)
	doc = strings.Replace(doc, "type: personal", "type: personal\n      name: Reporting assistant", 1)
	oa, c := protectedLab(t, doc)
	ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
	path := "/requests/" + reviewStanding(t, c, oa, personalEvidence("ask", ref))
	check := func(oa *oatest.Instance) {
		b := oa.Browser(t)
		b.SignIn("alice-subject")
		p := b.Get(path)
		if p.Status != 200 || p.Text("represented-user") != "alice" || !strings.Contains(p.Text("reviews"), "Approved by sam") || !strings.Contains(p.Text("runtime"), "Reporting assistant") {
			t.Errorf("lost requester or reviewer %q %q", p.Text("runtime"), p.Text("reviews"))
		}
		for _, want := range []string{"Verified workload", "Standing Delegation", dedicatedIdentity, gateIdentity, "reports", "revision 1", ref, "No chat session required"} {
			if !strings.Contains(p.Text("identity"), want) {
				t.Fatalf("missing %s in %q", want, p.Text("identity"))
			}
		}
		if !strings.Contains(b.Get("/").Text("recent"), "Standing Delegation") || strings.Contains(p.Body, dedicatedIdentity+"-other") || p.Text("account-trust") != "Configured label · unverified" {
			t.Fatal("incorrect historical evidence")
		}
	}
	check(oa)
	next := revision(strings.NewReplacer("person: alice", "person: bob", "Reporting assistant", "New assistant", "assignment_revision: 1", "assignment_revision: 2", dedicatedIdentity, dedicatedIdentity+"-other", "binding_id: reports", "binding_id: other").Replace(doc), 2)
	changed := oa.Restart(next)
	check(changed)
	bob := changed.Browser(t)
	bob.SignIn("bob-subject")
	if p := bob.Get("/agents/tools/report"); p.Status != 200 || p.Has("latest-tools-report") || strings.Contains(p.Body, dedicatedIdentity+"<") {
		t.Fatal("new assignment inherited old verification")
	}
	if p := bob.Get(path); p.Status != 404 || strings.Contains(p.Body, ref) {
		t.Fatal("new assignment inherited previous request")
	}
}

func TestIdentityViewSharedSession(t *testing.T) {
	l := newSharedLab(t)
	c := l.runtime(t)
	sam := l.oa.Browser(t)
	sam.SignIn("sam-subject")
	var first string
	for range 2 {
		session := l.login(t, "chat-alice")
		key := uuid.New()
		call := l.prepare(t, session, key)
		var args map[string]string
		if err := json.Unmarshal(call.Arguments(), &args); err != nil {
			t.Fatal(err)
		}
		ch := l.challenge(t, string(call.Arguments()))
		out, err := call.Confirm(t.Context(), c, ch)
		path := regexp.MustCompile(`/requests/[0-9a-f-]{36}`).FindString(string(out))
		if err != nil || path == "" {
			t.Fatal("missing protected request", err)
		}
		page := sam.Get(path)
		for _, part := range []string{"Interactive Delegation", "Verified workload", dedicatedIdentity, gateIdentity, "Shared Tool Gateway", connectorID, "research", "Verified when requested", authorityID, l.ref} {
			if !strings.Contains(page.Text("identity"), part) {
				t.Fatalf("missing %s on %s", part, page.Text("identity"))
			}
		}
		if page.Text("represented-user") != "alice" || page.Text("action") != "crm.lookup" || page.Text("permission") != "read" || !strings.Contains(page.Text("requirements"), "sam") || !page.Has("decision") {
			t.Fatal("missing human, scope or Reviewer")
		}
		tag := page.Text("session-ref")
		list := sam.Get("/")
		if tag == "" || tag == first || !strings.Contains(list.Text("needs"), tag) || !strings.Contains(list.Text("needs"), "Interactive Delegation") {
			t.Fatal("cannot distinguish identical calls in the two sessions")
		}
		first = tag
		for _, forbidden := range []string{session.ID.String(), key.String(), call.Attempt().ID.String(), ch, args["oa_ref"], "chat-alice"} {
			if forbidden == "" || strings.Contains(page.Body+list.Body, forbidden) {
				t.Fatal("disclosed login or proof")
			}
		}
	}
}

func TestIdentityViewEndedSession(t *testing.T) {
	l := newChatLab(t, nil)
	s := l.login(t, "chat-alice")
	request := protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(s, "new"), 200)["request_id"].(string)
	b := l.oa.Browser(t)
	b.SignIn("sam-subject")
	path := "/requests/" + request
	before := b.Get(path)
	if before.Text("evidence-link") != "Workload and session verified" || before.Attr("evidence-link", "href") != "#identity" {
		t.Fatal("missing verification summary before decision")
	}
	l.end(s, true)
	protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(s, "finished"), 403)
	after := b.Get(path)
	if after.Text("evidence-link") != "Session ended" || !strings.Contains(after.Text("session"), "Verified when requested") || !strings.Contains(after.Text("session"), "Session ended") || after.Text("session-ref") != before.Text("session-ref") || after.Has("decision") {
		t.Fatal("session termination erased or overstated evidence")
	}
}

func TestIdentityViewAssignmentAndConsent(t *testing.T) {
	oa, c := protectedLab(t, personalPolicy())
	oa.Issuer.SetProfile("alice-subject", map[string]any{"name": "Alice Example"})
	alice, sam := oa.Browser(t), oa.Browser(t)
	alice.SignIn("alice-subject")
	sam.SignIn("sam-subject")
	const path = "/agents/tools/report"
	before := sam.Get(path)
	if before.Status != 200 || !strings.Contains(before.Text("registration-tools-report"), "No verified requests") || !strings.Contains(before.Text("registration-tools-report"), gateIdentity) {
		t.Fatalf("expected registration without proof, got %d %q", before.Status, before.Text("registration-tools-report"))
	}
	agentForm(t, before, "propose-tools-report").Set("action", "crm.lookup").Set("ceiling", "read").Submit()
	owner := alice.Get(path)
	if !strings.Contains(owner.Text("proposal-tools-report"), "Authorized by sam") || owner.Has("consent-tools-report") {
		t.Fatal("proposal must identify administrator without implying consent")
	}
	active := agentForm(t, owner, "accept-tools-report").Submit()
	ref := active.Text("active-tools-report")
	for _, part := range []string{"Authorized by sam", "Accepted by Alice Example (you)", "Expires", ref} {
		if !strings.Contains(active.Text("consent-tools-report"), part) {
			t.Fatalf("missing consent attribution for %s", part)
		}
	}
	ask := protectedPost(t, c, oa, "authorizations", personalEvidence("new", ref), 200)
	for _, b := range []*oatest.Browser{alice, sam} {
		page := b.Get("/requests/" + ask["request_id"].(string))
		if page.Attr("assignment-link", "href") != path {
			t.Fatalf("no link to matching registration %q", page.Text("identity"))
		}
		card := b.Get(path)
		if card.Attr("latest-tools-report", "href") != "/requests/"+ask["request_id"].(string)+"#identity" || !strings.Contains(card.Text("registration-tools-report"), "Last verified request") || !card.Has("revoke-tools-report") || !card.Has("disable-tools-report") {
			t.Fatal("missing verified registration or controls")
		}
	}
}

func TestIdentityViewRevocationBoundaries(t *testing.T) {
	other := strings.Replace(neighbours, "people:", "admins: [carol]\npeople:", 1)
	l := newChatLab(t, func(doc string) string {
		return strings.NewReplacer("people:", "people:\n  bob: {subject: bob-subject}\n  pat: {subject: pat-subject}", "[[sam]]", "[[sam, pat]]").Replace(doc)
	}, oatest.WithPolicyFile("other.yaml", other))
	s := l.login(t, "chat-alice")
	ask := func(key string) string {
		return protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(s, key), 200)["request_id"].(string)
	}
	request := ask("approval")
	path := "/requests/" + request
	l.approve(t, request)
	pending := protectedPost(t, l.gate, l.oa, "approval-requests", l.operation(s, "another", "approval-requests", ""), 200)["request_id"].(string)
	signIn := func(name string) *oatest.Browser { b := l.oa.Browser(t); b.SignIn(name + "-subject"); return b }
	const assignment = "/agents/tools/report"
	owner, admin := signIn("alice"), signIn("sam")
	p := owner.Get(path)
	if !p.Has("revoke-grant") || !p.Has("revoke-consent") || !admin.Get(path).Has("revoke-consent") {
		t.Fatal("missing distinct withdrawal controls")
	}
	fields := url.Values{"reference": {l.ref}, "revision": {"1"}, "generation": {p.Attr("consent-generation", "value")}}
	for _, who := range []string{"bob", "carol", "pat"} {
		b := signIn(who)
		direct := b.Get(assignment)
		if direct.Status != 404 || strings.Contains(direct.Body, dedicatedIdentity) || strings.Contains(b.Get("/agents?q=research").Body, l.ref) {
			t.Fatal("assignment disclosed to", who)
		}
		r := b.Get(path)
		if who == "pat" {
			if r.Status != 200 || !r.Has("revoke-grant") || r.Has("assignment-link") || r.Has("revoke-consent") {
				t.Fatal("a Reviewer can only revoke the Grant")
			}
		} else if r.Status != 404 || strings.Contains(r.Body, l.ref) || strings.Contains(b.Get("/activity?runtime=report").Body, l.ref) {
			t.Fatal("other Person or Tenant saw request", who)
		}
		for _, op := range []string{"revoke", "disable"} {
			if res := b.PostForm(assignment+"/"+op, fields, p.Origin()); res.Status != 403 {
				t.Fatalf("%s got %d on %s", who, res.Status, op)
			}
		}
	}
	if !strings.Contains(owner.Get(path).Text("grant"), "active") {
		t.Fatal("refusal affected Grant")
	}
	stale := agentForm(t, p, "revoke-consent")
	agentForm(t, admin.Get(assignment), "review-tools-report").Submit()
	if stale.Submit().Status != 403 {
		t.Fatal("stale revision allowed")
	}
	agentForm(t, owner.Get(path), "revoke-consent").Submit()
	closed := admin.Get(path)
	if closed.Has("revoke-consent") || closed.Has("revoke-grant") || !strings.Contains(closed.Text("grant"), "revoked") || !strings.Contains(closed.Text("consent-state"), "revoked") || admin.Get("/requests/"+pending).Text("state") != "Cancelled" {
		t.Fatal("revocation did not withdraw pending and granted work")
	}
}

func TestIdentityViewSharedAudit(t *testing.T) {
	l := newSharedLab(t)
	c := l.runtime(t)
	session := l.login(t, "chat-alice")
	forbidden := []string{"private-answer", "chat-alice", "alice-subject", "provider-only", session.ID.String(), `"oa_ref"`, `"arguments"`, `"challenge"`}
	confirm := func() string {
		key := uuid.New()
		call := l.prepare(t, session, key)
		var args map[string]string
		if err := json.Unmarshal(call.Arguments(), &args); err != nil {
			t.Fatal(err)
		}
		ch := l.challenge(t, string(call.Arguments()))
		forbidden = append(forbidden, key.String(), call.Attempt().ID.String(), ch, args["oa_ref"])
		out, err := call.Confirm(t.Context(), c, ch)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	id := strings.TrimPrefix(regexp.MustCompile(`/requests/[0-9a-f-]{36}`).FindString(confirm()), "/requests/")
	l.approve(t, id)
	if !strings.Contains(confirm(), "private-answer") {
		t.Fatal("missing result")
	}
	admin := l.oa.Browser(t)
	admin.SignIn("sam-subject")
	page := admin.Get("/activity")
	export := admin.Get("/activity/export")
	if export.Status != 200 {
		t.Fatal("missing export")
	}
	for _, secret := range forbidden {
		if secret == "" || strings.Contains(export.Body+page.Body, secret) {
			t.Fatal("exposed proof, profile or private content")
		}
	}
	events := l.oa.AuditEvents()
	var seq float64
	var grant string
	for _, step := range []struct{ kind, actor, label string }{
		{"assignment.authorized", "sam", "Assignment authorized"},
		{"delegation.accepted", "alice", "Consent accepted"},
		{"approval_request.created", "report", "Request opened"},
		{"decision.recorded", "sam", "Decision recorded"},
		{"grant.issued", "sam", "Grant issued"},
		{"authorization.allowed", "report", "Authorization allowed"},
	} {
		evs := eventsOfType(events, step.kind)
		if len(evs) != 1 {
			t.Fatal("expected one", step.kind)
		}
		ev := evs[0]
		data := ev["data"].(map[string]any)
		if ev["actor"].(map[string]any)["id"] != step.actor || ev["requester"] != "report" || ev["represented_user"] != "alice" || ev["seq"].(float64) <= seq {
			t.Fatal("wrong attribution for", step.kind)
		}
		seq = ev["seq"].(float64)
		if step.kind == "grant.issued" {
			grant = ev["grant_id"].(string)
		}
		switch step.kind {
		case "assignment.authorized", "delegation.accepted":
			if data["delegation_id"] != l.ref || data["assignment_revision"] != "1" || data["mode"] != "interactive" {
				t.Fatal("missing delegation history")
			}
		case "decision.recorded", "grant.issued":
			if ev["reviewer"] != "sam" || ev["approval_request_id"] != id {
				t.Fatal("review attributed to wrong person")
			}
		default:
			if ev["approval_request_id"] != id || data["origin"] != dedicatedIdentity || data["gateway"] != connectorID || data["gate"] != gateIdentity || data["delegation_id"] != l.ref {
				t.Fatal("missing chain to assignment")
			}
		}
		if step.kind == "authorization.allowed" && (ev["grant_id"] != grant || ev["authorization_id"] == nil) {
			t.Fatal("authorization disconnected from grant")
		}
		if text := page.Text("ev-" + ev["id"].(string)); !strings.Contains(text, step.label) || !strings.Contains(text, step.actor) {
			t.Errorf("missing readable %s with actor", step.kind)
		}
	}
	if !strings.Contains(page.Text("events"), "revision 1") || !strings.Contains(page.Text("events"), l.ref) || !strings.Contains(page.Text("events"), grant) {
		t.Fatal("Activity missing correlated identifiers")
	}
}

func TestIdentityViewAutomation(t *testing.T) {
	oa, c := protectedLab(t, protectedPolicy)
	req := protectedPost(t, c, oa, "authorizations", evidence("scheduled"), 200)
	admin := oa.Browser(t)
	admin.SignIn("sam-subject")
	p := admin.Get("/requests/" + req["request_id"].(string))
	if p.Text("represented-user") != "No one" || !strings.Contains(p.Text("identity"), "Automation") || p.Has("delegation-id") || p.Has("revoke-consent") || !strings.Contains(p.Text("requirements"), "sam") {
		t.Fatal("automation incorrectly attributed to a human")
	}
	if p := admin.Get("/agents/tools/report"); !p.Has("disable-tools-report") || p.Has("propose-tools-report") || p.Has("revoke-tools-report") || !strings.Contains(p.Text("registration-tools-report"), "No represented user") {
		t.Fatal("automation controls")
	}
	if p := agents(t, oa, "alice"); p.Has("agent-tools-report") {
		t.Fatal("unrelated user saw automation")
	}
	created := eventsOfType(oa.AuditEvents(), "approval_request.created")
	if len(created) != 1 || created[0]["represented_user"] != nil {
		t.Fatal("automation audit attribution")
	}
	data := created[0]["data"].(map[string]any)
	if data["origin"] != dedicatedIdentity || data["gate"] != gateIdentity || data["mode"] != "automation" || data["assignment_revision"] != "1" || data["session_ref"] != nil || data["delegation_id"] != nil || data["account_verification"] != "configured" {
		t.Fatal("incomplete workload history")
	}
}

func TestIdentityViewSharedAssignmentAndWithdrawal(t *testing.T) {
	l := newSharedLab(t)
	l.oa.Issuer.SetProfile("sam-subject", map[string]any{"name": "Sam Example", "roles": []string{"OpenApproval.Admin", "OpenApproval.Reviewer"}})
	sam := l.oa.Browser(t)
	sam.SignIn("sam-subject")
	card := sam.Get("/agents?q=connector")
	for _, part := range []string{authorityID, connectorID, "research", dedicatedIdentity, gateIdentity, "configured label", "No verified requests"} {
		if !strings.Contains(card.Text("registration-tools-report"), part) {
			t.Errorf("registration missing %s", part)
		}
	}
	if strings.Contains(card.Body, "chat-alice") || strings.Contains(card.Body, "alice-subject") {
		t.Fatal("exposed sign-in subject")
	}
	s := l.login(t, "chat-alice")
	p := l.prepare(t, s, uuid.New())
	msg, err := p.Confirm(t.Context(), l.runtime(t), l.challenge(t, string(p.Arguments())))
	path := regexp.MustCompile(`/requests/[a-f0-9-]{36}`).FindString(string(msg))
	if err != nil || path == "" {
		t.Fatal("missing request")
	}
	start := sam.Get(path)
	if !strings.Contains(start.Text("requirements"), "Sam Example (you)") {
		t.Error("review requirements missed the signed-in Reviewer")
	}
	approved := agentForm(t, start, "decision").Set("verdict", "approve").Submit()
	if !strings.Contains(approved.Text("reviews"), "Approved by Sam Example (you)") || !strings.Contains(approved.Text("stable-ids"), "sam") {
		t.Error("missing Reviewer identity or stable handle")
	}
	agentForm(t, approved, "revoke-grant").Submit()
	if p := sam.Get(path); p.Has("revoke-grant") || !p.Has("revoke-consent") || !strings.Contains(p.Text("grant"), "revoked") {
		t.Fatal("withdrawal revoked too much or too little")
	}
	agentForm(t, sam.Get(path), "revoke-consent").Submit()
	events := eventsOfType(l.oa.AuditEvents(), "delegation.revoked")
	if len(events) != 1 || events[0]["actor"].(map[string]any)["id"] != "sam" || events[0]["data"].(map[string]any)["mode"] != "interactive" || strings.Contains(events[0]["reason"].(string), "Standing") {
		t.Fatal("incorrect revocation attribution")
	}
	if p := sam.Get("/activity"); !strings.Contains(p.Text("events"), "Sam Example (you)") || strings.Contains(p.Text("events"), "Standing Delegation") {
		t.Fatal("incorrect interactive event in Activity")
	}
}

func TestIdentityViewPreSnapshotRequest(t *testing.T) {
	oa, c := protectedLab(t, personalPolicy())
	ref := pairRuntime(t, oa, "report", "crm.lookup", "read")
	id := reviewStanding(t, c, oa, personalEvidence("historical", ref))
	// Model a protected request written before migration 21. Such a row
	// has a real Delegation but no record of the original workload IDs.
	if err := oa.AsDatabaseAdmin(`UPDATE protected_requests SET origin=NULL,gate_id=NULL,binding_id=NULL,assignment_revision=NULL,runtime_name=NULL WHERE request_id=$1`, uuid.MustParse(id)); err != nil {
		t.Fatal(err)
	}
	b := oa.Browser(t)
	b.SignIn("sam-subject")
	page := b.Get("/requests/" + id)
	if !strings.Contains(page.Text("identity"), "Evidence unavailable") || !strings.Contains(b.Get("/").Text("recent"), "Evidence unavailable") || strings.Contains(page.Body, dedicatedIdentity) || page.Has("assignment-link") || page.Has("revoke-consent") || !page.Has("revoke-grant") {
		t.Fatal("older requests must not inherit current registration evidence")
	}
	if page.Text("delegation-id") != ref || !strings.Contains(page.Text("identity"), "Standing Delegation") {
		t.Fatal("hiding the historical Delegation makes it impossible to trace")
	}
}
