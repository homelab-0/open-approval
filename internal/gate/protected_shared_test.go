package gate_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	sa "github.com/homelab-0/open-approval/sessionauthority"
	"github.com/homelab-0/open-approval/shared"
)

const (
	connector = "spiffe://example.org/connector"
	authority = "spiffe://example.org/session"
)

type sharedActor struct {
	session sa.Session
	client  *shared.Client
	intent  sa.Intent
	login   []byte
}
type sharedStack struct {
	gate  *gate.Protected
	admin []byte
	*protectedLab
	endpoint  string
	gateway   *http.Client
	actors    map[string]*sharedActor
	attempts  sync.Map
	ended     sync.Map
	outage    atomic.Bool
	afterSend atomic.Pointer[func()]
}

func (l *protectedLab) login(t *testing.T, name string) []byte {
	t.Helper()
	hash := sha256.Sum256([]byte(name))
	if _, err := l.db.Exec(t.Context(), `INSERT INTO sessions(token_hash,issuer,subject,person_id,created_at,last_seen_at,auth_time,expires_at,role_epoch)
 SELECT $1,'https://issuer.example.org',$2,person_id,now(),now(),now(),now()+interval '1 hour',$3 FROM people WHERE handle=$4`, hash[:], name+"-subject", l.tenant.RoleEpoch, name); err != nil {
		t.Fatal(err)
	}
	return hash[:]
}

func (l *protectedLab) delegate(t *testing.T, name string, admin, login []byte) string {
	t.Helper()
	ctx := t.Context()
	agents := func() policy.Agent {
		list, err := l.tenant.Agents(ctx, l.db, name, "tools", name, clock.Real{})
		if err != nil || len(list) != 1 {
			t.Fatal(name, list, err)
		}
		return list[0]
	}
	proposal := policy.AssignmentChange{SessionHash: admin, IdleTimeout: time.Hour, Integration: "tools", RuntimeID: name, Revision: 1, Generation: agents().Generation, Operation: "propose",
		Ceiling: policy.Write, Actions: []string{"crm.lookup", "crm.edit", "crm.review"}, Days: 2}
	if err := l.tenant.ChangeAssignment(ctx, l.db, clock.Real{}, "jo", proposal); err != nil {
		t.Fatal("propose", err)
	}
	a := agents()
	accept := policy.AssignmentChange{SessionHash: login, IdleTimeout: time.Hour, Integration: "tools", RuntimeID: name, Revision: 1, Generation: a.Generation, Operation: "accept", Reference: a.Proposal.ID}
	if err := l.tenant.ChangeAssignment(ctx, l.db, clock.Real{}, name, accept); err != nil {
		t.Fatal("accept", err)
	}
	return agents().Active.ID.String()
}

func (l *protectedLab) consent(t *testing.T, name string, login []byte) {
	t.Helper()
	ctx := t.Context()
	c, err := l.tenant.Control(ctx, l.db, clock.Real{}, name, "tools", name)
	if err != nil {
		t.Fatal(err)
	}
	consent := policy.ControlChange{SessionHash: login, Operation: "consent", Integration: "tools", RuntimeID: name, Revision: 1, Generation: c.Generation, ConsentRevision: c.ConsentRevision,
		Account: "sample", Days: 1, Reference: c.Request.ID, PolicyVersion: l.tenant.Version().Number, Terms: []policy.DirectPermission{{Connection: "crm", Action: "crm.edit", Permission: policy.Write}}}
	if err = l.tenant.ChangeControl(ctx, l.db, clock.Real{}, name, consent); err != nil {
		t.Fatal("consent", err)
	}
}

func sharedDocument() string {
	prefix, rest, _ := strings.Cut(enrolledPolicy, "    report:")
	binding, rules, _ := strings.Cut(rest, "rules:\n")
	binding = strings.Replace(binding, "type: automation", "type: personal\n      person: report", 1)
	binding += `        gateway_spiffe_id: spiffe://example.org/connector
        gateway_route: report
        interactive:
          authority: spiffe://example.org/session
          issuer: https://chat.example.org
          client_id: assistant
          subject: report-chat
`
	var runtimes, policies string
	for _, name := range []string{"sam", "pat"} {
		runtimes += "    " + name + ":" + strings.ReplaceAll(binding, "report", name)
		policies += strings.ReplaceAll(strings.ReplaceAll(rules, "report", name), "  - id: ", "  - id: "+name+"-")
	}
	return prefix + runtimes + "rules:\n" + policies
}

func (l *sharedStack) lookup(_ context.Context, session, attempt uuid.UUID) (sa.Status, error) {
	if l.outage.Load() {
		return sa.Status{}, sa.ErrUnavailable
	}
	for _, a := range l.actors {
		if a.session.ID == session {
			_, ended := l.ended.Load(session)
			v, _ := l.attempts.Load(attempt)
			record, _ := v.(sa.Attempt)
			return sa.Status{Session: a.session, Attempt: record, Ended: ended}, nil
		}
	}
	return sa.Status{}, shared.ErrRefused
}

func awaitIdentity(t *testing.T, ready func() bool) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(end) {
			t.Fatal("Workload API not ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newEnrolledShared(t *testing.T) *sharedStack {
	t.Helper()
	l := &sharedStack{actors: map[string]*sharedActor{}}
	ctx := t.Context()
	ca := spiffetest.NewCA(t)
	socket := func(id string) string {
		return spiffetest.Start(t, ca.Issue(t, id, time.Now().Add(time.Hour))).Endpoint
	}
	auth, err := sa.New(ctx, socket(authority), authority, serviceID, l.lookup)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(auth.Close)
	awaitIdentity(t, auth.Ready)
	host := httptest.NewUnstartedServer(auth)
	host.Listener = tls.NewListener(host.Listener, auth.ServerTLS())
	host.Start()
	t.Cleanup(host.Close)
	service := testIdentity(t, ca, serviceID, gateID)
	verifier, err := approval.NewSessionAuthority(service, authority, "https://"+host.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Close)
	peers := []string{connector, "spiffe://example.org/sam", "spiffe://example.org/pat"}
	g := testIdentity(t, ca, gateID, peers...)
	gateway := testIdentity(t, ca, connector, gateID)
	cfg, err := gateway.ClientTLS(gateID)
	if err != nil {
		t.Fatal(err)
	}
	l.gateway = &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
	t.Cleanup(l.gateway.CloseIdleConnections)
	l.protectedLab = operationStack(t, sharedDocument(), service, g, verifier, "sam", "pat")
	admin := l.login(t, "jo")
	l.admin = admin
	var bindings string
	for _, name := range []string{"sam", "pat"} {
		login := l.login(t, name)
		ref := l.delegate(t, name, admin, login)
		l.consent(t, name, login)
		bindings += strings.ReplaceAll(dedicatedBinding, "report", name) +
			"    delegation_id: " + ref + "\n    gateway_spiffe_id: " + connector + "\n    gateway_route: " + name + "\n"
		l.actors[name] = &sharedActor{session: sa.Session{ID: uuid.New(), Issuer: "https://chat.example.org", ClientID: "assistant", Subject: name + "-chat", Expires: time.Now().Add(time.Hour)},
			login: login, intent: sa.Intent{Tenant: "example", Integration: "tools", Origin: "spiffe://example.org/" + name, Gate: gateID, Audience: serviceID, Binding: name + "s", Revision: 1, Delegation: ref,
				Gateway: connector, GatewayRoute: name, Operation: "authorizations", Invocation: sa.Invocation{Runtime: name, Connection: "crm", Account: "sample", Action: "crm.edit", Permission: "write"}, EffectivePermission: "write"}}
	}
	l.provider.respond = func(w http.ResponseWriter, _ *http.Request, id string) {
		if hook := l.afterSend.Load(); hook != nil {
			(*hook)()
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: %s\n\ndata: %s\n\n", `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"private-progress"}}`,
			fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"synthetic-answer"}]}}`, id))
	}
	p, endpoint := l.start(t, l.handler, bindings, peers...)
	l.endpoint = endpoint
	l.gate = p
	if !p.Ready(ctx) {
		t.Fatal("shared routes not ready")
	}
	for _, a := range l.actors {
		c, err := shared.NewClient(ctx, socket(a.intent.Origin), a.intent.Origin, gateID, endpoint)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		awaitIdentity(t, c.Ready)
		a.client = c
	}
	return l
}

func (l *sharedStack) prepare(t *testing.T, name, key string) *shared.Pending {
	t.Helper()
	a := l.actors[name]
	intent := a.intent
	intent.Key = key
	pending, err := shared.Prepare(a.session, intent, json.RawMessage(`{"contact":"sample"}`))
	if err != nil {
		t.Fatal(err)
	}
	l.attempts.Store(pending.Attempt().ID, pending.Attempt())
	return pending
}

func (l *sharedStack) offer(t *testing.T, name string, pending *shared.Pending) string {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edit","arguments":%s}}`, pending.Arguments())
	status, reply := protectedPost(t, l.gateway, l.endpoint+"/shared/"+name+"/mcp", body)
	var out struct {
		Result struct{ Content []struct{ Text string } }
	}
	if status != 200 || json.Unmarshal([]byte(reply), &out) != nil || len(out.Result.Content) != 1 || uuid.Validate(out.Result.Content[0].Text) != nil ||
		strings.Contains(reply, "synthetic-answer") || strings.Contains(reply, "approval") {
		t.Fatal("expected only challenge", status, reply)
	}
	return out.Result.Content[0].Text
}

func TestEnrolledShared(t *testing.T) {
	l := newEnrolledShared(t)
	for n, name := range []string{"sam", "pat"} {
		pending := l.prepare(t, name, uuid.NewString())
		challenge := l.offer(t, name, pending)
		if l.provider.calls.Load() != int64(n) {
			t.Fatal("offer executed a tool")
		}
		got, err := pending.Confirm(t.Context(), l.actors[name].client, challenge)
		if err != nil || !strings.Contains(string(got), "synthetic-answer") || l.provider.calls.Load() != int64(n+1) {
			t.Fatal(name, string(got), err, l.provider.calls.Load())
		}
		if _, err = pending.Confirm(t.Context(), l.actors[name].client, challenge); err == nil {
			t.Fatal("confirmation reused")
		}
	}
	var sessions int
	err := l.db.QueryRow(t.Context(), `SELECT count(DISTINCT originating_session) FROM authorizations WHERE gate_id=$1 AND source='policy'
        AND direct_consent_id IS NOT NULL AND outcome='executed'`, gateID).Scan(&sessions)
	if err != nil || sessions != 2 {
		t.Fatal(sessions, err)
	}
}

func TestEnrolledSharedPauseAndResume(t *testing.T) {
	l := newEnrolledShared(t)
	ctx := t.Context()
	old := l.prepare(t, "sam", uuid.NewString())
	challenge := l.offer(t, "sam", old)
	if err := l.svc.KillSwitch(ctx, l.tenant, "jo", "tools", "sam"); err != nil {
		t.Fatal(err)
	}
	if !l.gate.Ready(ctx) {
		t.Error("one paused Runtime removed the shared Gate from service")
	}
	for _, tc := range []struct {
		name string
		want int
	}{{"sam", 503}, {"pat", 200}} {
		status, _ := protectedPost(t, l.gateway, l.endpoint+"/shared/"+tc.name+"/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		if status != tc.want {
			t.Errorf("discovery for %s returned %d", tc.name, status)
		}
	}
	other := l.prepare(t, "pat", uuid.NewString())
	independent, err := other.Confirm(ctx, l.actors["pat"].client, l.offer(t, "pat", other))
	if err != nil || !strings.Contains(string(independent), "synthetic-answer") {
		t.Fatal(string(independent), err)
	}
	view, err := l.tenant.Control(ctx, l.db, clock.Real{}, "jo", "tools", "sam")
	if err != nil {
		t.Fatal(err)
	}
	if err = l.tenant.ChangeControl(ctx, l.db, clock.Real{}, "jo", policy.ControlChange{SessionHash: l.admin, Integration: "tools", RuntimeID: "sam", Operation: "resume", Revision: 1, Generation: view.Generation, ConsentRevision: view.ConsentRevision, PolicyVersion: l.tenant.Version().Number}); err != nil {
		t.Fatal(err)
	}
	got, err := old.Confirm(ctx, l.actors["sam"].client, challenge)
	if err != nil || !strings.Contains(string(got), "not_permitted") || l.provider.calls.Load() != 1 {
		t.Fatal("pre-pause challenge", string(got), err, l.provider.calls.Load())
	}
	next := l.prepare(t, "sam", uuid.NewString())
	fresh, err := next.Confirm(ctx, l.actors["sam"].client, l.offer(t, "sam", next))
	if err != nil || !strings.Contains(string(fresh), "synthetic-answer") || l.provider.calls.Load() != 2 {
		t.Fatal(string(fresh), err)
	}
}

func TestEnrolledSharedSession(t *testing.T) {
	l := newEnrolledShared(t)
	sam := l.actors["sam"]
	check := func(name, key, want string, calls int64) {
		t.Helper()
		pending := l.prepare(t, name, key)
		got, err := pending.Confirm(t.Context(), l.actors[name].client, l.offer(t, name, pending))
		body := string(got)
		if err != nil || !strings.Contains(body, want) || l.provider.calls.Load() != calls || strings.Contains(body, "private-progress") ||
			strings.Contains(body, "synthetic-answer") != (want == "synthetic-answer") {
			t.Fatal(name, want, body, err, l.provider.calls.Load())
		}
	}
	// The connector cannot switch the originating connection or the
	// Session Authority's binding of an Attempt to a specific Person.
	pending := l.prepare(t, "sam", uuid.NewString())
	if _, err := pending.Confirm(t.Context(), sam.client, l.offer(t, "pat", pending)); err == nil {
		t.Fatal("crossed shared routes")
	}
	other := l.prepare(t, "pat", uuid.NewString())
	alternate := pending.Attempt()
	alternate.SessionID = l.actors["pat"].session.ID
	l.attempts.Store(alternate.ID, alternate)
	if got, err := pending.Confirm(t.Context(), sam.client, l.offer(t, "sam", pending)); err != nil || !strings.Contains(string(got), "not_permitted") {
		t.Fatal(string(got), err)
	}
	if _, err := other.Confirm(t.Context(), sam.client, l.offer(t, "pat", other)); err == nil {
		t.Fatal("wrong Runtime confirmed")
	}
	l.outage.Store(true)
	check("sam", uuid.NewString(), "approval_unavailable", 0)
	l.outage.Store(false)
	key := uuid.NewString()
	check("sam", key, "synthetic-answer", 1)
	check("pat", key, "not_permitted", 1)
	check("sam", key, "result_unavailable", 1)

	end := func() { l.ended.Store(sam.session.ID, true) }
	l.afterSend.Store(&end)
	check("sam", uuid.NewString(), "result_unavailable", 2)
	l.afterSend.Store(nil)
	l.ended.Delete(sam.session.ID)
	check("sam", uuid.NewString(), "not_permitted", 2)
	check("pat", uuid.NewString(), "synthetic-answer", 3)
	var recorded int
	if err := l.db.QueryRow(t.Context(), "SELECT count(*) FROM authorizations WHERE originating_session=$1 AND outcome='executed' AND replay_blocked", sam.session.ID).Scan(&recorded); err != nil || recorded != 2 {
		t.Fatal(recorded, err)
	}
}

func TestEnrolledSharedInput(t *testing.T) {
	l := newEnrolledShared(t)
	sam := l.actors["sam"]
	intent := sam.intent
	intent.Key = uuid.NewString()
	if _, err := shared.Prepare(sam.session, intent, json.RawMessage(`{"nested":[{"approval_token":"private-marker"}]}`)); err == nil {
		t.Error("trusted backend accepted a provider approval field")
	}
	msg := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edit","arguments":{"oa_ref":%q,"approval_token":"private-marker"}}}`, uuid.NewString())
	status, got := protectedPost(t, l.gateway, l.endpoint+"/shared/sam/mcp", msg)
	if status != 403 || strings.Contains(got, "private-marker") || l.provider.calls.Load() != 0 {
		t.Fatal(status, got)
	}
}
