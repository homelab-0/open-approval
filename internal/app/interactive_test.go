package app_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/oidctest"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	sa "github.com/homelab-0/open-approval/sessionauthority"
)

const authorityID = "spiffe://example.org/ns/chat/sa/sessions"

func interactivePolicy(issuer string) string {
	return strings.Replace(personalPolicy(), "        binding_id: reports", `        binding_id: reports
        interactive:
          authority: `+authorityID+`
          issuer: `+issuer+`
          client_id: chat
          subject: chat-alice`, 1)
}

func TestInteractiveConsent(t *testing.T) {
	oa, c := protectedLab(t, interactivePolicy("https://issuer.example.org"))
	proposal := agentForm(t, agents(t, oa, "sam"), "propose-tools-report").Set("action", "crm.lookup").Set("ceiling", "read").Submit()
	if !proposal.Has("withdraw-tools-report") {
		t.Fatal("missing assignment")
	}
	owner := agents(t, oa, "alice")
	if !strings.Contains(owner.Text("proposal-tools-report"), "Interactive Delegation") || strings.Contains(owner.Text("proposal-tools-report"), "even while signed out") {
		t.Fatal("interactive consent must describe session limits")
	}
	ref := agentForm(t, owner, "accept-tools-report").Submit().Text("active-tools-report")
	if ref == "" {
		t.Fatal("missing interactive consent")
	}
	protectedPost(t, c, oa, "authorizations", personalEvidence("standing", ref), 403)
	if len(eventsOfType(oa.AuditEvents(), "approval_request.created")) != 0 {
		t.Fatal("interactive permission allowed background access")
	}
	unverified := personalEvidence("no-authority", ref)
	unverified["evidence"].(map[string]any)["session_id"] = uuid.NewString()
	protectedPost(t, c, oa, "authorizations", unverified, 403)
	old := revision(strings.Replace(personalPolicy(), "assignment_revision: 1", "assignment_revision: 2", 1), 2)
	if code, _, msg := run(t, upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", old)), "serve"); code == 0 || !strings.Contains(msg, "downgrade") {
		t.Fatal("did not reject changing interactive to standing", msg)
	}
}

// The chat application and inbox have separate OIDC clients on one issuer.
type chatLab struct {
	endpoint    string
	authority   *http.Server
	issuerClock *clock.Fake
	oa          *oatest.Instance
	gate        *http.Client
	ca          *spiffetest.CA
	ref         string
	mu          sync.Mutex
	sessions    map[uuid.UUID]sa.Session
	attempts    map[uuid.UUID]sa.Attempt
	ended       map[uuid.UUID]bool
	remaining   *int
}

func (l *chatLab) lookup(_ context.Context, id, attempt uuid.UUID) (sa.Status, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.sessions[id]
	if !ok {
		return sa.Status{}, errors.New("unknown session")
	}
	if l.remaining != nil {
		if *l.remaining == 0 {
			return sa.Status{}, errors.Join(sa.ErrUnavailable, errors.New("private storage detail"))
		}
		*l.remaining--
	}
	return sa.Status{Session: s, Attempt: l.attempts[attempt], Ended: l.ended[id]}, nil
}

func newChatLab(t *testing.T, change func(string) string, opts ...oatest.Option) *chatLab {
	t.Helper()
	now := clock.NewFake(time.Now().UTC().Truncate(time.Second))
	issuer := oidctest.Start(t, now.Now, oidctest.WithApplication("chat", "fixture-secret"))
	l := &chatLab{ca: spiffetest.NewCA(t), sessions: map[uuid.UUID]sa.Session{}, attempts: map[uuid.UUID]sa.Attempt{}, ended: map[uuid.UUID]bool{}}
	socket := func(id string) string {
		return spiffetest.Start(t, l.ca.Issue(t, id, time.Now().Add(time.Hour))).Endpoint
	}
	h, err := sa.New(t.Context(), socket(authorityID), authorityID, serviceIdentity, l.lookup)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	waitFor(t, h.Ready)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.endpoint = "https://" + ln.Addr().String()
	server := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	l.authority = server
	go func() { _ = server.Serve(tls.NewListener(ln, h.ServerTLS())) }()
	t.Cleanup(func() { _ = server.Close() })
	policy := interactivePolicy(issuer.URL)
	if change != nil {
		policy = change(policy)
	}
	l.oa = oatest.Start(t, policy, append(opts, oatest.WithIssuer(issuer),
		oatest.WithEnv("OA_WORKLOAD_ADDR", "127.0.0.1:0"), oatest.WithEnv("SPIFFE_ENDPOINT_SOCKET", socket(serviceIdentity)),
		oatest.WithEnv("OA_SPIFFE_ID", serviceIdentity), oatest.WithEnv("OA_SPIFFE_PEERS", gateIdentity),
		oatest.WithEnv("OA_SESSION_AUTHORITY_URL", l.endpoint), oatest.WithEnv("OA_SESSION_AUTHORITY_ID", authorityID))...)
	waitFor(t, func() bool { return probe(t, l.oa, "/readyz/identity") == 200 })
	l.gate = identityClient(t, l.ca, gateIdentity, serviceIdentity)
	l.oa.Clock.Advance(now.Now().Sub(l.oa.Clock.Now()))
	l.issuerClock = now
	issuer.SetProfile("sam-subject", map[string]any{"roles": []string{"OpenApproval.Admin", "OpenApproval.Reviewer"}})
	l.ref = pairRuntime(t, l.oa, "report", "crm.lookup", "read")
	return l
}

// Exercise the issuer's code exchange and verified subject, never a login
// name supplied by an MCP client. No tokens leave this trusted backend.
func (l *chatLab) login(t *testing.T, subject string) sa.Session {
	t.Helper()
	ctx := t.Context()
	p, err := oidc.NewProvider(ctx, l.oa.Issuer.URL)
	if err != nil {
		t.Fatal(err)
	}
	conf := oauth2.Config{ClientID: "chat", ClientSecret: "fixture-secret", RedirectURL: "https://chat.example.org/callback", Endpoint: p.Endpoint(), Scopes: []string{oidc.ScopeOpenID}}
	verifier, nonce, state := oauth2.GenerateVerifier(), uuid.NewString(), uuid.NewString()
	u, err := url.Parse(conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)))
	if err != nil {
		t.Fatal(err)
	}
	form := u.Query()
	form.Set("subject", subject)
	browser := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := browser.PostForm(conf.Endpoint.AuthURL, form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	cb, err := res.Location()
	if err != nil || cb.Query().Get("state") != state {
		t.Fatal("bad login callback")
	}
	tok, err := conf.Exchange(ctx, cb.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatal("chat code exchange failed")
	}
	raw, _ := tok.Extra("id_token").(string)
	chat := p.Verifier(&oidc.Config{ClientID: "chat"})
	if _, err := sa.VerifyLogin(ctx, chat, raw, uuid.NewString()); err == nil {
		t.Fatal("accepted a different OIDC login nonce")
	}
	if _, err := sa.VerifyLogin(ctx, p.Verifier(&oidc.Config{ClientID: l.oa.Issuer.ClientID}), raw, nonce); err == nil {
		t.Fatal("accepted a login for the wrong application")
	}
	s, err := sa.VerifyLogin(ctx, chat, raw, nonce)
	if err != nil {
		t.Fatal("chat login rejected")
	}
	l.mu.Lock()
	l.sessions[s.ID] = s
	l.mu.Unlock()
	return s
}

func (l *chatLab) attempt(s sa.Session, key string) map[string]any {
	return l.operation(s, key, "authorizations", "")
}

func (l *chatLab) operation(s sa.Session, key, op, target string) map[string]any {
	b := personalEvidence(key, l.ref)
	intent := sa.Intent{Tenant: "lab", Integration: "tools", Gate: gateIdentity, Audience: serviceIdentity,
		Origin: dedicatedIdentity, Binding: "reports", Revision: 1, Delegation: l.ref, Operation: op, Key: key,
		Invocation: sa.Invocation{Runtime: "report", Connection: "crm", Account: "sample", Action: "crm.lookup", Permission: "read", Digest: oatest.Hash("lookup")}, EffectivePermission: "read"}
	if op == "dispatch" || op == "result" {
		b["authorization_id"] = target
		intent.AuthorizationID = uuid.MustParse(target)
	} else if target != "" {
		b["request_id"] = target
		intent.RequestID = uuid.MustParse(target)
	}
	a := s.Bind(intent, time.Now())
	l.mu.Lock()
	l.attempts[a.ID] = a
	l.mu.Unlock()
	e := b["evidence"].(map[string]any)
	e["session_id"], e["attempt_id"] = s.ID.String(), a.ID.String()
	return b
}

func TestInteractiveAdmission(t *testing.T) {
	l := newChatLab(t, nil)
	alice, bob := l.login(t, "chat-alice"), l.login(t, "chat-bob")
	call := func(body map[string]any, want int) map[string]any {
		return protectedPost(t, l.gate, l.oa, "authorizations", body, want)
	}
	call(l.attempt(bob, "wrong-person"), 403)
	changed := l.attempt(alice, "original")
	changed["key"] = "changed"
	call(changed, 403)
	unknown := l.attempt(alice, "unknown")
	unknown["evidence"].(map[string]any)["session_id"] = uuid.NewString()
	call(unknown, http.StatusForbidden)
	mixed := l.attempt(alice, "mixed")
	mixed["evidence"].(map[string]any)["session_id"] = bob.ID.String()
	call(mixed, 403)
	replaced := l.attempt(alice, "replaced")
	replaced["evidence"].(map[string]any)["attempt_id"] = uuid.NewString()
	call(replaced, 403)
	if len(eventsOfType(l.oa.AuditEvents(), "approval_request.created")) != 0 {
		t.Fatal("unauthorized request")
	}
	eligible := l.attempt(alice, "eligible")
	if call(eligible, 200)["state"] != "pending" {
		t.Fatal("expected review")
	}
	events, err := json.Marshal(l.oa.AuditEvents())
	if err != nil {
		t.Fatal(err)
	}
	for _, sensitive := range []string{alice.Subject, bob.Subject, alice.ID.String(), bob.ID.String(), eligible["evidence"].(map[string]any)["attempt_id"].(string), "id_token", "access_token"} {
		if strings.Contains(string(events), sensitive) || strings.Contains(l.oa.Logs(), sensitive) {
			t.Fatal("raw chat evidence in service output")
		}
	}
}

func (l *chatLab) approve(t *testing.T, request string) {
	t.Helper()
	page := decide(t, l.oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(request)}, "approve")
	if page.Text("state") != "Approved" {
		t.Fatal("expected approval")
	}
}

func TestInteractiveConcurrentIdenticalSessions(t *testing.T) {
	l := newChatLab(t, nil)
	a, b := l.login(t, "chat-alice"), l.login(t, "chat-alice")
	peer := l.oa.Replica()
	waitFor(t, func() bool { return probe(t, peer, "/readyz/identity") == 200 })
	var first, second string
	t.Run("concurrent", func(t *testing.T) {
		t.Run("one", func(t *testing.T) {
			t.Parallel()
			first = protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(a, "one"), 200)["request_id"].(string)
		})
		t.Run("two", func(t *testing.T) {
			t.Parallel()
			second = protectedPost(t, l.gate, peer, "authorizations", l.attempt(b, "two"), 200)["request_id"].(string)
		})
	})
	if first == second || len(eventsOfType(l.oa.AuditEvents(), "approval_request.created")) != 2 {
		t.Fatal("sessions collided")
	}
	for _, op := range []string{"status", "cancel"} {
		protectedPost(t, l.gate, l.oa, op, l.operation(a, op, op, second), 403)
	}
	l.approve(t, first)
	if protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(b, "another"), 200)["request_id"] != second {
		t.Fatal("used a different session's Grant")
	}
	call := func(session sa.Session, key string, want int) map[string]any {
		return protectedPost(t, l.gate, peer, "authorizations", l.attempt(session, key), want)
	}
	auth := call(a, "use", 200)["authorization_id"].(string)
	call(b, "use", 409)
	if call(a, "use", 200)["authorization_id"] != auth {
		t.Fatal("renewal lost authorization")
	}
	for _, op := range []string{"dispatch", "result"} {
		wrong := l.operation(b, "use", op, auth)
		protectedPost(t, l.gate, l.oa, op, wrong, 409)
		legit := l.operation(a, "use", op, auth)
		protectedPost(t, l.gate, l.oa, op, legit, 200)
	}
	l.approve(t, second)
	other := call(b, "spend", 200)["authorization_id"].(string)
	if other == auth || len(eventsOfType(l.oa.AuditEvents(), "grant.consumed")) != 2 {
		t.Fatal("unrelated Grant did not survive")
	}
	// Independently join the committed PostgreSQL rows, including the actual
	// dispatch marker. Do not infer ownership from a successful HTTP response.
	cfg, err := pgx.ParseConfig(l.oa.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["open_approval.api_version"] = "2"
	cfg.RuntimeParams["open_approval.delegations"] = "1"
	cfg.RuntimeParams["open_approval.interactive"] = "1"
	conn, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context()) //nolint:errcheck
	for _, want := range []struct {
		session                uuid.UUID
		request, authorization string
		dispatched             bool
	}{{a.ID, first, auth, true}, {b.ID, second, other, false}} {
		var matches int
		err := conn.QueryRow(t.Context(), `SELECT count(*) FROM approval_requests r
 JOIN grants g ON g.approval_request_id=r.id JOIN authorizations a ON a.grant_id=g.id
 JOIN protected_operations o ON o.authorization_id=a.id JOIN decisions d ON d.approval_request_id=r.id
 WHERE r.originating_session=$1 AND r.id=$2 AND a.id=$3 AND (o.dispatched_at IS NOT NULL)=$4
 AND r.runtime_id='report' AND r.represented_user='alice' AND d.reviewer='sam' AND g.state='consumed'`,
			want.session, want.request, want.authorization, want.dispatched).Scan(&matches)
		if err != nil || matches != 1 {
			t.Fatalf("unexpected session/Decision/Grant/Authorization association: %v (%d)", err, matches)
		}
	}
}

func (l *chatLab) end(s sa.Session, ended bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ended[s.ID] = ended
}

func TestInteractiveTermination(t *testing.T) {
	l := newChatLab(t, nil)
	a, b := l.login(t, "chat-alice"), l.login(t, "chat-alice")
	ask := func(s sa.Session, key string) string {
		return protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(s, key), 200)["request_id"].(string)
	}
	l.approve(t, ask(a, "first"))
	l.approve(t, ask(b, "second"))
	protectedPost(t, l.gate, l.oa, "approval-requests", l.operation(a, "pending", "approval-requests", ""), 200)
	l.oa.Browser(t).SignIn("alice-subject").Form("logout").Submit()
	protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(b, "live"), 200)
	l.end(a, true)
	protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(a, "ended"), 403)
	events := l.oa.AuditEvents()
	if len(eventsOfType(events, "approval_request.cancelled")) != 1 || len(eventsOfType(events, "grant.revoked")) != 1 || len(eventsOfType(events, "grant.consumed")) != 1 {
		t.Fatal("termination did not close exactly the affected request and Grant")
	}
	// A delayed active reading cannot restore this login, even on another replica.
	l.end(a, false)
	peer := l.oa.Replica()
	waitFor(t, func() bool { return probe(t, peer, "/readyz/identity") == 200 })
	protectedPost(t, l.gate, peer, "authorizations", l.attempt(a, "late"), 403)
	protectedPost(t, l.gate, peer, "authorizations", l.attempt(b, "live"), 200)
}

func (l *chatLab) availableFor(checks int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.remaining = &checks
}

func (l *chatLab) resumeLookups() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.remaining = nil
}

func TestInteractiveOutageAndRenewal(t *testing.T) {
	l := newChatLab(t, nil)
	a := l.login(t, "chat-alice")
	post := func(op string, b map[string]any, want int) map[string]any {
		return protectedPost(t, l.gate, l.oa, op, b, want)
	}
	l.availableFor(1) // before admission succeeds, before commit fails
	post("authorizations", l.attempt(a, "ask"), 503)
	if len(eventsOfType(l.oa.AuditEvents(), "approval_request.created")) != 0 {
		t.Fatal("admission was not rolled back")
	}
	l.resumeLookups()
	id := post("authorizations", l.attempt(a, "ask"), 200)["request_id"].(string)
	l.availableFor(2)
	wait := l.operation(a, "wait", "status", id)
	wait["wait_seconds"] = 1
	post("status", wait, 503)
	decide(t, l.oa, "sam-subject", &gen.ApprovalRequestRef{Id: uuid.MustParse(id)}, "approve")
	if len(eventsOfType(l.oa.AuditEvents(), "grant.issued")) != 0 {
		t.Fatal("offline authority allowed a Decision")
	}
	l.resumeLookups()
	l.approve(t, id)
	expired := l.attempt(a, "spend")
	intent := uuid.MustParse(expired["evidence"].(map[string]any)["attempt_id"].(string))
	l.mu.Lock()
	p := l.attempts[intent]
	p.Verified = time.Now().Add(-6 * time.Minute)
	p.Expires = p.Verified.Add(5 * time.Minute)
	l.attempts[intent] = p
	l.mu.Unlock()
	post("authorizations", expired, 403)
	l.availableFor(1)
	post("authorizations", l.attempt(a, "spend"), 503)
	if len(eventsOfType(l.oa.AuditEvents(), "grant.consumed")) != 0 {
		t.Fatal("verification failure spent a Grant")
	}
	l.resumeLookups()
	auth := post("authorizations", l.attempt(a, "spend"), 200)["authorization_id"].(string)
	for _, op := range []string{"authorizations", "dispatch", "result"} {
		b := l.attempt(a, "spend")
		if op != "authorizations" {
			b = l.operation(a, "spend", op, auth)
		}
		l.availableFor(1)
		post(op, b, 503)
		l.resumeLookups()
		if post(op, b, 200)["authorization_id"] != auth {
			t.Fatal("lost authorization after recovery")
		}
	}
	if len(eventsOfType(l.oa.AuditEvents(), "grant.consumed")) != 1 {
		t.Fatal("duplicate consumption")
	}
	l.end(a, true)
	result := l.operation(a, "spend", "result", auth)
	post("result", result, 403)
	l.end(a, false)
	post("authorizations", l.attempt(a, "spend"), 403)
}

func TestInteractiveResultAuthorityUnreachable(t *testing.T) {
	l := newChatLab(t, nil)
	a := l.login(t, "chat-alice")
	post := func(op string, b map[string]any, want int) map[string]any {
		return protectedPost(t, l.gate, l.oa, op, b, want)
	}
	id := post("authorizations", l.attempt(a, "ask"), 200)["request_id"].(string)
	l.approve(t, id)
	auth := post("authorizations", l.attempt(a, "spend"), 200)["authorization_id"].(string)
	post("dispatch", l.operation(a, "spend", "dispatch", auth), 200)
	if err := l.authority.Close(); err != nil {
		t.Fatal(err)
	}
	post("result", l.operation(a, "spend", "result", auth), http.StatusServiceUnavailable)
}

func TestInteractiveIdleTermination(t *testing.T) {
	l := newChatLab(t, nil, sweeping())
	a := l.login(t, "chat-alice")
	protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(a, "pending"), 200)
	l.end(a, true)
	waitFor(t, func() bool { return len(eventsOfType(l.oa.AuditEvents(), "approval_request.cancelled")) == 1 })
}

func TestInteractiveMapping(t *testing.T) {
	const issuer = "https://issuer.example.org"
	doc := interactivePolicy(issuer)
	head, rest, _ := strings.Cut(doc, "    report:")
	one, rules, _ := strings.Cut(rest, "rules:")
	second := strings.NewReplacer("binding_id: reports", "binding_id: other", dedicatedIdentity, dedicatedIdentity+"2").Replace(one)
	for _, tc := range []struct {
		name, doc string
		valid     bool
	}{
		{"equal verified mapping across two Runtimes", head + "    report:" + one + "    other:" + second + "rules:" + rules, true},
		{"one chat subject assigned to two people", head + "    report:" + one + "    other:" + strings.Replace(second, "person: alice", "person: sam", 1) + "rules:" + rules, false},
		{"same person app with conflicting subjects", head + "    report:" + one + "    other:" + strings.Replace(second, "chat-alice", "other-sub", 1) + "rules:" + rules, false},
		{"another enrolled inbox subject", strings.Replace(doc, "chat-alice", "sam-subject", 1), false},
		{"invalid issuer", strings.Replace(doc, issuer, "unverified", 1), false},
		{"empty subject", strings.Replace(doc, "chat-alice", "'  '", 1), false},
		{"missing issuer", strings.Replace(doc, issuer, "", 1), false},
		{"authority is the workload", strings.Replace(doc, authorityID, dedicatedIdentity, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "tenant.yaml"), []byte(tc.doc), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := policy.Load(dir, issuer)
			if tc.valid != (err == nil) {
				t.Fatalf("unexpected policy validation: %v", err)
			}
			if err != nil && (strings.Contains(err.Error(), "chat-alice") || strings.Contains(err.Error(), "sam-subject")) {
				t.Fatal("raw subject in error")
			}
		})
	}
}

func TestInteractiveReviewerEligibility(t *testing.T) {
	l := newChatLab(t, func(doc string) string { return strings.Replace(doc, "admins: [sam]", "role_source: oidc", 1) })
	a, b := l.login(t, "chat-alice"), l.login(t, "chat-alice")
	for key, s := range map[string]sa.Session{"first": a, "second": b} {
		id := protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(s, key), 200)["request_id"].(string)
		l.approve(t, id)
	}
	auth := protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(a, "use"), 200)["authorization_id"].(string)
	dispatch := l.operation(a, "use", "dispatch", auth)
	protectedPost(t, l.gate, l.oa, "dispatch", dispatch, 200)
	l.oa.Clock.Advance(time.Minute)
	l.issuerClock.Advance(time.Minute)
	l.oa.Issuer.SetProfile("sam-subject", map[string]any{"roles": []string{"OpenApproval.Admin"}})
	l.oa.Browser(t).SignIn("sam-subject")
	protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(b, "use-b"), 403)
	protectedPost(t, l.gate, l.oa, "authorizations", l.attempt(a, "use"), 403)
	result := l.operation(a, "use", "result", auth)
	protectedPost(t, l.gate, l.oa, "result", result, 403)
	if len(eventsOfType(l.oa.AuditEvents(), "grant.consumed")) != 1 {
		t.Fatal("lost eligibility did not block use")
	}
}

func TestInteractiveAuthorityLookupErrors(t *testing.T) {
	l := newChatLab(t, nil)
	client := identityClient(t, l.ca, serviceIdentity, authorityID)
	session := l.login(t, "chat-alice")
	l.availableFor(0)
	for _, tc := range []struct {
		id   uuid.UUID
		want int
	}{
		{session.ID, http.StatusServiceUnavailable},
		{uuid.New(), http.StatusForbidden},
	} {
		body := fmt.Sprintf(`{"nonce":%q,"session_id":%q}`, uuid.NewString(), tc.id.String())
		status, reply := exchange(t.Context(), client, l.endpoint+"/v1/session-checks", body)
		if status != tc.want {
			t.Fatalf("authority returned %d, want %d", status, tc.want)
		}
		if reply != "session unavailable\n" {
			t.Fatal("expected a generic error without session or backend details")
		}
	}
}

func TestInteractiveSeparateAuthority(t *testing.T) {
	l := newChatLab(t, nil)
	for _, peer := range []string{gateIdentity, dedicatedIdentity} {
		c := identityClient(t, l.ca, peer, authorityID)
		req, err := http.NewRequestWithContext(t.Context(), "POST", l.endpoint+"/v1/session-checks", nil)
		if err != nil {
			t.Fatal(err)
		}
		if res, err := c.Do(req); err == nil {
			res.Body.Close()
			t.Fatal("authority accepted a non-service TLS peer")
		}
	}
	// The authority cannot connect to the protected API either.
	c := identityClient(t, l.ca, authorityID, serviceIdentity)
	req, err := http.NewRequestWithContext(t.Context(), "POST", l.oa.WorkloadURL+"/v2/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := c.Do(req); err == nil {
		res.Body.Close()
		t.Fatal("service accepted authority as a Gate")
	}
	if probe(t, l.oa, "/readyz/workload") != 503 {
		t.Fatal("interactive-only registration enabled a dedicated Gate")
	}
}
