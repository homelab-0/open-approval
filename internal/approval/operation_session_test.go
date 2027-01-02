package approval_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
	"github.com/homelab-0/open-approval/internal/workload"
	sa "github.com/homelab-0/open-approval/sessionauthority"
)

func (l *operationLab) pair(t *testing.T) (uuid.UUID, []byte) {
	t.Helper()
	tenant := l.integration.Tenant
	ctx := t.Context()
	owner := l.login(t, "sam")
	get := func() policy.Agent {
		agents, err := tenant.Agents(ctx, l.db, "sam", "tools", "helper", l.clock)
		if err != nil || len(agents) != 1 {
			t.Fatal(agents, err)
		}
		return agents[0]
	}
	a := get()
	params := policy.AssignmentChange{SessionHash: l.login(t, "jo"), IdleTimeout: time.Hour, Integration: "tools", RuntimeID: "helper", Revision: 1,
		Generation: a.Generation, Operation: "propose", Actions: []string{"crm.edit"}, Ceiling: policy.Write, Days: 2}
	if err := tenant.ChangeAssignment(ctx, l.db, l.clock, "jo", params); err != nil {
		t.Fatal(err)
	}
	a = get()
	accept := policy.AssignmentChange{SessionHash: owner, IdleTimeout: time.Hour, Integration: "tools", RuntimeID: "helper", Revision: 1,
		Generation: a.Generation, Operation: "accept", Reference: a.Proposal.ID}
	if err := tenant.ChangeAssignment(ctx, l.db, l.clock, "sam", accept); err != nil {
		t.Fatal(err)
	}
	return get().Active.ID, owner
}

// Exercise the real session verifier over loopback mTLS with a synthetic
// Workload API and an independent server-side session record.
func (l *operationLab) withAuthority(t *testing.T, lookup sa.Lookup) {
	t.Helper()
	const server = "spiffe://example.org/session"
	const service = "spiffe://example.org/service"
	ca := spiffetest.NewCA(t)
	socket := func(id string) string {
		return spiffetest.Start(t, ca.Issue(t, id, time.Now().Add(time.Hour))).Endpoint
	}
	h, err := sa.New(t.Context(), socket(server), server, service, lookup)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	identity, err := workload.NewSPIFFE(t.Context(), workload.Config{Socket: socket(service), ID: service, Peers: []string{server}}, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Close)
	deadline := time.Now().Add(5 * time.Second)
	for !h.Ready() || !identity.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("Workload API not ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	go func() { _ = httpServer.Serve(tls.NewListener(ln, h.ServerTLS())) }()
	t.Cleanup(func() { _ = httpServer.Close() })
	verifier, err := approval.NewSessionAuthority(identity, server, "https://"+ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Close)
	l.Service = approval.New(l.db, l.clock, approval.Options{Sessions: verifier})
}

func TestOperationSharedSession(t *testing.T) {
	doc := strings.Replace(workloadDoc(directRules), "type: automation", "type: personal\n      person: sam", 1)
	doc = strings.Replace(doc, "        ceiling: write", `        ceiling: write
        gateway_spiffe_id: spiffe://example.org/connector
        gateway_route: research
        interactive:
          authority: spiffe://example.org/session
          issuer: https://chat.example.org
          client_id: assistant
          subject: sam-chat`, 1)
	l := lab(t, doc)
	delegation, owner := l.pair(t)
	ctx := t.Context()
	op := workloadOp("crm.edit")
	session := sa.Session{ID: uuid.New(), Issuer: "https://chat.example.org", ClientID: "assistant", Subject: "sam-chat", Expires: time.Now().Add(time.Minute)}
	e := &op.Workload.Evidence
	e.Session, e.DelegationID = &session.ID, delegation.String()
	e.Gateway, e.GatewayRoute, e.Reference, e.Confirmation = "spiffe://example.org/connector", "research", uuid.New(), hash("challenge")
	intent := sa.Intent{Tenant: "example", Integration: "tools", Gate: "spiffe://example.org/gate", Audience: e.Audience, Origin: e.Origin, Binding: e.Binding,
		Revision: e.Revision, Delegation: e.DelegationID, Gateway: e.Gateway, GatewayRoute: e.GatewayRoute, Reference: e.Reference, Operation: "authorizations", Key: op.Key,
		Invocation:          sa.Invocation{Runtime: "helper", Connection: "crm", Account: "sample", Action: "crm.edit", Permission: "write", Digest: op.Invocation.Digest.Value},
		EffectivePermission: "write"}
	proof := session.Bind(intent, time.Now())
	retryIntent := intent
	retryIntent.Reference = uuid.New()
	retry := session.Bind(retryIntent, time.Now())
	e.Attempt = proof.ID
	var ended, unavailable atomic.Bool
	l.withAuthority(t, func(_ context.Context, _, attempt uuid.UUID) (sa.Status, error) {
		if unavailable.Load() {
			return sa.Status{}, sa.ErrUnavailable
		}
		record := proof
		if attempt == retry.ID {
			record = retry
		}
		return sa.Status{Session: session, Attempt: record, Ended: ended.Load()}, nil
	})
	if _, err := l.AuthorizeOperation(ctx, l.integration, op); err == nil {
		t.Fatal("interactive delegation substituted for direct consent")
	}
	var refusalOnly bool
	if err := l.db.QueryRow(ctx, `SELECT EXISTS(SELECT FROM audit_events WHERE type='authorization.denied'
 AND event->>'code'='direct_consent_required' AND event->>'represented_user'='sam')
 AND NOT EXISTS(SELECT FROM protected_attempts WHERE attempt_id=$1)
 AND NOT EXISTS(SELECT FROM originating_sessions WHERE id=$2)
 AND NOT EXISTS(SELECT FROM authorizations)`, proof.ID, session.ID).Scan(&refusalOnly); err != nil || !refusalOnly {
		t.Fatalf("missing refusal evidence or committed unconsented attempt: %v", err)
	}
	l.change(t, owner, "consent")
	e.Reference = uuid.New()
	if _, err := l.AuthorizeOperation(ctx, l.integration, op); err == nil {
		t.Fatal("substituted reference")
	}
	e.Reference = intent.Reference
	a := l.authorize(t, op)
	// A transport retry cannot redeem the same confirmation twice. Only
	// a fresh confirmation of the same session and intent recovers the ID.
	if _, err := l.AuthorizeOperation(ctx, l.integration, op); err == nil {
		t.Error("accepted a duplicate confirmation")
	}
	e.Reference, e.Attempt, e.Confirmation = retryIntent.Reference, retry.ID, hash("next challenge")
	if again := l.authorize(t, op); again.AuthorizationID != a.AuthorizationID {
		t.Fatal("lost response duplicated a shared authorization")
	}
	claimant := uuid.New()
	unavailable.Store(true)
	if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, claimant); err == nil {
		t.Fatal("claim without Session Authority")
	}
	unavailable.Store(false)
	ended.Store(true)
	if err := l.Sweep(ctx, l.policies); err != nil {
		t.Fatal(err)
	}
	var done bool
	if err := l.db.QueryRow(ctx, `SELECT s.ended_at IS NOT NULL AND a.replay_blocked AND a.outcome='not-executed'
 FROM originating_sessions s JOIN authorizations a ON a.originating_session=s.id WHERE a.id=$1`, a.AuthorizationID).Scan(&done); err != nil || !done {
		t.Fatal("logout did not cancel isolated direct call", err)
	}
	l.checkCancellation(t, a.AuthorizationID)
	ended.Store(false)
	if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, claimant); err == nil {
		t.Fatal("session revived")
	}
}
