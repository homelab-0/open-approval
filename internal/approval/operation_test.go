package approval_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

const registration = `tenant: example
runtime_revision: 1
people:
  sam: {subject: sam-subject}
  jo: {subject: jo-subject}
  pat: {subject: pat-subject}
admins: [jo]
integrations:
  tools:
    token_sha256: ["%s"]
runtimes:
  tools:
    helper:
      type: automation
      credential_ids: ["%s"]
rules:
`
const directRules = `  - id: lookup
    match: {integration: tools, runtime: helper, connection: crm, action: crm.lookup, permission: read}
    approval: none
  - id: edit
    match: {integration: tools, runtime: helper, connection: crm, action: crm.edit, permission: write}
    approval: none
`

func hash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

type operationLab struct {
	*approval.Service
	db          *pgxpool.Pool
	admin       *pgx.Conn
	clock       *clock.Fake
	policies    *policy.Set
	integration *policy.Integration
}

func (l *operationLab) load(t *testing.T, doc string) {
	t.Helper()
	opts := policy.LiveOptions{DeploymentIssuer: "https://issuer.example.org", Pool: l.db, Clock: l.clock, SessionIdle: time.Hour}
	set, err := policy.NewOperationSet(t.Context(), []byte(doc), opts)
	if err != nil {
		t.Fatal(err)
	}
	l.policies = set
	var ok bool
	if strings.Contains(doc, "gate_spiffe_id:") {
		l.integration, ok = set.IntegrationByGate("spiffe://example.org/gate")
	} else {
		l.integration, ok = set.IntegrationByToken("tools")
	}
	if !ok {
		t.Fatal("no authenticated Integration")
	}
}

func lab(t *testing.T, doc string) *operationLab {
	t.Helper()
	return labAt(t, doc, time.Now())
}

func labAt(t *testing.T, doc string, now time.Time) *operationLab {
	t.Helper()
	url := pgtest.NewDatabase(t)
	admin, err := pgx.Connect(t.Context(), pgtest.OwnerURL(t, url))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(t.Context()) })
	l := &operationLab{db: pgtest.ContractPool(t, url), admin: admin, clock: clock.NewFake(now.UTC().Truncate(time.Second))}
	l.Service = l.replica()
	if _, err = admin.Exec(t.Context(), "INSERT INTO authorization_minimum DEFAULT VALUES"); err != nil {
		t.Fatal(err)
	}
	l.load(t, doc)
	if _, err = admin.Exec(t.Context(), "INSERT INTO runtime_controls(integration,runtime_id) SELECT integration,runtime_id FROM runtime_bindings"); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *operationLab) replica() *approval.Service {
	return approval.New(l.db, l.clock, approval.Options{ClaimWindow: 5 * time.Minute, MaxPendingPerRuntime: 8})
}
func credentialDoc(rules string) string {
	return fmt.Sprintf(registration, hash("tools"), hash("helper")) + rules
}

func operation(action string) approval.Operation {
	perm := policy.Read
	if action == "crm.edit" {
		perm = policy.Write
	}
	return approval.Operation{Key: uuid.NewString(), Generation: 1, DeclarationSource: policy.Operator, Invocation: approval.Invocation{
		RuntimeID: "helper", CredentialID: hash("helper"), Digest: approval.Digest{Version: 1, Value: hash(action)},
		Connection: approval.Connection{ID: "crm", Label: "Example CRM", Account: approval.ProviderAccount{ID: "sample", Verified: true}},
		Action:     approval.Action{ID: action, Title: "Example action", DeclaredPermission: &perm},
	}}
}

func TestOperationDirectRead(t *testing.T) {
	l := lab(t, credentialDoc(directRules))
	op := operation("crm.lookup")
	ctx := t.Context()
	a, err := l.AuthorizeOperation(ctx, l.integration, op)
	if err != nil || a.AuthorizationID == uuid.Nil || a.Source != "policy" || a.GrantID != nil || a.Request != nil || !a.DispatchBy.Equal(l.clock.Now().Add(30*time.Second)) {
		t.Fatalf("direct read: %+v %v", a, err)
	}
	var valid bool
	err = l.db.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM approval_requests)
 AND NOT EXISTS(SELECT FROM decisions) AND NOT EXISTS(SELECT FROM grants)
 AND EXISTS(SELECT FROM audit_events WHERE type='authorization.allowed'
 AND event->>'authorization_id'=$1 AND event->'data'->>'source'='policy'
 AND event->'data'->>'rule_ids'='lookup' AND event->'digest'->>'value'=$2)`, a.AuthorizationID.String(), op.Invocation.Digest.Value).Scan(&valid)
	if err != nil || !valid {
		t.Fatalf("missing audit or manufactured human authority: %v", err)
	}
}

func (l *operationLab) authorize(t *testing.T, op approval.Operation) approval.OperationResult {
	t.Helper()
	a, err := l.AuthorizeOperation(t.Context(), l.integration, op)
	if err != nil || a.AuthorizationID == uuid.Nil {
		t.Fatalf("authorization: %+v %v", a, err)
	}
	return a
}

func TestOperationConcurrentRecoveryAndSingleDispatch(t *testing.T) {
	l := lab(t, credentialDoc(directRules))
	ctx := t.Context()
	op := operation("crm.lookup")
	first := l.authorize(t, op)
	again, err := l.replica().AuthorizeOperation(ctx, l.integration, op)
	if err != nil || again.AuthorizationID != first.AuthorizationID || !again.DispatchBy.Equal(first.DispatchBy) {
		t.Fatalf("lost authorization: %+v %v", again, err)
	}
	for _, mutate := range []func(*approval.Operation){
		func(o *approval.Operation) { o.Invocation.Connection.Account.ID = "other" },
		func(o *approval.Operation) { o.Invocation.Digest.Value = hash("new arguments") },
		func(o *approval.Operation) { o.Invocation.Action.ID = "crm.edit" },
		func(o *approval.Operation) { o.Invocation.Resource = new("another") },
	} {
		other := op
		mutate(&other)
		if _, err := l.AuthorizeOperation(ctx, l.integration, other); !errors.Is(err, approval.ErrOperationConflict) {
			t.Fatalf("operation substitution: %v", err)
		}
	}
	if err := l.CheckResult(ctx, l.integration, op, first.AuthorizationID, uuid.New()); err == nil {
		t.Fatal("result before dispatch")
	}
	type claim struct {
		owner uuid.UUID
		err   error
	}
	results := make(chan claim, 8)
	for range cap(results) {
		go func() {
			id := uuid.New()
			_, err := l.replica().ClaimDispatch(ctx, l.integration, op, first.AuthorizationID, id)
			results <- claim{id, err}
		}()
	}
	var winner uuid.UUID
	for range cap(results) {
		c := <-results
		if c.err == nil {
			if winner != uuid.Nil {
				t.Fatal("second dispatch")
			}
			winner = c.owner
		} else if !errors.Is(c.err, approval.ErrOperationConflict) {
			t.Fatal(c.err)
		}
	}
	if winner == uuid.Nil {
		t.Fatal("no winner")
	}
	if _, err := l.ClaimDispatch(ctx, l.integration, op, first.AuthorizationID, winner); !errors.Is(err, approval.ErrOperationConflict) || !errors.Is(err, approval.ErrResultUnavailable) {
		t.Fatalf("replayed claim: %v", err)
	}
	if err := l.CheckResult(ctx, l.integration, op, first.AuthorizationID, uuid.New()); !errors.Is(err, approval.ErrResultUnavailable) {
		t.Fatal("other claimant could read result")
	}
	if err := l.CheckResult(ctx, l.integration, op, first.AuthorizationID, winner); err != nil {
		t.Fatal(err)
	}
	if err := l.KillSwitch(ctx, l.integration.Tenant, "jo", "tools", "helper"); err != nil {
		t.Fatal(err)
	}
	if err := l.CheckResult(ctx, l.integration, op, first.AuthorizationID, winner); !errors.Is(err, approval.ErrResultUnavailable) {
		t.Fatalf("result after pause: %v", err)
	}
}

func TestOperationWriteLifecycle(t *testing.T) {
	l := lab(t, credentialDoc(directRules))
	ctx := t.Context()
	op := operation("crm.edit")
	first := l.authorize(t, op)
	expectBlocked := func() {
		t.Helper()
		_, err := l.AuthorizeOperation(ctx, l.integration, operation("crm.edit"))
		var r *approval.Refusal
		if !errors.As(err, &r) || r.Code != approval.CodeOutcomeUnsettled {
			t.Fatalf("duplicate not refused: %v", err)
		}
	}
	expectBlocked()
	l.clock.Advance(30 * time.Second)
	if _, err := l.ClaimDispatch(ctx, l.integration, op, first.AuthorizationID, uuid.New()); err == nil {
		t.Fatal("claimed at deadline")
	}
	if err := l.Sweep(ctx, l.policies); err != nil {
		t.Fatal(err)
	}
	var cancelled bool
	if err := l.db.QueryRow(ctx, `SELECT outcome='not-executed' AND replay_blocked AND outcome_due_by IS NULL FROM authorizations WHERE id=$1`, first.AuthorizationID).Scan(&cancelled); err != nil || !cancelled {
		t.Fatal(cancelled, err)
	}
	op = operation("crm.edit")
	a := l.authorize(t, op)
	l.clock.Advance(25 * time.Second)
	owner := uuid.New()
	claim, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner)
	if err != nil || claim.OutcomeDueBy == nil || !claim.OutcomeDueBy.Equal(l.clock.Now().Add(5*time.Minute)) {
		t.Fatalf("claim: %+v %v", claim, err)
	}
	expectBlocked()
	if err := l.ReportOutcome(ctx, l.integration, a.AuthorizationID, approval.Executed); err == nil {
		t.Fatal("compatibility report for an enrolled write")
	}
	l.clock.Advance(5 * time.Minute)
	if err := l.Sweep(ctx, l.policies); err != nil {
		t.Fatal(err)
	}
	expectBlocked()
	if err := l.KillSwitch(ctx, l.integration.Tenant, "jo", "tools", "helper"); err != nil {
		t.Fatal(err)
	}
	if err := l.ReportOperationOutcome(ctx, l.integration, a.AuthorizationID, uuid.New(), approval.Executed); err == nil {
		t.Fatal("someone else settled it")
	}
	if err := l.ReportOperationOutcome(ctx, l.integration, a.AuthorizationID, owner, approval.Executed); err != nil {
		t.Fatal(err)
	}
	if err := l.ReportOperationOutcome(ctx, l.integration, a.AuthorizationID, owner, approval.NotExecuted); !errors.Is(err, approval.ErrOutcomeReported) {
		t.Fatal(err)
	}
	var late bool
	if err := l.db.QueryRow(ctx, `SELECT outcome='unknown' AND settled_outcome='executed' AND replay_blocked FROM authorizations WHERE id=$1`, a.AuthorizationID).Scan(&late); err != nil || !late {
		t.Fatal(late, err)
	}
}

func TestOperationConcurrentSettleAndPrune(t *testing.T) {
	l := lab(t, credentialDoc(directRules))
	ctx := t.Context()
	op := operation("crm.edit")
	a := l.authorize(t, op)
	owner := uuid.New()
	if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner); err != nil {
		t.Fatal(err)
	}
	if err := l.ReportOperationOutcome(ctx, l.integration, a.AuthorizationID, owner, approval.Unknown); err != nil {
		t.Fatal(err)
	}
	tenant := l.integration.Tenant
	list, err := l.Inbox(ctx, tenant, "jo")
	if err != nil || len(list.Unknown) != 1 || list.Unknown[0].AuthorizationID != a.AuthorizationID {
		t.Fatalf("unknown direct write: %+v %v", list.Unknown, err)
	}
	for _, actor := range []string{"sam", "pat"} {
		if err := l.Settle(ctx, tenant, actor, a.AuthorizationID, approval.Executed); !errors.Is(err, approval.ErrNotFound) {
			t.Fatalf("%s: %v", actor, err)
		}
	}
	l.clock.Advance(approval.RowRetention + time.Hour)
	if _, err := l.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	page, err := l.Outcome(ctx, tenant, "jo", a.AuthorizationID)
	if err != nil || !page.Unsettled || page.RequestID != uuid.Nil || page.CanSeeRequest || page.ActionID != "crm.edit" || page.ConnectionLabel != "Example CRM" {
		t.Fatalf("history: %+v %v", page, err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- l.replica().Settle(ctx, tenant, "jo", a.AuthorizationID, approval.Executed) }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, approval.ErrOutcomeReported) {
		t.Fatalf("settle twice: %v %v", first, second)
	}
	if _, err := l.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if page, err = l.Outcome(ctx, tenant, "jo", a.AuthorizationID); err != nil || page.Outcome != approval.Executed {
		t.Fatalf("settlement lost: %+v %v", page, err)
	}
	l.clock.Advance(approval.RowRetention + time.Second)
	if _, err := l.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = l.Outcome(ctx, tenant, "jo", a.AuthorizationID); !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("finalized write still present: %v", err)
	}
	if _, err = l.AuthorizeOperation(ctx, l.integration, op); !errors.Is(err, approval.ErrOperationConflict) {
		t.Fatalf("old key revived: %v", err)
	}
	l.authorize(t, operation("crm.edit"))
}

const reviewRules = `  - id: review
    match: {integration: tools, runtime: helper, connection: crm}
    approval: review_unlisted
    requirements: [[sam]]
`

func (l *operationLab) pending(t *testing.T, op approval.Operation) uuid.UUID {
	t.Helper()
	a, err := l.AuthorizeOperation(t.Context(), l.integration, op)
	if err != nil || a.Request == nil || a.Request.State != approval.StatePending || a.AuthorizationID != uuid.Nil {
		t.Fatalf("expected pending: %+v %v", a, err)
	}
	return a.Request.ID
}

func TestOperationReviewWaitCannotDispatch(t *testing.T) {
	l := lab(t, credentialDoc(reviewRules))
	ctx := t.Context()
	op := operation("crm.edit")
	id := l.pending(t, op)
	if err := l.Decide(ctx, l.integration.Tenant, "sam", id, approval.Approve, approval.Choice{Card: approval.CardLease}); !errors.Is(err, approval.ErrNotAllowed) {
		t.Fatalf("fallback gave lease: %v", err)
	}
	if err := l.Decide(ctx, l.integration.Tenant, "sam", id, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	r, err := l.WaitOperation(ctx, l.integration, op, id, time.Second)
	if err != nil || r.State != approval.StateApproved {
		t.Fatal(r, err)
	}
	seen, err := l.AuthorizeOperation(ctx, l.integration, op)
	if err != nil || seen.Request == nil || seen.Request.ID != id || seen.AuthorizationID != uuid.Nil {
		t.Fatalf("retry executed review: %+v %v", seen, err)
	}
	next := operation("crm.edit")
	auth := l.authorize(t, next)
	if auth.Source != "grant" || auth.GrantID == nil {
		t.Fatal(auth)
	}
	if got := l.authorize(t, next); got.AuthorizationID != auth.AuthorizationID {
		t.Fatal("consumed twice")
	}
	if _, err := l.ClaimDispatch(ctx, l.integration, op, auth.AuthorizationID, uuid.New()); err == nil {
		t.Fatal("claimed with wait key")
	}
	claimant := uuid.New()
	if _, err := l.ClaimDispatch(ctx, l.integration, next, auth.AuthorizationID, claimant); err != nil {
		t.Fatal(err)
	}
	if err := l.ReportOperationOutcome(ctx, l.integration, auth.AuthorizationID, claimant, approval.Executed); err != nil {
		t.Fatal(err)
	}
	if err := l.CheckResult(ctx, l.integration, next, auth.AuthorizationID, claimant); err != nil {
		t.Fatal(err)
	}
	if l.pending(t, operation("crm.edit")) == id {
		t.Fatal("reused prior request")
	}
}

func TestOperationPolicyReload(t *testing.T) {
	l := lab(t, credentialDoc(reviewRules))
	ctx := t.Context()
	read, write := operation("crm.lookup"), operation("crm.edit")
	denied, pending := l.pending(t, read), l.pending(t, write)
	old := l.integration
	if err := l.Decide(ctx, old.Tenant, "sam", denied, approval.Deny, approval.Choice{}); err != nil {
		t.Fatal(err)
	}
	l.load(t, credentialDoc(directRules))
	// Simulate the wait winning the race with the reload rechecker.
	if _, err := l.AuthorizeOperation(ctx, old, operation("crm.edit")); err == nil {
		t.Fatal("stale replica admitted work")
	}
	status, err := l.WaitOperation(ctx, l.integration, write, pending, time.Second)
	if err != nil || status.State != approval.StateCancelled || !strings.Contains(status.Reason, "review") {
		t.Fatalf("obsolete review: %+v %v", status, err)
	}
	again, err := l.AuthorizeOperation(ctx, l.integration, write)
	if err != nil || again.AuthorizationID != uuid.Nil || again.Request == nil {
		t.Fatal("wait became direct", again, err)
	}
	_, err = l.AuthorizeOperation(ctx, l.integration, operation("crm.lookup"))
	var refusal *approval.Refusal
	if !errors.As(err, &refusal) || refusal.Code != approval.CodeApprovalDenied {
		t.Fatalf("denial lost on reload: %v", err)
	}
	a := l.authorize(t, operation("crm.edit"))
	l.clock.Advance(time.Hour)
	l.authorize(t, operation("crm.lookup"))
	if _, err := l.ClaimDispatch(ctx, l.integration, write, a.AuthorizationID, uuid.New()); err == nil {
		t.Fatal("review key claimed")
	}
}

func (l *operationLab) login(t *testing.T, actor string) []byte {
	t.Helper()
	sh := sha256.Sum256([]byte(actor))
	if _, err := l.db.Exec(t.Context(), `INSERT INTO sessions(token_hash,issuer,subject,person_id,created_at,last_seen_at,auth_time,expires_at,role_epoch)
 SELECT $1,$2,$3,person_id,$4,$4,$4,$5,$6 FROM people WHERE handle=$7`, sh[:], "https://issuer.example.org", actor+"-subject", l.clock.Now(), l.clock.Now().Add(time.Hour), l.integration.Tenant.RoleEpoch, actor); err != nil {
		t.Fatal(err)
	}
	return sh[:]
}

func (l *operationLab) change(t *testing.T, session []byte, op string) {
	t.Helper()
	tenant := l.integration.Tenant
	c, err := tenant.Control(t.Context(), l.db, l.clock, "sam", "tools", "helper")
	if err != nil {
		t.Fatal(err)
	}
	ch := policy.ControlChange{SessionHash: session, Integration: "tools", RuntimeID: "helper", Operation: op, Revision: 1, Generation: c.Generation, ConsentRevision: c.ConsentRevision, PolicyVersion: tenant.Version().Number}
	if op == "consent" {
		ch.Account, ch.Days = "sample", 1
		ch.Terms = []policy.DirectPermission{{Connection: "crm", Action: "crm.edit", Permission: policy.Write}}
		if c.Request != nil {
			ch.Reference = c.Request.ID
		}
	} else {
		ch.Reference = c.Direct[0].ID
	}
	if err = tenant.ChangeControl(t.Context(), l.db, l.clock, "sam", ch); err != nil {
		t.Fatal(err)
	}
}

func TestOperationPersonalConsent(t *testing.T) {
	l := lab(t, strings.Replace(credentialDoc(directRules), "type: automation", "type: personal\n      person: sam", 1))
	ctx := t.Context()
	op := operation("crm.edit")
	if _, err := l.AuthorizeOperation(ctx, l.integration, op); !errors.Is(err, approval.ErrNotPermitted) {
		t.Fatal("no consent", err)
	}
	session := l.login(t, "sam")
	l.change(t, session, "consent")
	another := op
	another.Invocation.Connection.Account.ID = "other"
	for _, o := range []approval.Operation{another, operation("crm.lookup")} {
		if _, err := l.AuthorizeOperation(ctx, l.integration, o); !errors.Is(err, approval.ErrNotPermitted) {
			t.Fatal("wrong terms", err)
		}
	}
	a := l.authorize(t, op)
	owner := uuid.New()
	if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner); err != nil {
		t.Fatal(err)
	}
	l.change(t, session, "withdraw")
	l.change(t, session, "consent")
	if err := l.ReportOperationOutcome(ctx, l.integration, a.AuthorizationID, owner, approval.Unknown); err != nil {
		t.Fatal(err)
	}
	if err := l.CheckResult(ctx, l.integration, op, a.AuthorizationID, owner); !errors.Is(err, approval.ErrResultUnavailable) {
		t.Fatal("consent revived result", err)
	}
	if err := l.Settle(ctx, l.integration.Tenant, "sam", a.AuthorizationID, approval.Executed); err != nil {
		t.Fatal(err)
	}
	l.clock.Advance(24*time.Hour - 10*time.Second)
	op = operation("crm.edit")
	capped := l.authorize(t, op)
	if !capped.DispatchBy.Equal(l.clock.Now().Add(10 * time.Second)) {
		t.Fatal("claim outlasted consent")
	}
	l.clock.Advance(10 * time.Second)
	if _, err := l.ClaimDispatch(ctx, l.integration, op, capped.AuthorizationID, uuid.New()); err == nil {
		t.Fatal("expired consent")
	}
}

func workloadDoc(rules string) string {
	doc := strings.Replace(credentialDoc(rules), `token_sha256: ["`+hash("tools")+`"]`, "gate_spiffe_id: spiffe://example.org/gate", 1)
	return strings.Replace(doc, `credential_ids: ["`+hash("helper")+`"]`, `workload:
        spiffe_id: spiffe://example.org/helper
        binding_id: helper-binding
        assignment_revision: 1
        route: crm
        account: sample
        actions: [crm.lookup, crm.edit]
        ceiling: write`, 1)
}

func workloadOp(action string) approval.Operation {
	o := operation(action)
	o.Invocation.CredentialID = ""
	o.Invocation.Connection.Account.Verified = false
	o.Invocation.Connection.Label = "crm"
	o.Invocation.Action.Title = action
	inv := protected.Invocation{Runtime: "helper", Connection: "crm", Account: "sample", Action: action, Permission: string(*o.Invocation.Action.DeclaredPermission), Digest: o.Invocation.Digest.Value}
	o.Workload = &approval.WorkloadProof{Audience: "spiffe://example.org/service", Verify: func() bool { return true }, Evidence: protected.Evidence{
		Origin: "spiffe://example.org/helper", Binding: "helper-binding", Revision: 1, Route: "crm", Attempt: uuid.New(), Audience: "spiffe://example.org/service",
		Verified: time.Now().Add(-time.Second), Expires: time.Now().Add(20 * time.Second), Digest: protected.Hash(inv)}}
	return o
}

func TestOperationWorkload(t *testing.T) {
	l := lab(t, workloadDoc(directRules))
	ctx := t.Context()
	for _, change := range []func(*approval.Operation){
		func(o *approval.Operation) { o.Workload = nil },
		func(o *approval.Operation) { o.Invocation.CredentialID = hash("helper") },
		func(o *approval.Operation) { o.Workload.Evidence.Origin = "spiffe://example.org/other" },
		func(o *approval.Operation) { o.Workload.Evidence.Audience = "spiffe://example.org/other" },
		func(o *approval.Operation) { o.Workload.Evidence.Expires = time.Now() },
		func(o *approval.Operation) { o.Workload.Verify = func() bool { return false } },
		func(o *approval.Operation) { o.Invocation.Digest.Value = hash("other") },
	} {
		op := workloadOp("crm.lookup")
		change(&op)
		if _, err := l.AuthorizeOperation(ctx, l.integration, op); !errors.Is(err, approval.ErrNotPermitted) {
			t.Fatalf("invalid evidence: %v", err)
		}
	}
	op := workloadOp("crm.lookup")
	a := l.authorize(t, op)
	if a.DispatchBy.After(l.clock.Now().Add(21 * time.Second)) {
		t.Fatal("authorization outlived proof")
	}
	claimant := uuid.New()
	if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, claimant); err == nil {
		t.Fatal("reused evidence for a new operation")
	}
	op.Workload.Evidence.Attempt = uuid.New()
	if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, claimant); err != nil {
		t.Fatal(err)
	}
	op.Workload.Evidence.Attempt = uuid.New()
	if err := l.CheckResult(ctx, l.integration, op, a.AuthorizationID, claimant); err != nil {
		t.Fatal(err)
	}
	op.Workload.Verify = func() bool { return false }
	if err := l.CheckResult(ctx, l.integration, op, a.AuthorizationID, claimant); !errors.Is(err, approval.ErrResultUnavailable) {
		t.Fatal(err)
	}
	l.load(t, strings.Replace(workloadDoc(reviewRules), "runtime_revision: 1", "runtime_revision: 2", 1))
	pending := workloadOp("crm.edit")
	req := l.pending(t, pending)
	if err := l.Decide(ctx, l.integration.Tenant, "sam", req, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	pending.Workload.Evidence.Attempt = uuid.New()
	status, err := l.WaitOperation(ctx, l.integration, pending, req, 0)
	if err != nil || status.State != approval.StateApproved {
		t.Fatal(status, err)
	}
	next := workloadOp("crm.edit")
	grant := l.authorize(t, next)
	if grant.GrantID == nil {
		t.Fatal("missing grant")
	}
	next.Workload.Evidence.Attempt = uuid.New()
	if _, err = l.ClaimDispatch(ctx, l.integration, next, grant.AuthorizationID, claimant); err != nil {
		t.Fatal(err)
	}
}

func TestOperationAuditRollback(t *testing.T) {
	l := lab(t, credentialDoc(reviewRules))
	ctx := t.Context()
	id := l.pending(t, operation("crm.edit"))
	if err := l.Decide(ctx, l.integration.Tenant, "sam", id, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	op := operation("crm.edit")
	block := func(kind string) {
		t.Helper()
		if _, err := l.admin.Exec(ctx, `ALTER TABLE audit_events ADD CONSTRAINT simulated_outage CHECK (type<>'`+kind+`')`); err != nil {
			t.Fatal(err)
		}
	}
	unblock := func() {
		t.Helper()
		if _, err := l.admin.Exec(ctx, `ALTER TABLE audit_events DROP CONSTRAINT simulated_outage`); err != nil {
			t.Fatal(err)
		}
	}
	block("authorization.allowed")
	if a, err := l.AuthorizeOperation(ctx, l.integration, op); err == nil || a.AuthorizationID != uuid.Nil {
		t.Fatal("unaudited authorization", a, err)
	}
	unblock()
	var intact bool
	if err := l.db.QueryRow(ctx, `SELECT EXISTS(SELECT FROM grants WHERE state='active') AND NOT EXISTS(SELECT FROM authorizations)
 AND NOT EXISTS(SELECT FROM authorization_operations) AND NOT EXISTS(SELECT FROM audit_events WHERE type='grant.consumed')`).Scan(&intact); err != nil || !intact {
		t.Fatal("partial consumption", err)
	}
	a := l.authorize(t, op)
	owner := uuid.New()
	block("dispatch.claimed")
	if c, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner); err == nil || c.AuthorizationID != uuid.Nil {
		t.Fatal("unaudited claim", c, err)
	}
	unblock()
	if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner); err != nil {
		t.Fatal(err)
	}
	if err := l.CheckResult(ctx, l.integration, op, a.AuthorizationID, owner); !errors.Is(err, approval.ErrResultUnavailable) {
		t.Fatal("unreported write", err)
	}
}

func TestOperationConcurrentDuplicateAcrossSources(t *testing.T) {
	l := lab(t, credentialDoc(directRules))
	ctx := t.Context()
	type result struct {
		op  approval.Operation
		a   approval.OperationResult
		err error
	}
	ch := make(chan result, 2)
	for range 2 {
		go func() {
			op := operation("crm.edit")
			a, err := l.replica().AuthorizeOperation(ctx, l.integration, op)
			ch <- result{op, a, err}
		}()
	}
	winner, second := <-ch, <-ch
	if winner.err != nil {
		winner, second = second, winner
	}
	blocked := func(err error) bool {
		var r *approval.Refusal
		return errors.As(err, &r) && r.Code == approval.CodeOutcomeUnsettled
	}
	if winner.err != nil || winner.a.AuthorizationID == uuid.Nil || !blocked(second.err) {
		t.Fatalf("two keys: %v %v", winner.err, second.err)
	}
	owner := uuid.New()
	if _, err := l.ClaimDispatch(ctx, l.integration, winner.op, winner.a.AuthorizationID, owner); err != nil {
		t.Fatal(err)
	}
	if err := l.ReportOperationOutcome(ctx, l.integration, winner.a.AuthorizationID, owner, approval.Unknown); err != nil {
		t.Fatal(err)
	}
	old := l.integration
	l.load(t, credentialDoc(reviewRules))
	if _, err := l.AuthorizeOperation(ctx, l.integration, operation("crm.edit")); !blocked(err) {
		t.Fatal("switch to grant", err)
	}
	if err := l.Settle(ctx, old.Tenant, "jo", winner.a.AuthorizationID, approval.NotExecuted); err == nil {
		t.Fatal("settled under stale Policy")
	}
	if _, err := l.Outcome(ctx, old.Tenant, "jo", winner.a.AuthorizationID); !errors.Is(err, approval.ErrNotFound) {
		t.Fatal("stale visibility", err)
	}
	if err := l.Settle(ctx, l.integration.Tenant, "sam", winner.a.AuthorizationID, approval.Executed); err != nil {
		t.Fatal("current reviewer", err)
	}
	id := l.pending(t, operation("crm.edit"))
	if err := l.Decide(ctx, l.integration.Tenant, "sam", id, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
		t.Fatal(err)
	}
	op := operation("crm.edit")
	reviewed := l.authorize(t, op)
	l.load(t, credentialDoc(directRules))
	if _, err := l.ClaimDispatch(ctx, l.integration, op, reviewed.AuthorizationID, uuid.New()); err == nil {
		t.Fatal("changed source at dispatch")
	}
	if _, err := l.AuthorizeOperation(ctx, l.integration, operation("crm.edit")); !blocked(err) {
		t.Fatal("switch to direct", err)
	}
	l.clock.Advance(30 * time.Second)
	l.authorize(t, operation("crm.edit"))
}

func (l *operationLab) checkCancellation(t *testing.T, id uuid.UUID) {
	t.Helper()
	var count int
	err := l.db.QueryRow(t.Context(), `SELECT count(*) FROM authorizations a JOIN audit_events e
 ON e.event->>'authorization_id'=a.id::text AND e.tenant=a.tenant
 WHERE a.id=$1 AND e.type='dispatch.cancelled' AND a.outcome='not-executed'
 AND a.dispatched_at IS NULL AND a.outcome_at=e.occurred_at AND e.event#>>'{data,outcome}'=a.outcome
 AND e.event#>>'{data,source}'=a.source AND e.event->>'requester'=a.runtime_id
 AND e.event#>>'{digest,value}'=a.digest AND e.event->>'grant_id' IS NOT DISTINCT FROM a.grant_id::text`, id).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("wanted one cancelled dispatch event, got %d: %v", count, err)
	}
}

func TestOperationWithdrawBeforeClaim(t *testing.T) {
	l := lab(t, strings.Replace(credentialDoc(directRules), "type: automation", "type: personal\n      person: sam", 1))
	session := l.login(t, "sam")
	l.change(t, session, "consent")
	a := l.authorize(t, operation("crm.edit"))
	l.change(t, session, "withdraw")
	l.checkCancellation(t, a.AuthorizationID)
}

func TestOperationRevocation(t *testing.T) {
	l := lab(t, credentialDoc(`  - id: reviewed
    match: {action: crm.edit}
    requirements: [[sam]]
`))
	ctx := t.Context()
	id := l.pending(t, operation("crm.edit"))
	if err := l.Decide(ctx, l.integration.Tenant, "sam", id, approval.Approve, approval.Choice{Card: approval.CardLease, Ceiling: policy.Write}); err != nil {
		t.Fatal(err)
	}
	op := operation("crm.edit")
	a := l.authorize(t, op)
	if err := l.Revoke(ctx, l.integration.Tenant, "sam", *a.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, uuid.New()); err == nil {
		t.Fatal("revoked grant dispatched")
	}
	var closed bool
	if err := l.db.QueryRow(ctx, `SELECT replay_blocked AND outcome='not-executed' FROM authorizations WHERE id=$1`, a.AuthorizationID).Scan(&closed); err != nil || !closed {
		t.Fatal("revocation did not close write", err)
	}
	l.checkCancellation(t, a.AuthorizationID)
	l.pending(t, operation("crm.edit"))
}

func TestOperationReviewerRecovery(t *testing.T) {
	doc := credentialDoc(`  - id: reviewed
    match: {action: crm.edit}
    requirements: [[sam]]
`)
	const issuer = "https://issuer.example.org"
	replacement := strings.Replace(doc, "sam-subject", "new-subject", 1)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "example.yaml"), []byte(replacement), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		choice  approval.Choice
		claimed bool
	}{
		{"spent", approval.Choice{Card: approval.CardExact}, false},
		{"active", approval.Choice{Card: approval.CardLease, Ceiling: policy.Write}, false},
		{"claimed", approval.Choice{Card: approval.CardExact}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			l := lab(t, doc)
			id := l.pending(t, operation("crm.edit"))
			if err := l.Decide(ctx, l.integration.Tenant, "sam", id, approval.Approve, tc.choice); err != nil {
				t.Fatal(err)
			}
			op := operation("crm.edit")
			a := l.authorize(t, op)
			owner := uuid.New()
			if tc.claimed {
				if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner); err != nil {
					t.Fatal(err)
				}
			}
			var person uuid.UUID
			if err := l.admin.QueryRow(ctx, `SELECT person_id FROM people WHERE tenant='example' AND handle='sam'`).Scan(&person); err != nil {
				t.Fatal(err)
			}
			intent := fmt.Sprintf(`{"operation":"%s","tenant":"example","handle":"sam","person_id":"%s","revision":1,
				"current":{"issuer":"%s","subject":"sam-subject"},"replacement":{"issuer":"%s","subject":"new-subject"},
				"compromise":true,"reason":"suspected-compromise","change":"OPS-42"}`, uuid.New(), person, issuer, issuer)
			for _, action := range []string{"suspend", "apply", "apply"} {
				if err := policy.OperateIdentity(ctx, l.admin, []string{action}, dir, issuer, strings.NewReader(intent), io.Discard); err != nil {
					t.Fatal(action, err)
				}
			}
			l.load(t, replacement)
			if tc.claimed {
				if err := l.ReportOperationOutcome(ctx, l.integration, a.AuthorizationID, owner, approval.Executed); err != nil {
					t.Fatal("lost a claimed write", err)
				}
				var n int
				if err := l.db.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE type='dispatch.cancelled'`).Scan(&n); err != nil || n != 0 {
					t.Fatal("cancelled an already claimed write", n, err)
				}
			} else {
				l.checkCancellation(t, a.AuthorizationID)
				if _, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner); err == nil {
					t.Fatal("cancelled write dispatched")
				}
			}
			l.pending(t, operation("crm.edit"))
		})
	}
}

func TestOperationPauseBeforeDispatch(t *testing.T) {
	l := lab(t, credentialDoc(directRules))
	ctx := t.Context()
	op := operation("crm.edit")
	first := l.authorize(t, op)
	tenant := l.integration.Tenant
	if err := l.KillSwitch(ctx, tenant, "jo", "tools", "helper"); err != nil {
		t.Fatal(err)
	}
	l.checkCancellation(t, first.AuthorizationID)
	view, err := tenant.Control(ctx, l.db, l.clock, "jo", "tools", "helper")
	if err != nil {
		t.Fatal(err)
	}
	if err = tenant.ChangeControl(ctx, l.db, l.clock, "jo", policy.ControlChange{SessionHash: l.login(t, "jo"), Integration: "tools", RuntimeID: "helper",
		Operation: "resume", Revision: 1, Generation: view.Generation, ConsentRevision: view.ConsentRevision, PolicyVersion: tenant.Version().Number}); err != nil {
		t.Fatal(err)
	}
	for _, generation := range []int64{1, view.Generation + 1} {
		op.Generation = generation
		if _, err := l.replica().ClaimDispatch(ctx, l.integration, op, first.AuthorizationID, uuid.New()); err == nil {
			t.Fatal("revived claim")
		}
		if _, err := l.replica().AuthorizeOperation(ctx, l.integration, op); err == nil {
			t.Fatal("revived authorization")
		}
	}
	op.Key = uuid.NewString()
	l.authorize(t, op)
}

func TestOperationUntrustedDeclaration(t *testing.T) {
	l := lab(t, credentialDoc(directRules+reviewRules))
	for _, source := range []policy.DeclarationSource{policy.Provider, "unknown"} {
		op := operation("crm.lookup")
		op.DeclarationSource = source
		if source == "unknown" {
			op.Invocation.Action.DeclaredPermission = nil
			op.Invocation.Digest.Value = hash("unclassified")
		}
		id := l.pending(t, op)
		if err := l.Decide(t.Context(), l.integration.Tenant, "sam", id, approval.Approve, approval.Choice{Card: approval.CardExact}); err != nil {
			t.Fatal(err)
		}
		op.Key = uuid.NewString()
		a := l.authorize(t, op)
		if a.Source != "grant" {
			t.Fatal("untrusted declaration allowed without review")
		}
	}
}

func TestOperationClaimConfirmationLost(t *testing.T) {
	l := lab(t, workloadDoc(directRules))
	ctx := t.Context()
	op := workloadOp("crm.edit")
	a := l.authorize(t, op)
	owner := uuid.New()
	op.Workload.Evidence.Attempt = uuid.New()
	// A different connection stops accepting the proof precisely when the
	// dispatch becomes durable, before the caller can receive its reply.
	op.Workload.Verify = func() bool {
		var claimed bool
		if err := l.db.QueryRow(ctx, "SELECT dispatched_at IS NOT NULL FROM authorizations WHERE id=$1", a.AuthorizationID).Scan(&claimed); err != nil {
			t.Fatal(err)
		}
		return !claimed
	}
	c, err := l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner)
	if !errors.Is(err, approval.ErrResultUnavailable) || c.AuthorizationID != uuid.Nil {
		t.Fatal("ambiguous claim gave permission", c, err)
	}
	op.Workload.Verify = func() bool { return true }
	op.Workload.Evidence.Attempt = uuid.New()
	if _, err = l.ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner); !errors.Is(err, approval.ErrResultUnavailable) {
		t.Fatal("second claim", err)
	}
	if err = l.ReportOperationOutcome(ctx, l.integration, a.AuthorizationID, owner, approval.NotExecuted); err != nil {
		t.Fatal(err)
	}
}

func TestOperationConcurrentPauseAndClaim(t *testing.T) {
	l := lab(t, credentialDoc(directRules))
	ctx := t.Context()
	op := operation("crm.edit")
	a := l.authorize(t, op)
	owner := uuid.New()
	start := make(chan struct{})
	pause, claim := make(chan error, 1), make(chan error, 1)
	go func() { <-start; pause <- l.replica().KillSwitch(ctx, l.integration.Tenant, "jo", "tools", "helper") }()
	go func() {
		<-start
		_, err := l.replica().ClaimDispatch(ctx, l.integration, op, a.AuthorizationID, owner)
		claim <- err
	}()
	close(start)
	stopped, err := <-pause, <-claim
	if stopped != nil {
		t.Fatal(stopped)
	}
	var sent, closed, blocked bool
	if e := l.db.QueryRow(ctx, `SELECT dispatched_at IS NOT NULL,coalesce(outcome='not-executed',false),replay_blocked FROM authorizations WHERE id=$1`, a.AuthorizationID).Scan(&sent, &closed, &blocked); e != nil {
		t.Fatal(e)
	}
	if !blocked || sent == closed || sent != (err == nil) {
		t.Fatalf("dispatch=%v cancelled=%v blocked=%v error=%v", sent, closed, blocked, err)
	}
	if sent {
		if e := l.ReportOperationOutcome(ctx, l.integration, a.AuthorizationID, owner, approval.Executed); e != nil {
			t.Fatal(e)
		}
		if e := l.CheckResult(ctx, l.integration, op, a.AuthorizationID, owner); !errors.Is(e, approval.ErrResultUnavailable) {
			t.Fatal("disclosed after pause", e)
		}
	} else if !errors.Is(err, approval.ErrNotPermitted) {
		t.Fatal(err)
	}
}

func TestOperationIndependentRetention(t *testing.T) {
	l := labAt(t, credentialDoc(directRules), time.Now().Add(-config.DefaultRetention-24*time.Hour))
	ctx := t.Context()
	q := db.New(l.db)
	old := operation("crm.lookup")
	a := l.authorize(t, old)
	if _, err := l.ClaimDispatch(ctx, l.integration, old, a.AuthorizationID, uuid.New()); err != nil {
		t.Fatal(err)
	}
	l.clock.Advance(approval.RowRetention + time.Second)
	if _, err := l.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := q.AuthorizationHistory(ctx, db.AuthorizationHistoryParams{ID: a.AuthorizationID, Tenant: "example"}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("old read retained", err)
	}
	if n, err := audit.Prune(ctx, l.db, l.clock.Now(), config.DefaultRetention, false); err != nil || n != 0 {
		t.Fatal("audit expired with operational records", n, err)
	}
	var retained bool
	if err := l.db.QueryRow(ctx, `SELECT EXISTS(SELECT FROM audit_events WHERE event->>'authorization_id'=$1 AND type='authorization.allowed')`, a.AuthorizationID.String()).Scan(&retained); err != nil || !retained {
		t.Fatal("missing evidence", err)
	}
	l.clock.Advance(config.DefaultRetention - approval.RowRetention)
	l.authorize(t, operation("crm.lookup"))
	head, err := q.AuditChainHead(ctx, "example")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := audit.Prune(ctx, l.db, l.clock.Now(), config.DefaultRetention, false); err != nil || n == 0 {
		t.Fatal("expected checkpoint", n, err)
	}
	report, err := audit.Verify(ctx, q, []audit.Anchor{{Tenant: "example", Seq: head.Seq, Hash: head.Hash}})
	if err != nil || report.Anchors != 1 {
		t.Fatal("checkpoint or anchor failed", report, err)
	}
	if _, err := l.AuthorizeOperation(ctx, l.integration, old); !errors.Is(err, approval.ErrOperationConflict) {
		t.Fatal("operation revived after both retention periods", err)
	}
}
