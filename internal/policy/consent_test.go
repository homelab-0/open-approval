package policy

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

const consentIssuer = "https://issuer.example.org"
const credentialTerms = `tenant: example
runtime_revision: 1
people:
  sam: {subject: sam-subject}
  jo: {subject: jo-subject}
admins: [jo]
integrations:
  tools:
    token_sha256: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
runtimes:
  tools:
    helper:
      type: personal
      person: sam
      credential_ids: ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
rules:
  - id: lookup
    match: {integration: tools, runtime: helper, connection: crm, action: [crm.lookup, crm.blocked], permission: read}
    approval: none
  - id: edit
    match: {integration: tools, runtime: helper, connection: crm, action: crm.update, permission: write}
    approval: none
  - match: {action: crm.blocked}
    requirements: [[jo]]
`

var (
	lookup = DirectPermission{Connection: "crm", Action: "crm.lookup", Permission: Read}
	edit   = DirectPermission{Connection: "crm", Action: "crm.update", Permission: Write}
)

type consentLab struct {
	*Tenant
	pool  *pgxpool.Pool
	clk   *clock.Fake
	owner *pgx.Conn
}

func testSession(actor string) []byte {
	hash := sha256.Sum256([]byte(actor))
	return hash[:]
}

// Only this fixture can install the private Tenant from a preview. Neither
// Load nor the running service accepts a direct rule yet.
func (l *consentLab) load(t *testing.T, doc string) {
	t.Helper()
	p, err := CompilePreview([]byte(doc), consentIssuer)
	if err != nil {
		t.Fatal(err)
	}
	set, bad := assemble([]*Tenant{p.tenant}, consentIssuer)
	if len(bad) > 0 {
		t.Fatal(bad)
	}
	if _, err = NewLive(t.Context(), set, LiveOptions{DeploymentIssuer: consentIssuer, Pool: l.pool, Clock: l.clk, SessionIdle: time.Hour}); err != nil {
		t.Fatal(err)
	}
	l.Tenant = p.tenant
}

func newConsentLab(t *testing.T, doc string) *consentLab {
	t.Helper()
	ctx := t.Context()
	url := pgtest.NewDatabase(t)
	pool := pgtest.ContractPool(t, url)
	owner, err := pgx.Connect(ctx, pgtest.OwnerURL(t, url))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close(t.Context()) })
	l := &consentLab{pool: pool, owner: owner, clk: clock.NewFake(time.Now().UTC().Truncate(time.Second))}
	l.load(t, doc)
	if _, err = owner.Exec(ctx, `INSERT INTO authorization_minimum DEFAULT VALUES;
 INSERT INTO runtime_controls(integration,runtime_id) VALUES('tools','helper')`); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"sam", "jo"} {
		if _, err = pool.Exec(ctx, `INSERT INTO sessions(token_hash,issuer,subject,person_id,created_at,last_seen_at,auth_time,expires_at,role_epoch)
 SELECT $1,$2,$3,person_id,$4,$4,$4,$5,$6 FROM people WHERE handle=$7`, testSession(actor), consentIssuer, actor+"-subject", l.clk.Now(), l.clk.Now().Add(time.Hour), l.RoleEpoch, actor); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func (l *consentLab) view(t *testing.T) RuntimeControl {
	t.Helper()
	c, err := l.Control(t.Context(), l.pool, l.clk, "sam", "tools", "helper")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (l *consentLab) form(t *testing.T, op string, terms ...DirectPermission) ControlChange {
	t.Helper()
	c := l.view(t)
	ch := ControlChange{Integration: "tools", RuntimeID: "helper", Operation: op, Revision: l.RuntimeRevision,
		Generation: c.Generation, ConsentRevision: c.ConsentRevision, PolicyVersion: l.Version().Number}
	if op == "consent" {
		ch.Terms, ch.Account, ch.Days = terms, "sample", 1
		if c.Request != nil {
			ch.Reference = c.Request.ID
		}
	}
	return ch
}

func (l *consentLab) submit(t *testing.T, actor string, ch ControlChange, want error) {
	t.Helper()
	ch.SessionHash = testSession(actor)
	if err := l.ChangeControl(t.Context(), l.pool, l.clk, actor, ch); !errors.Is(err, want) {
		t.Fatalf("%s %s: got %v want %v", actor, ch.Operation, err, want)
	}
}

func TestDirectConsentCredential(t *testing.T) {
	l := newConsentLab(t, credentialTerms)
	c := l.view(t)
	if c.Trust != "credential" || c.Request != nil || len(c.Direct) != 0 || len(c.Options) != 2 || !slices.Contains(c.Options, lookup) || !slices.Contains(c.Options, edit) {
		t.Fatalf("credential assignment: %+v", c)
	}
	for _, term := range []DirectPermission{{"crm", "crm.blocked", Read}, {"crm", "crm.lookup", Write}, {"crm", "crm.lookup", Destructive}, {"crm", "crm.*", Read}, {"other", "crm.lookup", Read}} {
		l.submit(t, "sam", l.form(t, "consent", term), ErrAssignment)
	}
	l.submit(t, "sam", l.form(t, "consent", lookup, lookup), ErrAssignment)
	ch := l.form(t, "consent", lookup, edit)
	l.submit(t, "jo", ch, ErrAssignment)
	for _, days := range []int{0, 91} {
		invalid := ch
		invalid.Days = days
		l.submit(t, "sam", invalid, ErrAssignment)
	}
	l.submit(t, "sam", ch, nil)
	c = l.view(t)
	if len(c.Direct) != 2 {
		t.Fatalf("direct access %+v", c)
	}
	for _, d := range c.Direct {
		if d.DelegationID != nil || !d.ExpiresAt.Equal(l.clk.Now().Add(day)) || d.AccountID != "sample" {
			t.Fatal(d)
		}
	}
	drop := l.form(t, "withdraw")
	drop.Reference = c.Direct[0].ID
	l.submit(t, "jo", drop, ErrAssignment)
	l.submit(t, "sam", drop, nil)
	l.submit(t, "sam", ch, ErrAssignment)
	if remaining := l.view(t).Direct; len(remaining) != 1 || remaining[0].ID != c.Direct[1].ID {
		t.Fatal(remaining)
	}
	rotated := strings.Replace(strings.Replace(credentialTerms, "runtime_revision: 1", "runtime_revision: 2", 1), strings.Repeat("b", 64), strings.Repeat("c", 64), 1)
	l.load(t, rotated)
	if len(l.view(t).Direct) != 1 {
		t.Fatal("credential rotation lost consent")
	}
	l.clk.Advance(day)
	if len(l.view(t).Direct) != 0 {
		t.Fatal("consent survived expiry")
	}
}

func TestDirectConsentRequiresRecentPersonalAuthentication(t *testing.T) {
	l := newConsentLab(t, credentialTerms)
	ch := l.form(t, "consent", lookup)
	ch.Reference = uuid.New()
	l.submit(t, "sam", ch, ErrAssignment)
	ch.Reference = uuid.Nil
	l.clk.Advance(16 * time.Minute)
	l.submit(t, "sam", ch, ErrAssignment)
	if _, err := l.pool.Exec(t.Context(), "UPDATE sessions SET auth_time=NULL"); err != nil {
		t.Fatal(err)
	}
	l.submit(t, "sam", ch, ErrAssignment)
}

func workloadTerms(interactive bool) string {
	doc := strings.Replace(credentialTerms, `token_sha256: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]`,
		"gate_spiffe_id: spiffe://example.org/gate", 1)
	workload := `workload:
        spiffe_id: spiffe://example.org/helper
        binding_id: helper-binding
        assignment_revision: 1
        route: crm
        account: sample
        actions: [crm.lookup, crm.blocked, crm.update]
        ceiling: write`
	if interactive {
		workload += `
        interactive:
          authority: spiffe://example.org/session
          issuer: https://chat.example.org
          client_id: assistant
          subject: sam-chat`
	}
	return strings.Replace(doc, `credential_ids: ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]`, workload, 1)
}

func (l *consentLab) assign(t *testing.T, actor, op string, want error) {
	t.Helper()
	agents, err := l.Agents(t.Context(), l.pool, actor, "tools", "helper", l.clk)
	if err != nil || len(agents) != 1 {
		t.Fatal(agents, err)
	}
	a := agents[0]
	ch := AssignmentChange{SessionHash: testSession(actor), IdleTimeout: time.Hour, Integration: "tools", RuntimeID: "helper",
		Revision: a.Workload.Revision, Generation: a.Generation, Operation: op}
	switch op {
	case "propose":
		ch.Actions, ch.Ceiling, ch.Days = []string{"crm.lookup", "crm.update"}, Write, 2
	case "accept":
		ch.Reference = a.Proposal.ID
	case "narrow", "revoke":
		ch.Reference, ch.Actions, ch.Ceiling = a.Active.ID, []string{"crm.lookup"}, Read
	}
	if err := l.ChangeAssignment(t.Context(), l.pool, l.clk, actor, ch); !errors.Is(err, want) {
		t.Fatalf("%s %s: %v want %v", actor, op, err, want)
	}
}

func TestDirectConsentWorkload(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		l := newConsentLab(t, workloadTerms(interactive))
		if len(l.view(t).Options) > 0 {
			t.Fatal("offer without Delegation")
		}
		l.assign(t, "jo", "propose", nil)
		l.assign(t, "sam", "accept", nil)
		c := l.view(t)
		if c.Trust != "workload" || c.Request == nil || c.Request.Interactive != interactive || len(c.Direct) != 0 || len(c.Options) != 2 {
			t.Fatalf("request access %+v", c)
		}
		ch := l.form(t, "consent", lookup, edit)
		invalid := ch
		invalid.Reference = uuid.Nil
		l.submit(t, "sam", invalid, ErrAssignment)
		invalid = ch
		invalid.Account = "elsewhere"
		l.submit(t, "sam", invalid, ErrAssignment)
		ch.Days = 30
		l.submit(t, "sam", ch, nil)
		c = l.view(t)
		if len(c.Direct) != 2 || !c.Direct[0].ExpiresAt.Equal(*c.Request.ExpiresAt) || *c.Direct[0].DelegationID != ch.Reference {
			t.Fatal(c.Direct)
		}
		l.assign(t, "sam", "narrow", nil)
		c = l.view(t)
		if len(c.Direct) != 1 || c.Direct[0].ActionID != "crm.lookup" || len(c.Options) != 1 {
			t.Fatalf("stale terms after narrowing: %+v", c.Direct)
		}
		drop := l.form(t, "withdraw")
		drop.Reference = c.Direct[0].ID
		l.submit(t, "sam", drop, nil)
		if state := l.view(t); state.Request == nil || state.Request.ID != ch.Reference || len(state.Direct) != 0 {
			t.Fatal("withdrawing consent damaged review authority")
		}
		l.submit(t, "sam", l.form(t, "consent", lookup), nil)
		l.assign(t, "sam", "disable", nil)
		l.assign(t, "sam", "enable", ErrAssignment)
		l.assign(t, "jo", "enable", nil)
		if c := l.view(t); c.Request != nil || len(c.Direct)+len(c.Options) != 0 {
			t.Fatal("enable restored old pairing")
		}
	}
}

func TestDirectConsentDisableAndEmergencyDisable(t *testing.T) {
	l := newConsentLab(t, credentialTerms)
	ch := l.form(t, "consent", lookup)
	l.submit(t, "sam", ch, nil)
	l.submit(t, "sam", l.form(t, "disable"), nil)
	if c := l.view(t); !c.Disabled || c.Suspended || c.Paused || len(c.Direct)+len(c.Options) != 0 {
		t.Fatalf("disable: %+v", c)
	}
	enable := l.form(t, "enable")
	l.submit(t, "sam", enable, ErrAssignment)
	l.submit(t, "jo", enable, nil)
	l.submit(t, "sam", ch, ErrAssignment)
	if c := l.view(t); c.Disabled || len(c.Direct) != 0 {
		t.Fatal("enable restored direct rights")
	}
	l.submit(t, "sam", l.form(t, "consent", lookup), nil)
	if err := OperateRuntime(t.Context(), l.owner, []string{"disable", "example", "tools", "helper"}); err != nil {
		t.Fatal(err)
	}
	if c := l.view(t); !c.Suspended || len(c.Direct) != 0 {
		t.Fatal("emergency disable retained authority")
	}
	l.submit(t, "jo", l.form(t, "enable"), ErrAssignment)
	l.submit(t, "jo", l.form(t, "resume"), ErrAssignment)
	if err := OperateRuntime(t.Context(), l.owner, []string{"resume", "example", "tools", "helper", "1"}); err != nil {
		t.Fatal(err)
	}
	if c := l.view(t); c.Suspended || len(c.Direct) != 0 {
		t.Fatal("operator resume restored authority")
	}
}

func (l *consentLab) row(t *testing.T, c RuntimeControl, d db.DirectConsent) db.InsertAuthorizationParams {
	t.Helper()
	now := l.clk.Now()
	a := db.InsertAuthorizationParams{ID: uuid.New(), Source: "policy", Tenant: l.Slug, Integration: c.Integration, RuntimeID: c.ID,
		RepresentedUser: c.Person, PolicyVersion: l.Version().Number, RuntimeRevision: l.RuntimeRevision, RuntimeGeneration: &c.Generation,
		Permission: d.Permission, DeclaredPermission: &d.Permission, PermissionSource: "operator", ActionID: d.ActionID,
		AccountID: d.AccountID, AccountVerified: true, ConnectionID: d.ConnectionID, ConnectionLabel: "Example", Resource: d.Resource,
		DirectConsentID: &d.ID, PolicyRuleIds: []string{"lookup"}, MatchedRuleIds: []string{"lookup"},
		AuthorizedAt: now, DispatchBy: new(now.Add(20 * time.Second)), DigestVersion: 1, Digest: hashOf([]byte(d.ActionID)),
		OperationKeyHash: new(hashOf([]byte(uuid.NewString()))), AuthorityHash: new(hashOf([]byte("example")))}
	if d.Permission == "write" {
		a.PolicyRuleIds = []string{"edit"}
		a.MatchedRuleIds = a.PolicyRuleIds
	}
	if b := c.Workload; b != nil {
		a.GateID, a.Origin, a.BindingID, a.AssignmentRevision = l.integrations[c.Integration].GateID, b.Origin, b.ID, &b.Revision
		a.Gateway, a.GatewayRoute = b.Gateway, b.GatewayRoute
		a.DelegationID = c.Request.ID.String()
		if x := b.Interactive; x != nil {
			a.OriginatingSession = new(uuid.New())
			if _, err := l.pool.Exec(t.Context(), `INSERT INTO originating_sessions(id,tenant,authority,person_id,binding)
 VALUES($1,$2,$3,$4,$5)`, a.OriginatingSession, l.Slug, x.Authority, d.PersonID, protected.Hash(x)); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		a.CredentialID = c.CredentialIDs[0]
	}
	return a
}

func assertConstraint(t *testing.T, err error) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatalf("expected constraint refusal, got %v", err)
	}
}

func TestDirectConsentExactEvidence(t *testing.T) {
	for _, doc := range []string{credentialTerms, workloadTerms(false), workloadTerms(true)} {
		l := newConsentLab(t, doc)
		if l.view(t).Workload != nil {
			l.assign(t, "jo", "propose", nil)
			l.assign(t, "sam", "accept", nil)
		}
		l.submit(t, "sam", l.form(t, "consent", lookup, edit), nil)
		c := l.view(t)
		q := db.New(l.pool)
		ctx := t.Context()
		good := l.row(t, c, c.Direct[0])
		for _, change := range []func(*db.InsertAuthorizationParams){
			func(a *db.InsertAuthorizationParams) { a.DirectConsentID = nil },
			func(a *db.InsertAuthorizationParams) { a.DirectConsentID = &c.Direct[1].ID },
			func(a *db.InsertAuthorizationParams) { a.Permission = "write" },
			func(a *db.InsertAuthorizationParams) { a.ConnectionID = "other" },
			func(a *db.InsertAuthorizationParams) { a.AccountID = "other" },
			func(a *db.InsertAuthorizationParams) { a.Resource = new("other") },
			func(a *db.InsertAuthorizationParams) { a.ActionID = "crm.unknown" },
			func(a *db.InsertAuthorizationParams) {
				a.AuthorizedAt = c.Direct[0].ExpiresAt
				a.DispatchBy = new(a.AuthorizedAt.Add(time.Second))
			},
		} {
			bad := good
			change(&bad)
			assertConstraint(t, q.InsertAuthorization(ctx, bad))
		}
		if good.OriginatingSession != nil {
			missing := good
			missing.OriginatingSession = nil
			assertConstraint(t, q.InsertAuthorization(ctx, missing))
		}
		if err := q.InsertAuthorization(ctx, good); err != nil {
			t.Fatal(err)
		}
		write := l.row(t, c, c.Direct[1])
		if err := q.InsertAuthorization(ctx, write); err != nil {
			t.Fatal(err)
		}
		drop := l.form(t, "withdraw")
		drop.Reference = *write.DirectConsentID
		l.submit(t, "sam", drop, nil)
		write.ID, write.OperationKeyHash = uuid.New(), new(hashOf([]byte("another")))
		assertConstraint(t, q.InsertAuthorization(ctx, write))
		var closed bool
		err := l.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM authorizations WHERE action_id='crm.update'
 AND outcome='not-executed' AND replay_blocked) AND EXISTS (SELECT FROM authorizations WHERE id=$1 AND NOT replay_blocked)
 AND EXISTS(SELECT FROM audit_events WHERE type='direct_consent.withdrawn')`, good.ID).Scan(&closed)
		if err != nil || !closed {
			t.Fatalf("withdrawal affected the wrong operation: %v %v", closed, err)
		}
		_, err = l.pool.Exec(ctx, `UPDATE direct_consents SET withdrawn_at=NULL WHERE id=$1`, drop.Reference)
		assertConstraint(t, err)
		if good.OriginatingSession != nil {
			if _, err := l.pool.Exec(ctx, "UPDATE originating_sessions SET ended_at=$1 WHERE id=$2", l.clk.Now(), good.OriginatingSession); err != nil {
				t.Fatal(err)
			}
			_, err = l.pool.Exec(ctx, `UPDATE authorizations SET dispatched_at=authorized_at,claimant_hash=repeat('d',64) WHERE id=$1`, good.ID)
			assertConstraint(t, err)
		}
	}
}

func TestDirectConsentSharedPause(t *testing.T) {
	doc := strings.Replace(workloadTerms(true), "        interactive:", "        gateway_spiffe_id: spiffe://example.org/connector\n        gateway_route: research\n        interactive:", 1)
	l := newConsentLab(t, doc)
	l.assign(t, "jo", "propose", nil)
	l.assign(t, "sam", "accept", nil)
	l.submit(t, "sam", l.form(t, "consent", lookup, edit), nil)
	before := l.view(t)
	ctx := t.Context()
	q := db.New(l.pool)
	// Capture the generation while opening the shared challenge, before
	// the independent confirmation can arrive. No time elapses on resume.
	challenge := l.row(t, before, before.Direct[0])
	key := db.ActiveRuntimeGenerationParams{Integration: before.Integration, RuntimeID: before.ID}
	generation, err := q.ActiveRuntimeGeneration(ctx, key)
	if err != nil || generation != before.Generation {
		t.Fatalf("start generation: %d %v", generation, err)
	}
	challenge.RuntimeGeneration = &generation
	l.submit(t, "sam", l.form(t, "pause"), nil)
	if generation, err := q.ActiveRuntimeGeneration(ctx, key); err != nil || generation != 0 {
		t.Fatalf("paused runtime can issue fresh challenges: %d %v", generation, err)
	}
	paused := l.view(t)
	if !paused.Paused || len(paused.Direct) != 2 || len(paused.Options) != 0 || paused.Request == nil {
		t.Fatalf("pause lost consent: %+v", paused)
	}
	assertConstraint(t, q.InsertAuthorization(ctx, challenge))
	drop := l.form(t, "withdraw")
	drop.Reference = before.Direct[1].ID
	l.submit(t, "sam", drop, nil)
	l.submit(t, "jo", l.form(t, "resume"), nil)
	assertConstraint(t, q.InsertAuthorization(ctx, challenge))
	after := l.view(t)
	if len(after.Direct) != 1 || after.Direct[0].ID != before.Direct[0].ID || after.Request.ID != before.Request.ID {
		t.Fatal("resume changed earlier agreements")
	}
	fresh := l.row(t, after, after.Direct[0])
	if _, err := l.pool.Exec(ctx, `UPDATE originating_sessions SET binding='another-binding' WHERE id=$1`, fresh.OriginatingSession); err != nil {
		t.Fatal(err)
	}
	assertConstraint(t, q.InsertAuthorization(ctx, fresh))
	if err := q.InsertAuthorization(ctx, l.row(t, after, after.Direct[0])); err != nil {
		t.Fatal(err)
	}
}

func TestDirectConsentReassignment(t *testing.T) {
	l := newConsentLab(t, credentialTerms)
	l.submit(t, "sam", l.form(t, "consent", lookup), nil)
	replacement := strings.Replace(strings.Replace(credentialTerms, "runtime_revision: 1", "runtime_revision: 2", 1), "person: sam", "person: jo", 1)
	l.load(t, strings.Replace(replacement, strings.Repeat("b", 64), strings.Repeat("c", 64), 1))
	if _, err := l.Control(t.Context(), l.pool, l.clk, "sam", "tools", "helper"); !errors.Is(err, ErrAssignment) {
		t.Fatal("former owner retained visibility")
	}
	restored := strings.Replace(credentialTerms, "runtime_revision: 1", "runtime_revision: 3", 1)
	l.load(t, strings.Replace(restored, strings.Repeat("b", 64), strings.Repeat("d", 64), 1))
	if len(l.view(t).Direct) != 0 {
		t.Fatal("reassignment restored an old agreement")
	}
}

func TestDirectConsentStorageRequiresCurrentAssignment(t *testing.T) {
	l := newConsentLab(t, credentialTerms)
	l.submit(t, "sam", l.form(t, "consent", lookup), nil)
	// A reference cannot be planted for a different Person or revision and
	// become valid after a later reassignment. Service credentials cannot
	// create enrollment or rewrite history.
	copyTerm := `INSERT INTO direct_consents(id,tenant,integration,runtime_id,runtime_revision,policy_version,person_id,connection_id,
 account_id,action_id,permission,accepted_at,expires_at)
 SELECT $1,tenant,integration,runtime_id,$2,policy_version,(SELECT person_id FROM people WHERE handle=$3),
 connection_id,account_id,action_id,permission,accepted_at,expires_at FROM direct_consents LIMIT 1`
	_, err := l.pool.Exec(t.Context(), copyTerm, uuid.New(), 1, "jo")
	assertConstraint(t, err)
	_, err = l.pool.Exec(t.Context(), copyTerm, uuid.New(), 2, "sam")
	assertConstraint(t, err)
	l.submit(t, "jo", l.form(t, "pause"), nil)
	_, err = l.pool.Exec(t.Context(), copyTerm, uuid.New(), 1, "sam")
	assertConstraint(t, err)
}

func TestDirectConsentExpiryBeforeClaim(t *testing.T) {
	l := newConsentLab(t, credentialTerms)
	l.submit(t, "sam", l.form(t, "consent", lookup), nil)
	l.clk.Advance(day - time.Second)
	c := l.view(t)
	row := l.row(t, c, c.Direct[0])
	ctx := t.Context()
	if err := db.New(l.pool).InsertAuthorization(ctx, row); err != nil {
		t.Fatal(err)
	}
	l.clk.Advance(time.Second)
	// The claim window remains open, but the personal agreement has ended.
	_, err := l.pool.Exec(ctx, `UPDATE authorizations SET dispatched_at=$1,claimant_hash=repeat('a',64) WHERE id=$2`, l.clk.Now(), row.ID)
	assertConstraint(t, err)
}

func TestDirectConsentConcurrentForms(t *testing.T) {
	l := newConsentLab(t, credentialTerms)
	ch := l.form(t, "consent", lookup)
	ch.SessionHash = testSession("sam")
	results := make(chan error, 2)
	ctx := t.Context()
	for range 2 {
		go func() { results <- l.ChangeControl(ctx, l.pool, l.clk, "sam", ch) }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrAssignment) || len(l.view(t).Direct) != 1 {
		t.Fatalf("concurrent consent: %v, %v", first, second)
	}
}
