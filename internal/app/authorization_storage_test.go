package app_test

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

func storageConn(t *testing.T, url string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(t.Context()) })
	return conn
}

func TestAuthorizationStorageUpgradePreservesHistoricalClaims(t *testing.T) {
	oa := oatest.Start(t, household)
	req := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "edit", "open"))
	decide(t, oa, "alice-subject", req, "approve")
	oa.Stop()
	rollBackTo(t, oa, 22)
	conn := storageConn(t, oa.DatabaseURL)
	ctx := t.Context()
	// The released writer names only these columns. Keep the original
	// grant and an unresolved write, including its exact Invocation digest.
	insert := `INSERT INTO authorizations (id, tenant, integration, runtime_id, grant_id, action_id,
 permission, digest_version, digest, authorized_at, outcome_due_by)
 SELECT $1,tenant,integration,runtime_id,id,action_pattern,ceiling,digest_version,digest,issued_at,issued_at+interval '5 minutes'
 FROM grants WHERE approval_request_id=$2 RETURNING grant_id, digest`
	var grant uuid.UUID
	var digest string
	id := uuid.New()
	if err := conn.QueryRow(ctx, insert, id, req.Id).Scan(&grant, &digest); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "UPDATE authorizations SET outcome='unknown',outcome_at=authorized_at WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	owner := pgtest.OwnerURL(t, oa.DatabaseURL)
	if err := store.Migrate(ctx, owner, oa.DatabaseURL); err != nil {
		t.Fatal(err)
	}
	var preserved bool
	if err := conn.QueryRow(ctx, `SELECT source='grant' AND grant_id=$2 AND digest=$3 AND outcome='unknown'
 AND policy_version IS NULL AND runtime_revision IS NULL AND matched_rule_ids IS NULL
 AND policy_rule_ids IS NULL AND operation_key_hash IS NULL
 FROM authorizations WHERE id=$1`, id, grant, digest).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("lost or invented historical evidence: preserved=%v err=%v", preserved, err)
	}
	// A pre-activation binary rollback still writes the old shape.
	if err := conn.QueryRow(ctx, insert, uuid.New(), req.Id).Scan(&grant, &digest); err != nil {
		t.Fatal(err)
	}
	oa = oa.Restart("")
	unsettled(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "edit", "retry"), req)
}

func TestPreparedReviewRecordsNamedRules(t *testing.T) {
	doc := strings.Replace(household, "  - match:", "  - id: all-crm\n    match:", 1)
	oa := oatest.Start(t, doc, oatest.WithEnv("OA_POLICY_DISPATCH", "true"))
	gw := oa.Integration(gatewayToken)
	req := pendingRef(t, authorize(gw, "alice-assistant", "edit", "open"))
	approveAs(t, oa, req, map[string]string{"shape": "exact"})
	auth := allowed(t, authorize(gw, "alice-assistant", "edit", "execute"))
	var ok bool
	err := storageConn(t, oa.DatabaseURL).QueryRow(t.Context(), `SELECT a.matched_rule_ids=ARRAY['all-crm']
 AND a.policy_rule_ids IS NULL AND a.source='grant' AND a.operation_key_hash IS NULL
 AND e.event#>>'{data,rule_ids}'='all-crm' AND e.event#>>'{data,source}'='grant'
 FROM authorizations a JOIN audit_events e ON e.event->>'authorization_id'=a.id::text
 WHERE a.id=$1 AND e.type='authorization.allowed'`, auth.Id).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("missing reviewed rule evidence: %v", err)
	}
}

func TestAuthorizationStorageSnapshotsActualCall(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	req := pendingRef(t, authorize(gw, "alice-assistant", "edit", "open"))
	approveAs(t, oa, req, map[string]string{"shape": "lease", "ceiling": "write"})
	oa = oa.Restart(household + "# another version of the same rules\n")
	sibling := allowed(t, authorizeAs(oa.Integration(gatewayToken), "list", "fakecrm.contacts.list", "read", "sibling"))
	conn := storageConn(t, oa.DatabaseURL)
	var ok bool
	err := conn.QueryRow(t.Context(), `SELECT a.source='grant' AND a.grant_id=$2
 AND a.policy_version=2 AND g.policy_version=1 AND a.runtime_revision=1
 AND a.represented_user='alice' AND a.person_id=p.person_id AND a.principal='personal'
 AND a.connection_id='conn-household-crm' AND a.account_id='acct-42' AND a.account_verified
 AND a.connection_label='Household CRM' AND a.resource IS NULL
 AND a.action_id='fakecrm.contacts.list' AND a.digest=$3 AND a.digest_version=1
 AND a.permission='read' AND a.declared_permission='read' AND a.permission_source='legacy'
 AND a.credential_id=$4 AND a.binding_id IS NULL AND a.assignment_revision IS NULL
 AND a.policy_rule_ids IS NULL AND a.matched_rule_ids='{}'::text[]
 FROM authorizations a JOIN grants g ON g.id=a.grant_id
 JOIN people p ON p.tenant=a.tenant AND p.handle='alice' WHERE a.id=$1`,
		sibling.Id, sibling.Grant.Id, oatest.Hash("list"), oatest.Hash("alice-assistant")).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("stored Grant scope instead of the actual call: %v, %v", ok, err)
	}
}

func TestCompatibilityOutcomeKeepsActualLeaseCall(t *testing.T) {
	oa := oatest.Start(t, household)
	post := func(account, seed string) *oatest.Response {
		inv := invocation("alice-assistant", seed)
		inv["connection"].(map[string]any)["account"] = map[string]any{"id": account, "verified": false}
		return oa.Integration(gatewayToken).Post("/v1/authorizations", map[string]any{"invocation": inv}, seed)
	}
	req := pendingRef(t, post("original", "review"))
	approveAs(t, oa, req, map[string]string{"shape": "lease", "ceiling": "write"})
	oa = oa.Restart(household + "# execution version\n")
	claim := allowed(t, post("actual", "call"))
	oa = oa.Restart(household + "# reporting version\n")
	for _, result := range []string{"unknown", "executed"} {
		if r := reportOutcome(oa.Integration(gatewayToken), claim, result, result); r.Status != 200 {
			t.Fatal(r.Status, r.Body)
		}
	}
	for _, kind := range []string{"outcome.reported", "outcome.settled"} {
		events := eventsOfType(oa.AuditEvents(), kind)
		if len(events) != 1 || events[0]["scope"].(map[string]any)["account"] != "actual" || events[0]["policy_version"] != float64(2) {
			t.Errorf("lost execution evidence: %s", mustJSON(events))
		}
	}
}

func sqlFailure(t *testing.T, err error, codes ...string) {
	t.Helper()
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		for _, code := range codes {
			if pg.Code == code {
				return
			}
		}
	}
	t.Fatalf("expected SQLSTATE %v, got %v", codes, err)
}

func execStorage(t *testing.T, c *pgx.Conn, sql string, args ...any) {
	t.Helper()
	if _, err := c.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// Exercise the storage contract independently of the operator command.
// The original service remains in its default reviewed-only mode.
func activateStorage(t *testing.T, url string) *pgx.Conn {
	t.Helper()
	owner := storageConn(t, pgtest.OwnerURL(t, url))
	execStorage(t, owner, "INSERT INTO authorization_minimum DEFAULT VALUES")
	execStorage(t, owner, "INSERT INTO runtime_controls(integration,runtime_id) VALUES('gateway','alice-assistant')")
	writer := storageConn(t, url)
	execStorage(t, writer, "SET open_approval.authorization_contract = '2'")
	return writer
}

func directAutomation(t *testing.T) (*oatest.Instance, db.InsertAuthorizationParams) {
	t.Helper()
	doc := strings.Replace(household, "person: alice\n      type: personal", "type: automation", 1)
	doc = strings.Replace(doc, "[represented_user]", "[sam]", 1)
	oa := oatest.Start(t, doc)
	return oa, db.InsertAuthorizationParams{
		ID: uuid.New(), Source: "policy", Tenant: "household", Integration: "gateway", RuntimeID: "alice-assistant",
		CredentialID: oatest.Hash("alice-assistant"), PolicyVersion: 1, RuntimeRevision: 1, RuntimeGeneration: new(int64(1)),
		DigestVersion: 1, Digest: oatest.Hash("contacts"), AuthorizedAt: oatest.Epoch,
		ConnectionID: "conn-household-crm", ConnectionLabel: "Household CRM", AccountID: "acct-42", AccountVerified: true,
		ActionID: "fakecrm.contacts.list", Permission: "read", DeclaredPermission: new("read"), PermissionSource: "operator",
		MatchedRuleIds: []string{"list-contacts"}, PolicyRuleIds: []string{"list-contacts"},
		AuthorityHash: new(oatest.Hash("authority")), OperationKeyHash: new(oatest.Hash("operation")),
		DispatchBy: new(oatest.Epoch.Add(30 * time.Second)),
	}
}

func TestAuthorizationStorageMinimumFencesOldConnections(t *testing.T) {
	oa, params := directAutomation(t)
	ctx := t.Context()
	old := storageConn(t, oa.DatabaseURL)
	execStorage(t, old, "SET open_approval.api_version = '2'")
	// An old session and cached reply exist before any direct call.
	execStorage(t, old, `INSERT INTO idempotency_keys(integration,retry_key,request_hash,created_at,expires_at)
 VALUES ('gateway','key',decode(repeat('ab',32),'hex'),now(),now()+interval '1 hour')`)
	execStorage(t, old, `INSERT INTO sessions(token_hash,login,created_at,last_seen_at,expires_at)
 VALUES (decode(repeat('cd',32),'hex'),'{}',now(),now(),now()+interval '1 hour')`)
	check := func(c *pgx.Conn, want int) {
		t.Helper()
		for _, table := range []string{"runtime_sets", "sessions", "idempotency_keys"} {
			var n int
			if err := c.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != want {
				t.Fatalf("%s visibility %d want %d, err %v", table, n, want, err)
			}
		}
	}
	check(old, 1)
	sqlFailure(t, db.New(old).InsertAuthorization(ctx, params), "42501", "23514")
	_, err := old.Exec(ctx, "INSERT INTO authorization_minimum DEFAULT VALUES")
	sqlFailure(t, err, "42501")
	writer := activateStorage(t, oa.DatabaseURL)
	check(old, 0)
	check(storageConn(t, oa.DatabaseURL), 0)
	check(writer, 1)
	owner := storageConn(t, pgtest.OwnerURL(t, oa.DatabaseURL))
	for _, stmt := range []string{"DELETE FROM authorization_minimum", "UPDATE authorization_minimum SET minimum=1", "TRUNCATE authorization_minimum CASCADE"} {
		_, err := owner.Exec(ctx, stmt)
		sqlFailure(t, err, "23514")
	}
	// A plain TRUNCATE is rejected by the enrollment FK before triggers run.
	_, err = owner.Exec(ctx, "TRUNCATE authorization_minimum")
	sqlFailure(t, err, "0A000")
	if err := store.Migrate(ctx, pgtest.OwnerURL(t, oa.DatabaseURL), oa.DatabaseURL); err != nil {
		t.Fatal(err)
	}
	check(old, 0)
	check(writer, 1)
	env := upgradeEnv(t, oa, oatest.WithPolicyFile("tenant.yaml", household))
	if code, _, msg := run(t, env, "serve"); code == 0 || !strings.Contains(msg, "requires a newer authorization contract") {
		t.Fatalf("incompatible restart: exit %d, %s", code, msg)
	}
}

func TestAuthorizationStorageExclusiveEvidence(t *testing.T) {
	oa, good := directAutomation(t)
	oa.Stop()
	conn := activateStorage(t, oa.DatabaseURL)
	ctx := t.Context()
	q := db.New(conn)
	// Each rejection must be due to the malformed evidence, never a reused
	// primary key or missing privileges.
	for name, corrupt := range map[string]func(*db.InsertAuthorizationParams){
		"unknown source":     func(r *db.InsertAuthorizationParams) { r.Source = "other" },
		"neither source":     func(r *db.InsertAuthorizationParams) { r.Source = "grant"; r.PolicyRuleIds = nil },
		"no direct basis":    func(r *db.InsertAuthorizationParams) { r.PolicyRuleIds = nil },
		"empty direct basis": func(r *db.InsertAuthorizationParams) { r.PolicyRuleIds = []string{} },
		"unmatched rule":     func(r *db.InsertAuthorizationParams) { r.PolicyRuleIds = []string{"missing"} },
		"missing matches":    func(r *db.InsertAuthorizationParams) { r.MatchedRuleIds = nil },
		"blank ID": func(r *db.InsertAuthorizationParams) {
			r.MatchedRuleIds = []string{""}
			r.PolicyRuleIds = r.MatchedRuleIds
		},
		"duplicate ID":         func(r *db.InsertAuthorizationParams) { r.MatchedRuleIds = []string{"list-contacts", "list-contacts"} },
		"untrusted":            func(r *db.InsertAuthorizationParams) { r.PermissionSource = "provider" },
		"unknown":              func(r *db.InsertAuthorizationParams) { r.DeclaredPermission = nil },
		"destructive":          func(r *db.InsertAuthorizationParams) { r.Permission = "destructive" },
		"lowered":              func(r *db.InsertAuthorizationParams) { r.DeclaredPermission = new("write") },
		"unknown policy":       func(r *db.InsertAuthorizationParams) { r.PolicyVersion = 17 },
		"changed registration": func(r *db.InsertAuthorizationParams) { r.RuntimeRevision = 2 },
		"wrong Tenant":         func(r *db.InsertAuthorizationParams) { r.Tenant = "neighbours" },
		"wrong credential":     func(r *db.InsertAuthorizationParams) { r.CredentialID = oatest.Hash("bob-assistant") },
		"wrong Person":         func(r *db.InsertAuthorizationParams) { r.RepresentedUser = "bob" },
		"no credential":        func(r *db.InsertAuthorizationParams) { r.CredentialID = "" },
		"mixed identity":       func(r *db.InsertAuthorizationParams) { r.BindingID = "extra" },
		"missing account":      func(r *db.InsertAuthorizationParams) { r.AccountID = "" },
		"missing connection":   func(r *db.InsertAuthorizationParams) { r.ConnectionID = "" },
		"empty action":         func(r *db.InsertAuthorizationParams) { r.ActionID = "" },
		"empty digest":         func(r *db.InsertAuthorizationParams) { r.Digest = "" },
		"no operation":         func(r *db.InsertAuthorizationParams) { r.OperationKeyHash = nil },
		"no authority":         func(r *db.InsertAuthorizationParams) { r.AuthorityHash = nil },
		"no claim limit":       func(r *db.InsertAuthorizationParams) { r.DispatchBy = nil },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			bad.ID = uuid.New()
			corrupt(&bad)
			sqlFailure(t, q.InsertAuthorization(ctx, bad), "23514", "23503")
		})
	}
	if err := q.InsertAuthorization(ctx, good); err != nil {
		t.Fatal(err)
	}
	row, err := q.AuthorizationHistory(ctx, db.AuthorizationHistoryParams{Tenant: good.Tenant, ID: good.ID})
	if err != nil || row.Source != "policy" || row.GrantID != nil || len(row.PolicyRuleIds) != 1 || row.PolicyRuleIds[0] != "list-contacts" {
		t.Fatalf("direct history: %v %+v", err, row)
	}
	if _, err := q.AuthorizationHistory(ctx, db.AuthorizationHistoryParams{Tenant: "neighbours", ID: good.ID}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("history crossed Tenant")
	}
	var synthetic int
	if err := conn.QueryRow(ctx, `SELECT (SELECT count(*) FROM grants)+(SELECT count(*) FROM decisions)+(SELECT count(*) FROM approval_requests)`).Scan(&synthetic); err != nil || synthetic != 0 {
		t.Fatal("direct history manufactured human review")
	}
}

func TestAuthorizationStorageImmutableContext(t *testing.T) {
	oa, good := directAutomation(t)
	oa.Stop()
	ctx := t.Context()
	conn := activateStorage(t, oa.DatabaseURL)
	if err := db.New(conn).InsertAuthorization(ctx, good); err != nil {
		t.Fatal(err)
	}
	owner := storageConn(t, pgtest.OwnerURL(t, oa.DatabaseURL))
	for _, stmt := range []string{
		"UPDATE authorizations SET digest = repeat('1',64)",
		"UPDATE authorizations SET account_id='different'",
		"UPDATE authorizations SET matched_rule_ids=ARRAY['list-contacts','extra']",
		"UPDATE authorizations SET authorized_at=authorized_at+interval '1 second'",
	} {
		_, err := conn.Exec(ctx, stmt)
		sqlFailure(t, err, "42501")
		_, err = owner.Exec(ctx, stmt)
		sqlFailure(t, err, "23514")
	}
	for _, key := range []string{"policy_version", "runtime_revision", "principal", "credential_id", "connection_id", "account_id", "account_verified", "permission_source", "declared_permission", "matched_rule_ids", "policy_rule_ids", "authority_hash", "dispatch_by"} {
		t.Run(key, func(t *testing.T) {
			_, err := conn.Exec(ctx, `INSERT INTO authorizations SELECT
 (jsonb_populate_record(a,jsonb_build_object('id',gen_random_uuid(),'operation_key_hash',repeat('1',64),$1::text,NULL))).*
 FROM authorizations a WHERE a.id=$2`, key, good.ID)
			sqlFailure(t, err, "23514")
		})
	}
	_, err := conn.Exec(ctx, `INSERT INTO authorizations SELECT
 (jsonb_populate_record(a,jsonb_build_object('id',gen_random_uuid(),'operation_key_hash',repeat('2',64),
 'matched_rule_ids',ARRAY['list-contacts',NULL]::text[]))).*
 FROM authorizations a WHERE a.id=$1`, good.ID)
	sqlFailure(t, err, "23514")
	execStorage(t, conn, "UPDATE authorizations SET replay_blocked=true WHERE id=$1", good.ID)
	_, err = conn.Exec(ctx, "UPDATE authorizations SET replay_blocked=false WHERE id=$1", good.ID)
	sqlFailure(t, err, "23514")
}

func TestAuthorizationStorageOperationSurvivesPruning(t *testing.T) {
	oa, call := directAutomation(t)
	oa.Stop()
	ctx := t.Context()
	c := activateStorage(t, oa.DatabaseURL)
	q := db.New(c)
	if err := q.InsertAuthorization(ctx, call); err != nil {
		t.Fatal(err)
	}
	retry := call
	retry.ID = uuid.New()
	sqlFailure(t, q.InsertAuthorization(ctx, retry), "23505")
	// The retention worker may remove finalized history. Replaying a key
	// must still fail, including with changed inputs or a new authority.
	execStorage(t, c, "UPDATE authorizations SET replay_blocked=true WHERE id=$1", call.ID)
	execStorage(t, c, "DELETE FROM authorizations WHERE id=$1", call.ID)
	retry.Digest = oatest.Hash("another call")
	retry.AuthorityHash = new(oatest.Hash("another authority"))
	sqlFailure(t, q.InsertAuthorization(ctx, retry), "23505")
	var intact bool
	err := c.QueryRow(ctx, `SELECT authorization_id=$1 AND authority_hash=$2 AND digest=$3 AND digest_version=1
 AND runtime_id=$4 AND source='policy' FROM authorization_operations
 WHERE tenant=$5 AND integration=$6 AND operation_key_hash=$7`, call.ID, *call.AuthorityHash,
		call.Digest, call.RuntimeID, call.Tenant, call.Integration, *call.OperationKeyHash).Scan(&intact)
	if err != nil || !intact {
		t.Fatalf("lost operation: %v %v", intact, err)
	}
	for _, stmt := range []string{"DELETE FROM authorization_operations", "UPDATE authorization_operations SET digest='other'", "INSERT INTO authorization_operations DEFAULT VALUES"} {
		_, err := c.Exec(ctx, stmt)
		sqlFailure(t, err, "42501")
	}
}

func TestAuthorizationStorageWriteExclusionAcrossSources(t *testing.T) {
	oa, direct := directAutomation(t)
	ctx := t.Context()
	ref := pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "edit", "ask"))
	decideAs(t, oa, "sam-subject", ref, "approve", map[string]string{"shape": "lease", "ceiling": "write"})
	oa.Stop()
	compatibility := storageConn(t, oa.DatabaseURL)
	var grant uuid.UUID
	if err := compatibility.QueryRow(ctx, "SELECT id FROM grants WHERE approval_request_id=$1", ref.Id).Scan(&grant); err != nil {
		t.Fatal(err)
	}

	direct.ActionID = "fakecrm.contacts.update"
	direct.Digest = oatest.Hash("edit")
	direct.Permission, direct.DeclaredPermission = "write", new("write")
	direct.MatchedRuleIds = []string{"update-contact"}
	direct.PolicyRuleIds = direct.MatchedRuleIds
	reviewed := direct
	reviewed.ID, reviewed.Source, reviewed.GrantID = uuid.New(), "grant", &grant
	reviewed.OperationKeyHash = new(oatest.Hash("reviewed"))
	reviewed.PolicyRuleIds = nil
	reviewed.MatchedRuleIds = []string{}
	// Reviewed compatibility calls keep the original report clock. They
	// must still block the same write under the new operation contract.
	legacy := reviewed
	legacy.RuntimeGeneration = nil
	legacy.ID = uuid.New()
	legacy.OperationKeyHash, legacy.AuthorityHash, legacy.DispatchBy = nil, nil, nil
	legacy.OutcomeDueBy = new(legacy.AuthorizedAt.Add(5 * time.Minute))
	legacy.PermissionSource = "legacy"
	if err := db.New(compatibility).InsertAuthorization(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	c := activateStorage(t, oa.DatabaseURL)
	q := db.New(c)
	sqlFailure(t, q.InsertAuthorization(ctx, direct), "23505")
	execStorage(t, c, "UPDATE authorizations SET outcome='executed',outcome_at=authorized_at WHERE id=$1", legacy.ID)
	// A fresh unversioned call can no longer use the enrolled Runtime.
	legacy.ID = uuid.New()
	sqlFailure(t, q.InsertAuthorization(ctx, legacy), "23514")
	both := direct
	both.GrantID = &grant
	sqlFailure(t, q.InsertAuthorization(ctx, both), "23514")
	both.Source = "grant"
	sqlFailure(t, q.InsertAuthorization(ctx, both), "23514")
	other := reviewed
	other.RuntimeID = "bob-assistant"
	other.RepresentedUser = "bob"
	other.CredentialID = oatest.Hash("bob-assistant")
	sqlFailure(t, q.InsertAuthorization(ctx, other), "23514")
	if err := q.InsertAuthorization(ctx, direct); err != nil {
		t.Fatal(err)
	}
	legacy.ID = uuid.New()
	sqlFailure(t, q.InsertAuthorization(ctx, legacy), "23505")
	sqlFailure(t, q.InsertAuthorization(ctx, reviewed), "23505")
	claim := `UPDATE authorizations SET dispatched_at=authorized_at+interval '1 second',
 claimant_hash=repeat('a',64), outcome_due_by=authorized_at+interval '301 seconds' WHERE id=$1`
	execStorage(t, c, claim, direct.ID)
	_, err := c.Exec(ctx, "UPDATE authorizations SET claimant_hash=repeat('b',64) WHERE id=$1", direct.ID)
	sqlFailure(t, err, "23514")
	execStorage(t, c, "UPDATE authorizations SET outcome='unknown', outcome_at=outcome_due_by WHERE id=$1", direct.ID)
	sqlFailure(t, q.InsertAuthorization(ctx, reviewed), "23505")
	_, err = c.Exec(ctx, "DELETE FROM authorizations WHERE id=$1", direct.ID)
	sqlFailure(t, err, "23514")
	execStorage(t, c, `UPDATE authorizations SET settled_outcome='executed',settled_at=outcome_due_by,
 settled_by_kind='integration',settled_by='gateway' WHERE id=$1`, direct.ID)
	if err := q.InsertAuthorization(ctx, reviewed); err != nil {
		t.Fatal(err)
	}
	direct.ID = uuid.New()
	direct.OperationKeyHash = new(oatest.Hash("fresh"))
	sqlFailure(t, q.InsertAuthorization(ctx, direct), "23505")
	// A cancelled, never-claimed write has no report deadline.
	_, err = c.Exec(ctx, "UPDATE authorizations SET replay_blocked=true WHERE id=$1", reviewed.ID)
	sqlFailure(t, err, "23514")
	execStorage(t, c, `UPDATE authorizations SET outcome='not-executed',outcome_at=dispatch_by,replay_blocked=true WHERE id=$1`, reviewed.ID)
	_, err = c.Exec(ctx, claim, reviewed.ID)
	sqlFailure(t, err, "23514")
	if err := q.InsertAuthorization(ctx, direct); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizationStorageSharedOriginAndDelegation(t *testing.T) {
	l := newSharedLab(t)
	client := l.runtime(t)
	session := l.login(t, "chat-alice")
	confirm := func() string {
		t.Helper()
		pending := l.prepare(t, session, uuid.New())
		challenge := l.challenge(t, string(pending.Arguments()))
		b, err := pending.Confirm(t.Context(), client, challenge)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	opened := regexp.MustCompile(`/requests/([0-9a-f-]+)`).FindStringSubmatch(confirm())
	if len(opened) != 2 {
		t.Fatal("no review requested")
	}
	l.approve(t, opened[1])
	if !strings.Contains(confirm(), "private-answer") {
		t.Fatal("missing approved response")
	}
	c := storageConn(t, pgtest.OwnerURL(t, l.oa.DatabaseURL))
	var ok bool
	err := c.QueryRow(t.Context(), `SELECT a.principal='personal' AND a.represented_user='alice'
 AND a.credential_id IS NULL AND a.source='grant' AND a.permission_source='legacy' AND a.declared_permission='read'
 AND a.origin=$1 AND a.gate_id=$2 AND a.gateway=$3 AND a.gateway_route='research'
 AND a.assignment_revision=1 AND a.binding_id='reports'
 AND a.originating_session=$4 AND a.delegation_id=$5 AND a.direct_consent_id IS NULL
 AND a.authority_hash=r.authority AND a.person_id=s.person_id
 FROM authorizations a JOIN grants g ON g.id=a.grant_id
 JOIN protected_requests r ON r.request_id=g.approval_request_id
 JOIN originating_sessions s ON s.id=a.originating_session`,
		dedicatedIdentity, gateIdentity, connectorID, session.ID, l.ref).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("missing shared identity context: %v %v", ok, err)
	}
}
