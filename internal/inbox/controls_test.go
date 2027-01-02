package inbox_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/homelab-0/open-approval/internal/announce"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/channel"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/inbox"
	"github.com/homelab-0/open-approval/internal/linking"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/testsupport/channeltest"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
	"github.com/homelab-0/open-approval/internal/token"
)

const controlsPolicy = `tenant: example
runtime_revision: 1
people:
  sam: {subject: sam-subject}
  jo: {subject: jo-subject}
  pat: {subject: pat-subject}
admins: [jo]
integrations:
  tools:
    token_sha256: [%q]
  secure:
    gate_spiffe_id: spiffe://example.org/gate
runtimes:
  secure:
    researcher:
      type: personal
      person: sam
      workload:
        spiffe_id: spiffe://example.org/researcher
        binding_id: personal-research
        assignment_revision: 1
        route: crm
        account: research-account
        actions: [crm.lookup, crm.edit]
        ceiling: write
        gateway_spiffe_id: spiffe://example.org/connector
        gateway_route: research
        interactive:
          authority: spiffe://example.org/authority
          issuer: https://chat.example.org
          client_id: assistant
          subject: sam-chat
  tools:
    helper:
      type: personal
      person: sam
      credential_ids: [%q]
    batch:
      type: automation
      credential_ids: [%q]
    legacy:
      type: automation
      credential_ids: [%q]
rules:
  - id: research
    match: {integration: secure, runtime: researcher, connection: crm, action: crm.lookup, permission: read}
    approval: none
  - id: update
    match: {integration: secure, runtime: researcher, connection: crm, action: crm.edit, permission: write}
    requirements: [[pat]]
  - id: lookup
    match: {integration: tools, runtime: helper, connection: crm, action: [crm.lookup, crm.manual], permission: read}
    approval: none
  - id: edit
    match: {integration: tools, runtime: helper, connection: crm, action: crm.edit, permission: write}
    approval: none
  - id: manual
    match: {action: crm.manual}
    requirements: [[pat]]
  - id: batch
    match: {integration: tools, runtime: batch, connection: crm, action: crm.edit, permission: write}
    approval: none
`

type controlsLab struct {
	pool         *pgxpool.Pool
	clock        *clock.Fake
	service      *approval.Service
	integration  *policy.Integration
	live         *policy.Live
	sam, jo, pat *oatest.Browser
}

func newControlsLab(t *testing.T) *controlsLab {
	t.Helper()
	return controlsAt(t, time.Now())
}

func controlsAt(t *testing.T, now time.Time) *controlsLab {
	t.Helper()
	ctx := t.Context()
	dsn := pgtest.NewDatabase(t)
	pool := pgtest.ContractPool(t, dsn)
	owner, err := pgx.Connect(ctx, pgtest.OwnerURL(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err = owner.Exec(ctx, "INSERT INTO authorization_minimum DEFAULT VALUES"); err != nil {
		t.Fatal(err)
	}
	const issuer = "https://issuer.example.org"
	clk := clock.NewFake(now.UTC().Truncate(time.Second))
	doc := fmt.Sprintf(controlsPolicy, token.SHA256("tools"), token.SHA256("helper"), token.SHA256("batch"), token.SHA256("legacy"))
	live, err := policy.NewOperationLive(ctx, []byte(doc), policy.LiveOptions{DeploymentIssuer: issuer, Clock: clk, Pool: pool, SessionIdle: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `INSERT INTO runtime_controls(integration,runtime_id) VALUES ('tools','helper'), ('tools','batch'), ('secure','researcher')`); err != nil {
		t.Fatal(err)
	}
	tenant, _ := live.Current().Tenant("example")
	integration, _ := live.Current().IntegrationByToken("tools")
	service := approval.New(pool, clk, approval.Options{MaxPendingPerRuntime: 8, ClaimWindow: 5 * time.Minute})
	public, _ := url.Parse(oatest.PublicURL)
	handler, err := inbox.NewHandler(inbox.Deps{Policies: live, Service: service, Pool: pool, Clock: clk, PublicURL: public, Log: slog.New(slog.DiscardHandler),
		OIDC: config.OIDC{Issuer: issuer}, Sessions: config.Sessions{IdleTimeout: time.Hour}, Linking: linking.New(pool, clk, public, nil), AuditStdout: true})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	instance := &oatest.Instance{InboxURL: server.URL}
	browser := func(actor string) *oatest.Browser {
		sum := sha256.Sum256([]byte(actor))
		if _, err = pool.Exec(ctx, `INSERT INTO sessions(token_hash,issuer,subject,person_id,created_at,last_seen_at,auth_time,expires_at,role_epoch)
 SELECT $1,$2,$3,person_id,$4,$4,$4,$5,$6 FROM people WHERE handle=$7`, sum[:], issuer, actor+"-subject", clk.Now(), clk.Now().Add(time.Hour), tenant.RoleEpoch, actor); err != nil {
			t.Fatal(err)
		}
		return instance.BrowserWithCookie(t, &http.Cookie{Name: "oa_session", Value: actor})
	}
	return &controlsLab{pool, clk, service, integration, live, browser("sam"), browser("jo"), browser("pat")}
}

const helper = "/agents/tools/helper"

func TestControlsVisibility(t *testing.T) {
	l := newControlsLab(t)
	p := l.sam.Get("/agents?q=HELP")
	if p.Status != 200 || !p.Has("agent-tools-helper") || p.Has("agent-tools-batch") {
		t.Fatalf("owner listing: %d %s", p.Status, p.Text("registration-tools-helper"))
	}
	if p = l.pat.Get(helper); p.Status != 404 || strings.Contains(p.Body, "crm.lookup") || l.pat.Get("/agents").Has("agent-tools-helper") {
		t.Fatal("unrelated reviewer saw registration")
	}
	p = l.jo.Get("/agents")
	if !p.Has("agent-tools-batch") || !p.Has("agent-tools-legacy") || p.Has("pause-tools-legacy") || p.Has("direct-consent-tools-helper") {
		t.Fatal("administrator registration visibility or controls")
	}
	reg := p.Text("registration-tools-helper")
	if !strings.Contains(reg, "Credential only") || !strings.Contains(reg, "sam") || strings.Contains(p.Body, token.SHA256("helper")) || strings.Contains(p.Body, "sam-chat") {
		t.Fatalf("credential trust: %s", reg)
	}
	direct, review := p.Text("direct-tools-helper"), p.Text("review-scope-tools-helper")
	if !strings.Contains(direct, "crm.lookup") || strings.Contains(direct, "crm.manual") || !strings.Contains(review, "crm.manual") {
		t.Fatalf("direct %q review %q", direct, review)
	}
}

func form(t *testing.T, p *oatest.Page, id string) *oatest.Form {
	t.Helper()
	f := p.Form(id)
	if f == nil {
		t.Fatalf("missing form %s on %s (%d)", id, p.URL.Path, p.Status)
	}
	return f
}

func agree(t *testing.T, p *oatest.Page, term string) *oatest.Form {
	t.Helper()
	return form(t, p, "direct-consent-tools-helper").Set("term", term).Set("account", "sample").Set("days", "1")
}

func TestControlsOwnerAndAdministrator(t *testing.T) {
	l := newControlsLab(t)
	p := l.sam.Get(helper)
	changes := url.Values{"revision": {"1"}, "generation": {"1"}}
	if l.pat.PostForm(helper+"/controls/pause", changes, p.Origin()).Status != 403 || l.sam.PostForm(helper+"/controls/pause", changes, "https://other.example.org").Status != 403 {
		t.Fatal("unrelated or cross-origin pause")
	}
	if agree(t, p, "read/crm.manual/crm").Submit().Status != 403 || agree(t, p, "write/crm.edit/crm").Set("actor", "jo").Submit().Status != 403 {
		t.Fatal("review-only or forged consent")
	}
	stale := agree(t, p, "read/crm.lookup/crm")
	p = agree(t, p, "write/crm.edit/crm").Submit()
	if p.Status != 200 || !strings.Contains(p.Text("agreements-tools-helper"), "sample") || !strings.Contains(p.Text("agreements-tools-helper"), "Expires") || stale.Submit().Status != 403 {
		t.Fatalf("consent: %d %s", p.Status, p.Text("agreements-tools-helper"))
	}
	if l.jo.Get(helper).Has("withdraw-direct-tools-helper-0") {
		t.Fatal("admin may not withdraw an owner's personal consent")
	}
	p = form(t, p, "pause-tools-helper").Submit()
	if p.Status != 200 || !strings.Contains(p.Body, "Paused") || p.Has("resume-tools-helper") || p.Has("direct-consent-tools-helper") {
		t.Fatalf("pause with zero Grants: %d", p.Status)
	}
	changes.Set("generation", "2")
	if l.sam.PostForm(helper+"/controls/resume", changes, p.Origin()).Status != 403 {
		t.Fatal("owner resumed Runtime")
	}
	p = form(t, p, "withdraw-direct-tools-helper-0").Submit()
	if p.Status != 200 || strings.Contains(p.Body, "sample") {
		t.Fatal("owner could not withdraw while paused")
	}
	p = form(t, l.jo.Get(helper), "resume-tools-helper").Submit()
	if p.Status != 200 || !p.Has("pause-tools-helper") {
		t.Fatal("administrator could not resume")
	}
	p = form(t, l.sam.Get(helper), "disable-tools-helper").Submit()
	if p.Has("enable-tools-helper") || !strings.Contains(p.Body, "Disabled") {
		t.Fatal("owner disable")
	}
	if p = form(t, l.jo.Get(helper), "enable-tools-helper").Submit(); !p.Has("pause-tools-helper") || strings.Contains(p.Body, "sample") {
		t.Fatal("re-enable restored consent or failed")
	}
	p = l.sam.Get(helper)
	l.clock.Advance(16 * time.Minute)
	if agree(t, p, "write/crm.edit/crm").Submit().Status != 403 || !l.sam.Get(helper).Has("reauth-tools-helper") {
		t.Fatal("direct consent must use a recent sign-in")
	}
}

func call(rt, action string) approval.Operation {
	perm := policy.Read
	if action == "crm.edit" {
		perm = policy.Write
	}
	return approval.Operation{Key: uuid.NewString(), Generation: 1, DeclarationSource: policy.Operator, Invocation: approval.Invocation{
		RuntimeID: rt, CredentialID: token.SHA256(rt), Digest: approval.Digest{Version: 1, Value: token.SHA256(action)},
		Connection: approval.Connection{ID: "crm", Label: "Example CRM", Account: approval.ProviderAccount{ID: "sample", Verified: true}},
		Action:     approval.Action{ID: action, Title: "Example action", DeclaredPermission: &perm},
	}}
}

func (l *controlsLab) dispatch(t *testing.T, op approval.Operation, source string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	a, err := l.service.AuthorizeOperation(t.Context(), l.integration, op)
	if err != nil || a.Source != source {
		t.Fatalf("authorize %s: %s %v", source, a.Source, err)
	}
	who := uuid.New()
	if _, err = l.service.ClaimDispatch(t.Context(), l.integration, op, a.AuthorizationID, who); err != nil {
		t.Fatal(err)
	}
	return a.AuthorizationID, who
}

func TestControlsEvidence(t *testing.T) {
	l := newControlsLab(t)
	ch := l.notifications(t)
	ctx := t.Context()
	if _, err := l.service.AuthorizeOperation(ctx, l.integration, call("helper", "crm.no_match")); err == nil {
		t.Fatal("missing refusal")
	}
	if _, err := l.service.AuthorizeOperation(ctx, l.integration, call("helper", "crm.edit")); err == nil || !strings.Contains(l.sam.Get("/activity").Text("events"), "direct_consent_required") {
		t.Error("missing personal consent refusal in Activity")
	}
	if p := agree(t, l.sam.Get(helper), "write/crm.edit/crm").Submit(); p.Status != 200 {
		t.Fatal("consent failed")
	}
	op := call("helper", "crm.edit")
	op.Invocation.Preview = []approval.PreviewEntry{{Label: "example", Value: "private-input-marker"}}
	id, who := l.dispatch(t, op, "policy")
	if err := l.service.ReportOperationOutcome(ctx, l.integration, id, who, approval.Unknown); err != nil {
		t.Fatal(err)
	}
	if p := l.sam.Get(helper); !strings.Contains(p.Text("last-tools-helper"), "Allowed by Policy") || !strings.Contains(p.Text("last-tools-helper"), id.String()) {
		t.Fatalf("last: %s", p.Text("last-tools-helper"))
	}
	path := "/outcomes/" + id.String()
	message := outcomeNotice(t, ch)
	if !strings.Contains(message.Text, "Allowed by Policy") || strings.Contains(message.Text, "private-input-marker") || len(message.Buttons) != 1 || message.Buttons[0].URL != oatest.PublicURL+path {
		t.Fatal("missing or unsafe direct outcome message")
	}
	if l.pat.Get(path).Status != 404 || strings.Contains(l.pat.Get("/activity").Body, id.String()) {
		t.Fatal("unrelated person saw private evidence")
	}
	p := l.sam.Get(path)
	for _, want := range []string{"Allowed by Policy", "sample", "crm.edit", "edit", "Policy version 1", "tools"} {
		if !strings.Contains(p.Text("invocation"), want) {
			t.Errorf("missing %q: %s", want, p.Text("invocation"))
		}
	}
	if strings.Contains(p.Text("invocation"), "Grant") || strings.Contains(p.Body, "restores its Grant") || p.Has("request-link") || !strings.Contains(l.sam.Get("/").Text("unknown-"+id.String()), "Allowed by Policy") {
		t.Error("direct settlement suggests a Grant or omits the source")
	}
	activity := l.sam.Get("/activity").Text("events")
	if strings.Count(activity, "Allowed by Policy") != 1 || !strings.Contains(activity, "Settle unknown outcome") {
		t.Error("one authorization should be distinct from dispatch and settlement")
	}
	for _, s := range []string{"Allowed by Policy", "Dispatch claimed", "Outcome unknown", "Authorization denied", "no_matching_rule", "Direct consent", "edit"} {
		if !strings.Contains(activity, s) {
			t.Errorf("missing %q in activity", s)
		}
	}
	for _, raw := range []string{activity, p.Body, l.jo.Get("/activity/export").Body, l.jo.Get("/agents").Body} {
		for _, secret := range []string{"private-input-marker", op.Key, who.String(), token.SHA256("helper")} {
			if strings.Contains(raw, secret) {
				t.Error("private input or credential in evidence")
			}
		}
	}
	p = form(t, p, "settle-"+id.String()).Set("outcome", "executed").Submit()
	if p.Status != 200 || !p.Has("settlement") || !strings.Contains(l.sam.Get("/activity").Text("events"), "Outcome settled") || strings.Contains(l.sam.Get("/activity").Body, path) {
		t.Error("settlement not recorded")
	}
	id, who = l.dispatch(t, call("batch", "crm.edit"), "policy")
	if err := l.service.ReportOperationOutcome(ctx, l.integration, id, who, approval.Unknown); err != nil {
		t.Fatal(err)
	}
	path = "/outcomes/" + id.String()
	if l.sam.Get(path).Status != 404 || l.pat.Get(path).Status != 404 || !l.jo.Get(path).Has("settle-"+id.String()) {
		t.Fatal("automation settlement must be admin-only")
	}
}

func (l *controlsLab) notifications(t *testing.T) *channeltest.Fake {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ch := channeltest.Start(t)
	for _, p := range []string{"sam", "pat"} {
		if _, err := l.pool.Exec(ctx, `INSERT INTO linked_accounts(id,tenant,person,channel,platform_user_id,mfa_at_link,linked_at)
 VALUES($1,'example',$2,'discord',$2,true,$3)`, uuid.New(), p, l.clock.Now()); err != nil {
			cancel()
			t.Fatal(err)
		}
	}
	public, _ := url.Parse(oatest.PublicURL)
	a := announce.New(announce.Deps{Pool: l.pool, Clock: l.clock, Policies: l.live, Approvals: l.service, Channels: []channel.Channel{ch}, PublicURL: public, Log: slog.New(slog.DiscardHandler)})
	done := make(chan struct{})
	go func() { defer close(done); a.Run(ctx, 10*time.Millisecond) }()
	t.Cleanup(func() { cancel(); <-done })
	return ch
}

func outcomeNotice(t *testing.T, ch *channeltest.Fake) channel.Message {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(ch.Messages("sam")) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	messages := ch.Messages("sam")
	if len(messages) != 1 || strings.Contains(messages[0].Text, "helper ran") {
		t.Fatal("ambiguous or missing outcome notification")
	}
	return messages[0]
}

func TestControlsReviewAndNotifications(t *testing.T) {
	l := newControlsLab(t)
	ctx := t.Context()
	ch := l.notifications(t)
	agree(t, l.sam.Get(helper), "read/crm.lookup/crm").Submit()
	l.dispatch(t, call("helper", "crm.lookup"), "policy")
	if p := l.sam.Get("/"); p.Status != 200 || strings.Contains(p.Body, "crm.lookup") {
		t.Fatal("quiet read appeared in inbox")
	}
	op := call("helper", "crm.manual")
	op.Invocation.Action.DeclaredPermission = new(policy.Write)
	a, err := l.service.AuthorizeOperation(ctx, l.integration, op)
	if err != nil || a.Request == nil {
		t.Fatalf("review %v: %v", a, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(ch.Messages("pat")) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if ch.Attempts("sam") != 0 || len(ch.Messages("pat")) != 1 || !strings.Contains(ch.Messages("pat")[0].Text, "crm.manual") {
		t.Fatal("expected only a review notification")
	}
	var n int
	if err := l.pool.QueryRow(ctx, "SELECT count(*) FROM channel_messages").Scan(&n); err != nil || n != 1 {
		t.Fatalf("queued messages: %d %v", n, err)
	}
	if !strings.Contains(l.sam.Get(helper).Text("work-tools-helper"), "1 pending request") {
		t.Error("pending review missing")
	}
	p := l.pat.Get("/requests/" + a.Request.ID.String())
	if p = form(t, p, "decision").Set("verdict", "approve").Submit(); p.Status != 200 {
		t.Fatalf("decision: %d", p.Status)
	}
	if !strings.Contains(l.sam.Get("/grants").Text("kill-tools-helper"), "Pause") || !strings.Contains(l.sam.Get(helper).Text("work-tools-helper"), "1 active Grant") {
		t.Error("missing pause or active Grant")
	}
	op.Key = uuid.NewString()
	id, who := l.dispatch(t, op, "grant")
	if metrics := l.metrics(true); !strings.Contains(metrics, `open_approval_authorizations_last_5m{source="grant"} 1`) {
		t.Error("missing Grant in metrics")
	}
	for _, s := range []string{l.sam.Get(helper).Text("last-tools-helper"), l.sam.Get("/activity").Text("events")} {
		if !strings.Contains(s, "Allowed by Grant") || !strings.Contains(s, id.String()) {
			t.Error("missing reviewed authority")
		}
	}
	if err = l.service.ReportOperationOutcome(ctx, l.integration, id, who, approval.Unknown); err != nil {
		t.Fatal(err)
	}
	p = l.pat.Get("/outcomes/" + id.String())
	if !p.Has("request-link") || !strings.Contains(p.Text("invocation"), "Allowed by Grant") || !p.Has("settle-"+id.String()) {
		t.Fatalf("reviewed settlement: %s", p.Text("invocation"))
	}
	if message := outcomeNotice(t, ch); !strings.Contains(message.Text, "Allowed by Grant") {
		t.Fatal("missing reviewed authority in notification")
	}
}

func (l *controlsLab) metrics(stdout bool) string {
	reg := prometheus.NewRegistry()
	httpx.RegisterEvidence(reg, l.pool, l.clock, stdout)
	w := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return w.Body.String()
}

func TestControlsMetricsAndRetention(t *testing.T) {
	ctx := t.Context()
	l := controlsAt(t, time.Now().Add(-405*24*time.Hour))
	if _, err := l.service.AuthorizeOperation(ctx, l.integration, call("helper", "crm.absent")); err == nil {
		t.Fatal("missing refusal")
	}
	id, who := l.dispatch(t, call("batch", "crm.edit"), "policy")
	if err := l.service.ReportOperationOutcome(ctx, l.integration, id, who, approval.Unknown); err != nil {
		t.Fatal(err)
	}
	q := db.New(l.pool)
	head, err := q.AuditChainHead(ctx, "example")
	if err != nil {
		t.Fatal(err)
	}
	lag := fmt.Sprint(head.Seq, " events awaiting stdout export")
	if page := l.jo.Get("/activity"); !strings.Contains(page.Text("export-lag"), lag) || l.sam.Get("/activity").Has("export-lag") {
		t.Fatalf("tenant lag visibility: %s want %s", page.Text("export-lag"), lag)
	}
	got := l.metrics(true)
	for _, want := range []string{`open_approval_authorizations_last_5m{source="policy"} 1`, `open_approval_authorizations_last_5m{source="grant"} 0`,
		`open_approval_refusals_last_5m{stage="authorization"} 1`, `open_approval_unsettled_writes{source="policy"} 1`, "open_approval_evidence_scrape_success 1", fmt.Sprint("open_approval_audit_export_lag_events ", head.Seq)} {
		if !strings.Contains(got, want+"\n") {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	for _, value := range []string{"example", "sample", "crm.", "helper", "batch", "sam", id.String(), who.String()} {
		if strings.Contains(got, value) {
			t.Fatalf("private label: %q", value)
		}
	}
	if strings.Contains(l.metrics(false), "audit_export_lag_events") {
		t.Fatal("lag reported when stdout disabled")
	}
	if _, err = audit.Verify(ctx, q, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := audit.Prune(ctx, l.pool, time.Now(), 400*24*time.Hour, true); err != nil || n != 0 {
		t.Fatalf("pruned unexported events: %d %v", n, err)
	}
	if err = q.AdvanceAuditExport(ctx, db.AdvanceAuditExportParams{Tenant: "example", Seq: head.Seq}); err != nil {
		t.Fatal(err)
	}
	if err = l.service.Settle(ctx, l.integration.Tenant, "jo", id, approval.Executed); err != nil {
		t.Fatal(err)
	}
	l.clock.Advance(6 * time.Minute)
	got = l.metrics(true)
	for _, want := range []string{`open_approval_authorizations_last_5m{source="policy"} 0`, `open_approval_unsettled_writes{source="policy"} 0`, "open_approval_audit_export_lag_events 1"} {
		if !strings.Contains(got, want+"\n") {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	if n, err := audit.Prune(ctx, l.pool, time.Now(), 400*24*time.Hour, true); err != nil || n != head.Seq {
		t.Fatalf("pruned %d want %d: %v", n, head.Seq, err)
	}
	if _, err = audit.Verify(ctx, q, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(l.metrics(true), "open_approval_audit_export_lag_events 2\n") {
		t.Fatal("retention checkpoint lost from export backlog")
	}
	l.pool.Close()
	got = l.metrics(true)
	if !strings.Contains(got, "open_approval_evidence_scrape_success 0\n") || strings.Contains(got, "open_approval_unsettled_writes") {
		t.Fatal("unavailable evidence must not look like zero unresolved writes")
	}
}

func TestControlsInteractiveDelegation(t *testing.T) {
	l := newControlsLab(t)
	const path = "/agents/secure/researcher"
	if l.sam.Get(path).Has("direct-consent-secure-researcher") || l.pat.Get(path).Status != 404 {
		t.Fatal("consent before delegation or unrelated reviewer access")
	}
	p := form(t, l.jo.Get(path), "propose-secure-researcher").Set("action", "crm.lookup").Set("ceiling", "read").Set("days", "2").Submit()
	if p.Status != 200 {
		t.Fatalf("proposal: %d", p.Status)
	}
	p = form(t, l.sam.Get(path), "accept-secure-researcher").Submit()
	for _, value := range []string{"spiffe://example.org/researcher", "spiffe://example.org/gate", "spiffe://example.org/connector", "spiffe://example.org/authority", "crm.edit"} {
		if !strings.Contains(p.Text("registration-secure-researcher"), value) {
			t.Errorf("missing %s", value)
		}
	}
	offer := func() *oatest.Form {
		return form(t, p, "direct-consent-secure-researcher").Set("term", "read/crm.lookup/crm")
	}
	if offer().Set("account", "other").Submit().Status != 403 || offer().Set("reference", uuid.NewString()).Submit().Status != 403 {
		t.Fatal("consent escaped accepted scope")
	}
	p = offer().Submit()
	if p.Has("direct-consent-secure-researcher") {
		t.Error("offering duplicate consent for fixed account")
	}
	if p.Status != 200 || !strings.Contains(p.Text("agreements-secure-researcher"), "research-account") || !strings.Contains(p.Text("agreements-secure-researcher"), l.clock.Now().Add(48*time.Hour).Format("2006-01-02")) {
		t.Fatalf("capped consent: %d %s", p.Status, p.Text("agreements-secure-researcher"))
	}
	p = form(t, p, "pause-secure-researcher").Submit()
	if !p.Has("active-secure-researcher") || !p.Has("withdraw-direct-secure-researcher-0") {
		t.Fatal("pause lost delegation or consent")
	}
	p = form(t, p, "withdraw-direct-secure-researcher-0").Submit()
	if !p.Has("active-secure-researcher") || p.Has("withdraw-direct-secure-researcher-0") {
		t.Fatal("direct withdrawal affected delegation")
	}
}
