package app_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

// activityRows are the event ids on an Activity page, newest first.
func activityRows(t *testing.T, page *oatest.Page) []string {
	t.Helper()
	if page.Status != http.StatusOK {
		t.Fatalf("activity: %d\n%s", page.Status, page.Body)
	}
	var ids []string
	for _, id := range page.RowIDs("events") {
		ids = append(ids, strings.TrimPrefix(id, "ev-"))
	}
	return ids
}

// eventIDs are the ids of the events matching the predicate, newest first.
func eventIDs(events []map[string]any, match func(map[string]any) bool) []string {
	var ids []string
	for _, ev := range slices.Backward(events) {
		if match(ev) {
			ids = append(ids, ev["id"].(string))
		}
	}
	return ids
}

// concerns reports whether a Person is an event's Represented User, its
// Reviewer or its actor.
func concerns(handle string) func(map[string]any) bool {
	return func(ev map[string]any) bool {
		actor := ev["actor"].(map[string]any)
		return ev["represented_user"] == handle || ev["reviewer"] == handle ||
			(actor["kind"] == "person" && actor["id"] == handle)
	}
}

func TestAcceptance_EachPersonSeesTheirOwnActivity(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "alices")
	bobs := pendingRef(t, authorize(gw, "bob-assistant", "bobs", "k1"))
	decide(t, oa, "bob-subject", bobs, "deny")

	b := oa.Browser(t)
	b.SignIn("bob-subject")
	page := b.Get("/activity")
	got := activityRows(t, page)
	want := eventIDs(oa.AuditEvents(), concerns("bob"))
	if !slices.Equal(got, want) {
		t.Errorf("Bob's activity = %v, want %v", got, want)
	}
	// Bob's sign-ins, his request and his Decision on it, and nothing of Alice's.
	types := map[string]bool{}
	for _, ev := range oa.AuditEvents() {
		if slices.Contains(got, ev["id"].(string)) {
			types[ev["type"].(string)] = true
			if ev["represented_user"] == "alice" {
				t.Errorf("Bob sees Alice's %s", ev["type"])
			}
		}
	}
	for _, typ := range []string{"session.login", "approval_request.created", "decision.recorded", "approval_request.denied"} {
		if !types[typ] {
			t.Errorf("Bob's activity has no %s", typ)
		}
	}
	decision := eventsOfType(oa.AuditEvents(), "decision.recorded")
	bobsDecision := decision[len(decision)-1]["id"].(string)
	if via := page.Text("via-" + bobsDecision); via != "inbox" {
		t.Errorf("where Bob's Decision was made = %q", via)
	}
	if page.Has("filters") || page.Has("export") {
		t.Error("Bob sees the admin's filters")
	}
	// The filters are the admin's: Bob's query is still his own.
	if got := activityRows(t, b.Get("/activity?person=alice&type=session.login")); !slices.Equal(got, want) {
		t.Errorf("Bob filtering for Alice = %v", got)
	}
}

func TestAcceptance_AnAdminFiltersTheWholeTenantsActivity(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "alices")
	oa.Clock.Advance(3 * 24 * time.Hour)
	bobs := pendingRef(t, authorize(gw, "bob-assistant", "bobs", "k1"))
	decide(t, oa, "bob-subject", bobs, "deny")

	b := oa.Browser(t)
	b.SignIn("alice-subject")
	page := b.Get("/activity")
	events := oa.AuditEvents()
	if got, want := activityRows(t, page), eventIDs(events, func(map[string]any) bool { return true }); !slices.Equal(got, want) {
		t.Errorf("the Tenant's activity = %v, want %v", got, want)
	}

	filter := func(field, value string) []string {
		return activityRows(t, page.Form("filters").Set(field, value).Submit())
	}
	if got, want := filter("type", "decision.recorded"), eventIDs(events, func(ev map[string]any) bool {
		return ev["type"] == "decision.recorded"
	}); len(want) != 2 || !slices.Equal(got, want) {
		t.Errorf("Decisions = %v, want %v", got, want)
	}
	if got, want := filter("person", "bob"), eventIDs(events, concerns("bob")); !slices.Equal(got, want) {
		t.Errorf("Bob's = %v, want %v", got, want)
	}
	if got, want := filter("runtime", "bob-assistant"), eventIDs(events, func(ev map[string]any) bool {
		return ev["requester"] == "bob-assistant"
	}); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("bob-assistant's = %v, want %v", got, want)
	}
	since := oatest.Epoch.Add(3 * 24 * time.Hour)
	after := func(ev map[string]any) bool {
		at, _ := time.Parse(time.RFC3339Nano, ev["occurred_at"].(string))
		return !at.Before(since.Truncate(24 * time.Hour))
	}
	if got, want := filter("from", since.Format(time.DateOnly)), eventIDs(events, after); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("since %s = %v, want %v", since.Format(time.DateOnly), got, want)
	}
	if got, want := filter("to", oatest.Epoch.Format(time.DateOnly)), eventIDs(events, func(ev map[string]any) bool { return !after(ev) }); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("through %s = %v, want %v", oatest.Epoch.Format(time.DateOnly), got, want)
	}
}

func TestActivity_ShowsFiftyAtATimeNewestFirst(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	for i := range 30 {
		authorize(gw, "alice-assistant", "many-"+string(rune('a'+i%26))+string(rune('a'+i/26)), "k"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	all := eventIDs(oa.AuditEvents(), func(map[string]any) bool { return true })
	if len(all) <= 50 {
		t.Fatalf("only %d events", len(all))
	}
	page := b.Get("/activity")
	if got := activityRows(t, page); !slices.Equal(got, all[:50]) {
		t.Errorf("first page = %v", got)
	}
	older := b.Get(page.Attr("older", "href"))
	if got := activityRows(t, older); !slices.Equal(got, all[50:]) {
		t.Errorf("older page = %v, want %v", got, all[50:])
	}
	if older.Has("older") {
		t.Error("the last page links to an older one")
	}
}

func TestAcceptance_AnAdminExportsADateRangeAsNDJSON(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	approvedInvocation(t, oa, gw, "first")
	oa.Clock.Advance(2 * 24 * time.Hour)
	approvedInvocation(t, oa, gw, "later")

	b := oa.Browser(t)
	b.SignIn("alice-subject")
	day := oatest.Epoch.Format(time.DateOnly)
	if href := b.Get("/activity").Attr("export", "href"); !strings.HasPrefix(href, "/activity/export") {
		t.Errorf("export link = %q", href)
	}
	res := b.Get("/activity/export?from=" + day + "&to=" + day)
	if res.Status != http.StatusOK || res.Header.Get("Content-Type") != "application/x-ndjson" ||
		!strings.HasPrefix(res.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("export: %d %v\n%s", res.Status, res.Header, res.Body)
	}
	// Each line is a stored event of the day, in chain order, exactly as hashed.
	var want []oatest.ChainLink
	for _, link := range oa.AuditChain() {
		if link.Tenant == "household" && strings.Contains(string(link.Event), `"occurred_at": "`+day) {
			want = append(want, link)
		}
	}
	scan := bufio.NewScanner(strings.NewReader(res.Body))
	n := 0
	for ; scan.Scan(); n++ {
		if n >= len(want) {
			t.Fatalf("more lines than the day's %d events: %s", len(want), scan.Text())
		}
		canonical, err := jcs.Transform(scan.Bytes())
		if err != nil || !bytes.Equal(canonical, scan.Bytes()) {
			t.Fatalf("line %d is not the canonical form that was hashed: %s", n, scan.Text())
		}
		if sum := sha256.Sum256(append(slices.Clone(want[n].PrevHash), scan.Bytes()...)); !bytes.Equal(sum[:], want[n].Hash) {
			t.Errorf("line %d does not hash to seq %d's hash", n, want[n].Seq)
		}
	}
	if n != len(want) || n == 0 {
		t.Errorf("%d lines, want %d", n, len(want))
	}

	bob := oa.Browser(t)
	bob.SignIn("bob-subject")
	if res := bob.Get("/activity/export?from=" + day + "&to=" + day); res.Status != http.StatusForbidden {
		t.Errorf("Bob's export: %d", res.Status)
	}
}

func TestActivity_ARefusedDecisionShowsNothingOfARequestThePersonMayNotSee(t *testing.T) {
	oa := oatest.Start(t, household)
	gw := oa.Integration(gatewayToken)
	alices := pendingRef(t, authorize(gw, "alice-assistant", "private", "k1"))

	b := oa.Browser(t)
	b.SignIn("bob-subject")
	b.PostForm(requestPath(alices)+"/decision", url.Values{"verdict": {"approve"}}, oatest.PublicURL)
	refused := eventsOfType(oa.AuditEvents(), "decision.refused")
	if len(refused) != 1 {
		t.Fatalf("decision.refused events = %v", refused)
	}
	id := refused[0]["id"].(string)

	page := b.Get("/activity")
	row := page.Text("ev-" + id)
	if row == "" {
		t.Fatal("Bob's refused Decision is not on his Activity")
	}
	for _, secret := range []string{"alice", "alice-assistant", "fakecrm"} {
		if strings.Contains(row, secret) {
			t.Errorf("Bob's Activity shows %q of a request he may not see: %s", secret, row)
		}
	}
	if page.Has("request-" + id) {
		t.Error("Bob's Activity links to a request he may not see")
	}
	// The trail keeps all of it, for admins.
	alice := oa.Browser(t)
	alice.SignIn("alice-subject")
	if row := alice.Get("/activity").Text("ev-" + id); !strings.Contains(row, "alice-assistant") {
		t.Errorf("the admin's Activity row = %s", row)
	}
}

func TestActivity_KeepsAFilterForSomeoneNoLongerInPolicy(t *testing.T) {
	oa := oatest.Start(t, household)
	b := oa.Browser(t)
	b.SignIn("alice-subject")
	page := b.Get("/activity?person=departed&runtime=old-assistant")
	for id, want := range map[string]string{"filter-person": "departed", "filter-runtime": "old-assistant"} {
		if values, selected, ok := page.Options(id); !ok || selected != want || count(values, want) != 1 {
			t.Errorf("%s: options %v, selected %q", id, values, selected)
		}
	}
	// A current one is offered once.
	if values, _, _ := b.Get("/activity?person=bob").Options("filter-person"); count(values, "bob") != 1 {
		t.Errorf("filter-person options %v", values)
	}
}

func count(values []string, v string) int {
	n := 0
	for _, x := range values {
		if x == v {
			n++
		}
	}
	return n
}
