//go:build shared

package acceptance

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
)

// All fixture control ports bind only to loopback in separate pods and
// are reached through the Kubernetes API. No token crosses these channels.
func sharedFixture(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "python3", append([]string{"shared.py"}, args...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	check(t, err)
	return strings.TrimSpace(string(out))
}
func pairShared(t *testing.T, b browser, person, op string) string {
	t.Helper()
	name := person + "-personal"
	form := url.Values{}
	if op == "propose" {
		form = url.Values{"action": {"fakecrm.contacts.read"}, "ceiling": {"read"}, "days": {"30"}}
	}
	page := b.request(inbox+"/agents", nil, 200)
	controls := regexp.MustCompile(`(?s)<form id="` + op + `-tools-` + name + `".*?</form>`).FindString(page)
	if controls == "" || !strings.Contains(page, "Interactive Delegation") {
		t.Fatal("missing interactive assignment", op)
	}
	for _, m := range regexp.MustCompile(`type="hidden" name="([a-z]+)" value="([^"]+)"`).FindAllStringSubmatch(controls, -1) {
		form.Set(m[1], m[2])
	}
	result := b.request(inbox+"/agents/tools/"+name+"/"+op, form, 200)
	if op == "propose" {
		return ""
	}
	match := regexp.MustCompile(`id="active-tools-` + name + `">([a-f0-9-]{36})<`).FindStringSubmatch(result)
	if len(match) != 2 {
		t.Fatal("missing accepted consent")
	}
	return match[1]
}

type control string

func (c control) post(t *testing.T, path string, in, out any) {
	t.Helper()
	body, err := json.Marshal(in)
	check(t, err)
	req, err := http.NewRequestWithContext(t.Context(), "POST", "http://"+string(c)+"/"+path, bytes.NewReader(body))
	check(t, err)
	res, err := client.Do(req)
	check(t, err)
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal("control", path, res.StatusCode)
	}
	if out != nil {
		check(t, json.NewDecoder(res.Body).Decode(out))
	}
}

type loginRecord struct {
	ID                        uuid.UUID
	Issuer, Subject, ClientID string
	Expires                   time.Time
}
type flight struct {
	// This is the immutable in-flight binding, never taken from a response.
	peer      bool
	runtime   control
	Key       uuid.UUID
	Attempt   json.RawMessage
	Arguments map[string]string
}

func (f flight) confirm(t *testing.T, ch string) string {
	t.Helper()
	var reply string
	f.runtime.post(t, "confirm", map[string]any{"key": f.Key, "challenge": ch, "peer": f.peer}, &reply)
	return reply
}
func forwarded(t *testing.T, r route, f flight, refusal bool) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"input": f.Arguments})
	check(t, err)
	req, err := http.NewRequestWithContext(t.Context(), "POST", r.Endpoint, bytes.NewReader(data))
	check(t, err)
	req.Header.Set("Authorization", "Bearer "+r.Token)
	req.Header.Set("x-oo-connector-app-id", r.Connection)
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	check(t, err)
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	check(t, err)
	if bytes.Contains(raw, []byte("/requests/")) || bytes.Contains(raw, []byte("synthetic-contact-")) || bytes.Contains(raw, []byte("approval_pending")) {
		t.Fatal("gateway learned protected data")
	}
	if refusal {
		if res.StatusCode != 403 && res.StatusCode != 400 && res.StatusCode != 422 {
			t.Fatal("expected explicit connection refusal", res.StatusCode)
		}
		return ""
	}
	if res.StatusCode != 200 {
		t.Fatal("forwarding failed", res.StatusCode)
	}
	// Parse only the pinned Connector's success payload. Metadata, error
	// strings and arbitrary UUIDs elsewhere cannot select an Attempt.
	var msg struct {
		Success bool
		Data    json.RawMessage
	}
	var result struct {
		Content []struct{ Type, Text string }
	}
	if len(raw) >= 65536 || json.Unmarshal(raw, &msg) != nil || !msg.Success {
		t.Fatal("invalid Connector envelope")
	}
	dec := json.NewDecoder(bytes.NewReader(msg.Data))
	dec.DisallowUnknownFields()
	if dec.Decode(&result) != nil || len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Fatal("expected only one MCP text challenge")
	}
	challenge := result.Content[0].Text
	id, err := uuid.Parse(challenge)
	if err != nil || id == uuid.Nil || id.String() != challenge {
		t.Fatal("expected a canonical challenge")
	}
	return challenge
}

func TestShared(t *testing.T) {
	sharedFixture(t, "install")
	keys, connector := setup(t)
	sam := login(t, inbox, "sam")
	var refs []string
	for _, who := range []string{"alice", "bob"} {
		pairShared(t, sam, who, "propose")
		refs = append(refs, pairShared(t, login(t, inbox, who), who, "accept"))
	}
	address := sharedFixture(t, "bind", refs[0], refs[1])
	cluster(t, "running")
	auth := control(forward(t, "pod/sessions", "9000"))
	alice := control(forward(t, "pod/alice", "9000"))
	bob := control(forward(t, "pod/bob", "9000"))
	// Pod readiness precedes delivery of the first registered SVID.
	// Poll identity only, never retry an operation on failure.
	for _, origin := range []control{alice, bob} {
		limit := time.Now().Add(time.Minute)
		for {
			req, err := http.NewRequestWithContext(t.Context(), "GET", "http://"+string(origin)+"/ready", nil)
			check(t, err)
			res, err := client.Do(req)
			check(t, err)
			res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
			if res.StatusCode != 503 || time.Now().After(limit) {
				t.Fatal("Runtime identity not ready")
			}
			time.Sleep(time.Second)
		}
	}
	var records sync.Map
	transport.chat = chatLogin(t, keys["chat"], func(w http.ResponseWriter, token *oidc.IDToken) {
		s := loginRecord{uuid.New(), token.Issuer, token.Subject, token.Audience[0], token.Expiry}
		auth.post(t, "login", s, nil)
		cookie := rand.Text()
		records.Store(cookie, s)
		http.SetCookie(w, &http.Cookie{Name: "fixture", Value: cookie, Path: "/", Secure: true, HttpOnly: true})
	})
	signIn := func(name string) loginRecord {
		b := login(t, chat, name)
		u, _ := url.Parse(chat)
		for _, c := range b.c.Jar.Cookies(u) {
			if c.Name == "fixture" {
				if s, ok := records.Load(c.Value); ok {
					return s.(loginRecord)
				}
			}
		}
		t.Fatal("missing signed-in chat session")
		return loginRecord{}
	}
	a1, a2, b := signIn("alice"), signIn("alice"), signIn("bob")
	if a1.ID == a2.ID || a1.Subject != a2.Subject || a1.Subject == b.Subject {
		t.Fatal("session separation")
	}
	prepare := func(c control, s loginRecord, op uuid.UUID) flight {
		var f flight
		c.post(t, "prepare", map[string]any{"login": s, "operation": op}, &f)
		f.runtime = c
		if f.Key == uuid.Nil || len(f.Arguments) != 2 || f.Arguments["oa_ref"] == "" {
			t.Fatal("missing local binding")
		}
		auth.post(t, "bind", f.Attempt, nil)
		return f
	}
	start := func(c control, s loginRecord) flight { return prepare(c, s, uuid.New()) }
	register := func(person string) route {
		return registerAt(t, connector, keys["admin"], person, keys[person+"-personal"], "http://"+address+":8090/shared/"+person+"/mcp", "contacts.read")
	}
	ra, rb := register("alice"), register("bob")
	var report strings.Builder
	counts := observe(t)
	if counts != (effects{}) {
		t.Fatal("discovery changed protected state")
	}
	step := func(name string, want effects) {
		t.Helper()
		counts = counts.expect(t, "shared-"+name, want)
		fmt.Fprintf(&report, "%s requests=%d consumed=%d calls=%d\n", name, want.requests, want.consumed, want.calls)
	}
	reject := func(f flight, ch string) {
		t.Helper()
		if f.confirm(t, ch) != "refused" {
			t.Fatal("wrong origin received data")
		}
	}
	wrong := func(stage string) {
		one, two, other := start(alice, a1), start(alice, a2), start(bob, b)
		// Use the same prepared arguments over the real Runtime SVID
		// instead of the Connector SVID. The Gate must refuse explicitly.
		alice.post(t, "check-boundary", one.Key, nil)
		step(stage+"-gateway-identity", effects{})
		stolen := ra
		stolen.Token = rb.Token
		forwarded(t, stolen, one, true)
		step(stage+"-credential", effects{})
		wrongConnection := ra
		wrongConnection.Connection = rb.Connection
		forwarded(t, wrongConnection, one, true)
		step(stage+"-connection", effects{})
		reject(one, forwarded(t, rb, one, false))
		step(stage+"-route", effects{})
		reject(one, forwarded(t, ra, two, false))
		step(stage+"-reference", effects{})
		reject(one, forwarded(t, rb, other, false))
		step(stage+"-route-and-reference", effects{})
		c1, c2 := forwarded(t, ra, one, false), forwarded(t, ra, two, false)
		reject(two, c1)
		reject(one, c2)
		step(stage+"-swapped-challenges", effects{})
		bad := start(alice, b)
		reject(bad, forwarded(t, ra, bad, false))
		step(stage+"-session", effects{})
		changed := start(alice, a1)
		changed.Arguments["id"] = "43"
		reject(changed, forwarded(t, ra, changed, false))
		step(stage+"-arguments", effects{})
	}
	expired := start(alice, a1)
	stale := forwarded(t, ra, expired, false)
	expires := time.Now().Add(31 * time.Second)
	step("expiry-challenge", effects{})
	wrong("empty")
	first, second, third := start(alice, a1), start(alice, a2), start(bob, b)
	ca, cc, cb := forwarded(t, ra, first, false), forwarded(t, ra, second, false), forwarded(t, rb, third, false)
	step("challenges-only", effects{})
	var pa, pc string
	t.Run("identical", func(t *testing.T) {
		t.Run("one", func(t *testing.T) { t.Parallel(); pa = pending(t, first.confirm(t, ca)) })
		t.Run("two", func(t *testing.T) { t.Parallel(); pc = pending(t, second.confirm(t, cc)) })
	})
	if pa == pc || pa == "" || pc == "" {
		t.Fatal("identical session collision")
	}
	step("two-alice-sessions", effects{requests: 2})
	pb := pending(t, third.confirm(t, cb))
	step("bob", effects{requests: 1})
	sessionRefs := make(map[string]bool)
	sessionRef := regexp.MustCompile(`id="session-ref">([0-9a-f]{12})<`)
	for _, entry := range []struct{ path, person string }{{pa, "alice"}, {pc, "alice"}, {pb, "bob"}} {
		page := identity(t, sam, entry.path, entry.person+"-personal", entry.person)
		verifyAssignment(t, page, "approvals/sa/"+entry.person, "Interactive")
		ref := sessionRef.FindStringSubmatch(page)
		if len(ref) != 2 || sessionRefs[ref[1]] || !strings.Contains(page, "Verified when requested") ||
			!strings.Contains(page, `id="gateway-id">spiffe://example.org/ns/approvals/sa/connector<`) ||
			!strings.Contains(page, "spiffe://example.org/ns/approvals/sa/sessions<") {
			t.Fatal("missing or conflated gateway or session evidence")
		}
		sessionRefs[ref[1]] = true
	}
	wrong("pending")
	sam.decide(pa, "approve", 200)
	sam.decide(pb, "approve", 200)
	step("two-decisions", effects{})
	wrong("active")
	offline := start(alice, a1)
	ch := forwarded(t, ra, offline, false)
	auth.post(t, "status", map[string]bool{"offline": true}, nil)
	reject(offline, ch)
	step("authority-outage", effects{})
	auth.post(t, "status", map[string]bool{"offline": false}, nil)
	time.Sleep(time.Until(expires))
	reject(expired, stale)
	step("expired-challenge", effects{})
	grant(t, sam, pa, "active")
	grant(t, sam, pb, "active")
	stillKey := uuid.New()
	still := prepare(alice, a2, stillKey)
	if pending(t, still.confirm(t, forwarded(t, ra, still, false))) != pc {
		t.Fatal("borrowed Grant")
	}
	step("isolated-pending", effects{})
	// Challenge state is local. Pin the second pair independently and
	// send a fresh Attempt through the same Connector for each Gate.
	sharedFixture(t, "overlap")
	alternate := func(person string) route {
		return registerAt(t, connector, keys["admin"], person+"-peer", keys[person+"-personal"], "http://"+address+":8091/shared/"+person+"/mcp", "contacts.read")
	}
	peerRoutes := map[control]route{alice: alternate("alice"), bob: alternate("bob")}
	checkPeer := prepare(alice, a2, stillKey)
	checkPeer.peer = true
	if pending(t, checkPeer.confirm(t, forwarded(t, peerRoutes[alice], checkPeer, false))) != pc {
		t.Fatal("peer could not observe the existing request")
	}
	step("peer-observation", effects{})
	sam.decide(pc, "approve", 200)
	step("third-decision", effects{})
	execute := func(name string, c control, s loginRecord, r route, path string) {
		op := uuid.New()
		f := prepare(c, s, op)
		ch := forwarded(t, r, f, false)
		other := prepare(c, s, op)
		other.peer = true
		otherCh := forwarded(t, peerRoutes[c], other, false)
		if ch == otherCh || f.Key == other.Key {
			t.Fatal("independent confirmations required")
		}
		step(name+"-challenge", effects{})
		replies := make(chan string, 4)
		t.Run(name, func(t *testing.T) {
			for range 2 {
				t.Run("original", func(t *testing.T) { t.Parallel(); replies <- f.confirm(t, ch) })
				t.Run("overlap", func(t *testing.T) { t.Parallel(); replies <- other.confirm(t, otherCh) })
			}
		})
		close(replies)
		wins := 0
		for msg := range replies {
			if msg == "refused" {
				continue
			}
			if !strings.Contains(msg, "synthetic-contact-42") {
				t.Fatal("wrong result")
			}
			wins++
		}
		if wins != 1 {
			t.Fatal("expected exactly one result", wins)
		}
		step(name+"-execute", effects{consumed: 1, calls: 1})
		grant(t, sam, path, "consumed")
		reject(f, ch)
		reject(other, otherCh)
		retry := prepare(c, s, op)
		reject(retry, forwarded(t, r, retry, false))
		step(name+"-replay", effects{})
	}
	execute("alice-first", alice, a1, ra, pa)
	ended := start(alice, a1)
	late := forwarded(t, ra, ended, false)
	auth.post(t, "status", map[string]any{"end": a1.ID}, nil)
	reject(ended, late)
	step("end-before-confirmation", effects{})
	execute("bob", bob, b, rb, pb)
	execute("alice-second", alice, a2, ra, pc)
	sharedFixture(t, "audit")
	fmt.Fprintln(&report, "PASS shared SPIRE 1.16.1 requests=3 consumed=3 calls=3")
	check(t, os.WriteFile(filepath.Join(os.Getenv("WORK"), "shared-passed"), []byte(report.String()), 0600))
}
