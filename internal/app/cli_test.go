package app_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/app"
	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
	"github.com/homelab-0/open-approval/internal/testsupport/oidctest"
	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

func run(t *testing.T, env map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runWithStdin(t, env, "", args...)
}

func runWithStdin(t *testing.T, env map[string]string, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// serve stops as soon as its last listener is up.
	errOut := &stopWhenListening{cancel: cancel}
	code = app.Run(ctx, args, func(k string) string { return env[k] }, strings.NewReader(stdin), &out, errOut)
	return code, out.String(), errOut.buf.String()
}

type stopWhenListening struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	cancel context.CancelFunc
}

func (w *stopWhenListening) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if bytes.Contains(p, []byte(`"msg":"listening","listener":"metrics"`)) {
		w.cancel()
	}
	return w.buf.Write(p)
}

func TestTokenGenerate_PrintsATokenWhoseHashAuthenticates(t *testing.T) {
	code, out, _ := run(t, nil, "token", "generate")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	m := regexp.MustCompile(`(?m)^token:\s+(oai_[A-Za-z0-9_-]{43})\nsha256:\s+([0-9a-f]{64})$`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("unexpected output:\n%s", out)
	}
	token, hash := m[1], m[2]

	policy := strings.ReplaceAll(household, oatest.Hash(gatewayToken), hash)
	oa := oatest.Start(t, policy)
	pendingRef(t, authorize(oa.Integration(token), "alice-assistant", "x", "k1"))

	_, again, _ := run(t, nil, "token", "generate")
	if strings.Contains(again, token) {
		t.Fatal("two generated tokens were equal")
	}
}

func TestServe_RefusesInvalidConfigurationOrPolicy(t *testing.T) {
	dbURL := pgtest.NewDatabase(t)
	withPolicy := func(t *testing.T, files map[string]string) string {
		dir := t.TempDir()
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	base := func(t *testing.T) map[string]string {
		return map[string]string{
			"OA_DATABASE_URL": dbURL,
			"OA_PUBLIC_URL":   "https://approvals.example.test",
			"OA_POLICY_DIR":   withPolicy(t, map[string]string{"tenant.yaml": household}),
			"OA_INBOX_ADDR":   "127.0.0.1:0", "OA_API_ADDR": "127.0.0.1:0", "OA_METRICS_ADDR": "127.0.0.1:0",
			// Discovery waits for the first sign-in, so the issuer need not be up.
			"OA_OIDC_ISSUER": "https://issuer.example.test", "OA_OIDC_CLIENT_ID": "open-approval",
			"OA_OIDC_CLIENT_SECRET": "test-secret",
		}
	}
	dbFile := filepath.Join(t.TempDir(), "db-url")
	if err := os.WriteFile(dbFile, []byte(dbURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		change func(t *testing.T, env map[string]string)
		want   string
	}{
		"a Person in two Tenants": {
			func(t *testing.T, env map[string]string) {
				// One entry names the deployment's issuer, the other leaves it implied.
				twice := strings.Replace(neighbours, "  carol:\n    subject: carol-subject", "  carol:\n    issuer: https://issuer.example.test\n    subject: alice-subject", 1)
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"household.yaml": household, "neighbours.yaml": twice})
			},
			`people.carol: the subject is already a Person in tenant "household"`},
		"a handle twice in a Tenant": {
			func(t *testing.T, env map[string]string) {
				twice := strings.Replace(household, "  sam:\n    subject: sam-subject", "  sam:\n    subject: sam-subject\n  bob:\n    subject: bob-2", 1)
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": twice})
			}, `mapping key "bob" already defined`},
		"a runtime id twice in an Integration": {
			func(t *testing.T, env map[string]string) {
				twice := strings.Replace(household, "    bob-assistant:\n      person: bob", "    bob-assistant:\n      person: bob\n    alice-assistant:\n      person: bob", 1)
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": twice})
			}, `mapping key "alice-assistant" already defined`},
		"one subject for two Persons of a Tenant": {
			func(t *testing.T, env map[string]string) {
				twice := strings.Replace(household, "subject: bob-subject", "subject: alice-subject", 1)
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": twice})
			}, `people.bob: the subject is already a Person in tenant "household"`},
		"one token hash for two Integrations of a Tenant": {
			func(t *testing.T, env map[string]string) {
				twice := strings.Replace(household, "integrations:\n", fmt.Sprintf("integrations:\n  backup:\n    token_sha256: [%q]\n", oatest.Hash(gatewayToken)), 1)
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": twice})
			}, `reuses a token hash of integration`},
		"a Tenant in two files": {
			func(t *testing.T, env map[string]string) {
				again := strings.ReplaceAll(strings.Replace(neighbours, "tenant: neighbours", "tenant: household", 1), "carol", "dave")
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"a.yaml": household, "b.yaml": again})
			}, `b.yaml: tenant "household" is defined twice`},
		"a malformed floor level": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withFloors("  fakecrm.contacts.update: dangerous\n")})
			}, `floors.fakecrm.contacts.update: invalid Permission "dangerous"`},
		"a malformed floor pattern": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withFloors("  fakecrm: write\n")})
			}, `floors: invalid action pattern "fakecrm"`},
		"a floor for an unknown Integration": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withFloors("  integration:backup: write\n")})
			}, `floors: unknown integration "backup"`},
		"a malformed max_ceiling": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    max_ceiling: admin\n")})
			}, `rules[0].max_ceiling: invalid Permission "admin"`},
		"an unknown max_shape": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    max_shape: forever\n")})
			}, `rules[0].max_shape: invalid shape "forever"`},
		"an unreadable lifetime": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    one_time_lifetime: a while\n")})
			}, `rules[0].one_time_lifetime: invalid lifetime "a while"`},
		"a pending lifetime above 24 h": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    pending_lifetime: 25h\n")})
			}, `rules[0].pending_lifetime: 25h is above the hard maximum of 24h`},
		"a one-time lifetime above 24 h": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    one_time_lifetime: 2d\n")})
			}, `rules[0].one_time_lifetime: 2d is above the hard maximum of 24h`},
		"a reusable lifetime above 7 d": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    reusable_lifetime: 169h\n")})
			}, `rules[0].reusable_lifetime: 169h is above the hard maximum of 7d`},
		"a sub-second lifetime": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    one_time_lifetime: 1500ms\n")})
			}, `rules[0].one_time_lifetime: invalid lifetime "1500ms"`},
		"an overflowing day count": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    pending_lifetime: 213504d\n")})
			}, `rules[0].pending_lifetime: invalid lifetime "213504d"`},
		"a day count that wraps to whole hours": {
			func(t *testing.T, env map[string]string) {
				// 416999965498 days in nanoseconds wraps to 17h33m52s.
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    pending_lifetime: 416999965498d\n")})
			}, `rules[0].pending_lifetime: invalid lifetime "416999965498d"`},
		"a negative day count": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withRule("    pending_lifetime: -213503d\n")})
			}, `rules[0].pending_lifetime: invalid lifetime "-213503d"`},
		"an unknown handle in a requirement": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {}\n    requirements:\n      - [dave]\n")})
			}, `rules[0].requirements[0]: unknown handle "dave"`},
		"an unknown group in a requirement": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {}\n    requirements:\n      - [group:parents]\n")})
			}, `rules[0].requirements[0]: unknown group "parents"`},
		"a group entry without a name": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {}\n    requirements:\n      - [\"group:\"]\n")})
			}, `rules[0].requirements[0]: unknown group ""`},
		"an unknown handle in a group": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withGroups("  parents: [alice, dave]\n", "  - match: {}\n    requirements:\n      - [group:parents]\n")})
			}, `groups.parents: unknown handle "dave"`},
		"a malformed group name": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": withGroups("  Parents!: [alice]\n", "  - match: {}\n    requirements:\n      - [represented_user]\n")})
			}, `groups: invalid group name "Parents!"`},
		"an unknown integration selector": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {integration: backup}\n    requirements:\n      - [represented_user]\n")})
			}, `rules[0].match.integration: unknown integration "backup"`},
		"an unknown runtime selector": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {runtime: [alice-assistant, carol-assistant]}\n    requirements:\n      - [represented_user]\n")})
			}, `rules[0].match.runtime: unknown runtime "carol-assistant"`},
		"an unknown represented_user selector": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {represented_user: dave}\n    requirements:\n      - [represented_user]\n")})
			}, `rules[0].match.represented_user: unknown person "dave"`},
		"a malformed permission selector": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {permission: admin}\n    requirements:\n      - [represented_user]\n")})
			}, `rules[0].match.permission: invalid Permission "admin" (read, write or destructive)`},
		"a malformed action selector": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {action: \"fakecrm.*.update\"}\n    requirements:\n      - [represented_user]\n")})
			}, `rules[0].match.action: invalid pattern "fakecrm.*.update"`},
		"an empty connection selector": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {connection: []}\n    requirements:\n      - [represented_user]\n")})
			}, `rules[0].match.connection: an empty list matches nothing`},
		"an unknown effect": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {}\n    effect: block\n    requirements:\n      - [represented_user]\n")})
			}, `rules[0].effect: invalid effect "block" (allow or deny)`},
		"a deny rule with requirements": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - match: {}\n    effect: deny\n    requirements:\n      - [represented_user]\n")})
			}, `rules[0]: a deny rule takes only match`},
		"no OIDC issuer": {
			func(t *testing.T, env map[string]string) { delete(env, "OA_OIDC_ISSUER") },
			"OA_OIDC_ISSUER is required"},
		"no OIDC client secret": {
			func(t *testing.T, env map[string]string) { delete(env, "OA_OIDC_CLIENT_SECRET") },
			"OA_OIDC_CLIENT_SECRET (or OA_OIDC_CLIENT_SECRET_FILE) is required"},
		"idle timeout beyond the absolute one": {
			func(t *testing.T, env map[string]string) { env["OA_SESSION_IDLE_TIMEOUT"] = "25h" },
			"OA_SESSION_IDLE_TIMEOUT must not exceed OA_SESSION_ABSOLUTE_TIMEOUT"},
		"unreadable session timeout": {
			func(t *testing.T, env map[string]string) { env["OA_SESSION_ABSOLUTE_TIMEOUT"] = "a day" },
			"OA_SESSION_ABSOLUTE_TIMEOUT must be a positive duration"},
		"unreadable Policy reload interval": {
			func(t *testing.T, env map[string]string) { env["OA_POLICY_RELOAD_INTERVAL"] = "often" },
			"OA_POLICY_RELOAD_INTERVAL must be a positive duration"},
		"unreadable claim window": {
			func(t *testing.T, env map[string]string) { env["OA_CLAIM_WINDOW"] = "0s" },
			"OA_CLAIM_WINDOW must be a positive duration"},
		"plain http public URL": {
			func(t *testing.T, env map[string]string) { env["OA_PUBLIC_URL"] = "http://approvals.example.test" },
			"OA_PUBLIC_URL must use https"},
		"no database URL": {
			func(t *testing.T, env map[string]string) { delete(env, "OA_DATABASE_URL") },
			"OA_DATABASE_URL (or OA_DATABASE_URL_FILE) is required"},
		"database URL twice": {
			func(t *testing.T, env map[string]string) { env["OA_DATABASE_URL_FILE"] = dbFile },
			"set only one of OA_DATABASE_URL and OA_DATABASE_URL_FILE"},
		"unknown policy key": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": household + "\nreviewers_from_idp: true\n"})
			}, "field reviewers_from_idp not found"},
		"unknown handle": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": strings.Replace(household, "admins: [alice]", "admins: [mallory]", 1)})
			}, `admins: unknown handle "mallory"`},
		"rule without a human": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": strings.Replace(household, "    requirements:\n      - [represented_user]\n", "", 1)})
			}, "requirements are required"},
		"allow with empty requirements": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - effect: allow\n    requirements: []\n")})
			}, "requirements are required"},
		"allow with null requirements": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": replaceRules("  - effect: allow\n    requirements: null\n")})
			}, "requirements are required"},
		"integration in two Tenants": {
			func(t *testing.T, env map[string]string) {
				clash := strings.ReplaceAll(neighbours, "other-gateway", "gateway")
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"a.yaml": household, "b.yaml": clash})
			}, `integration "gateway" is already defined by tenant "household"`},
		"second YAML document": {
			func(t *testing.T, env map[string]string) {
				env["OA_POLICY_DIR"] = withPolicy(t, map[string]string{"t.yaml": household + "\n---\nunrecognized: true\n"})
			}, "exactly one YAML document"},
		"only some Discord keys": {
			func(t *testing.T, env map[string]string) { env["OA_DISCORD_CLIENT_ID"] = "1234" },
			"set all of OA_DISCORD_CLIENT_ID, OA_DISCORD_CLIENT_SECRET and OA_DISCORD_BOT_TOKEN, or none"},
		"unreadable Discord MFA setting": {
			func(t *testing.T, env map[string]string) { env["OA_DISCORD_REQUIRE_MFA"] = "maybe" },
			"OA_DISCORD_REQUIRE_MFA must be true or false"},
		"no policy files": {
			func(t *testing.T, env map[string]string) { env["OA_POLICY_DIR"] = t.TempDir() },
			"no *.yaml files"},
	} {
		t.Run(name, func(t *testing.T) {
			env := base(t)
			tc.change(t, env)
			code, _, stderr := run(t, env, "serve")
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr:\n%s\nwant it to contain %q", code, stderr, tc.want)
			}
		})
	}

	t.Run("secrets from files", func(t *testing.T) {
		env := base(t)
		delete(env, "OA_DATABASE_URL")
		env["OA_DATABASE_URL_FILE"] = dbFile
		if code, _, stderr := run(t, env, "serve"); code != 0 {
			t.Fatalf("exit %d:\n%s", code, stderr)
		}
	})
	t.Run("plain http in dev mode", func(t *testing.T) {
		env := base(t)
		env["OA_PUBLIC_URL"] = "http://localhost:8080"
		env["OA_INSECURE_DEV"] = "true"
		if code, _, stderr := run(t, env, "serve"); code != 0 {
			t.Fatalf("exit %d:\n%s", code, stderr)
		}
	})
}

func TestStart_ReplicasMigrateTheSameDatabaseConcurrently(t *testing.T) {
	dbURL := pgtest.NewEmptyDatabase(t)
	issuer := oidctest.Start(t, time.Now)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			oa := oatest.Start(t, household, oatest.WithDatabase(dbURL), oatest.WithIssuer(issuer))
			pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "x", fmt.Sprint(&oa)))
		}()
	}
	wg.Wait()
}

func TestMigrate_AppliesMigrationsAndExits(t *testing.T) {
	dbURL := pgtest.NewEmptyDatabase(t)
	if code, _, stderr := run(t, map[string]string{"OA_DATABASE_URL": dbURL}, "migrate"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, stderr)
	}
	oa := oatest.Start(t, household, oatest.WithDatabase(dbURL), oatest.WithEnv("OA_AUTO_MIGRATE", "false"))
	pendingRef(t, authorize(oa.Integration(gatewayToken), "alice-assistant", "x", "k1"))
}

func TestTokenGenerate_FailsWhenTheTokenCannotBeWritten(t *testing.T) {
	var errOut bytes.Buffer
	code := app.Run(context.Background(), []string{"token", "generate"}, func(string) string { return "" }, strings.NewReader(""), failingWriter{}, &errOut)
	if code != 1 || strings.Contains(errOut.String(), "Store the token") {
		t.Fatalf("exit %d, stderr:\n%s", code, errOut.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func TestUnknownCommand_PrintsUsage(t *testing.T) {
	code, _, stderr := run(t, nil, "frobnicate")
	if code != 2 || !strings.Contains(stderr, "Usage: open-approval") {
		t.Fatalf("exit %d:\n%s", code, stderr)
	}
}

func TestMetrics_CountRequestsByRoute(t *testing.T) {
	oa := oatest.Start(t, household)
	authorize(oa.Integration(gatewayToken), "alice-assistant", "x", "k1")
	authorize(oa.Integration(gatewayToken), "alice-assistant", "x", "k1") // a replay

	res, err := http.Get(oa.MetricsURL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	want := `open_approval_http_requests_total{listener="api",route="POST /v1/authorizations",status="403"} 2`
	if !strings.Contains(string(body), want) {
		t.Fatalf("metrics lack %s", want)
	}
	if !strings.Contains(string(body), "open_approval_evidence_scrape_success 1\n") || strings.Contains(string(body), "alice-assistant") {
		t.Fatal("evidence metrics unavailable or disclosed a Runtime")
	}
}

func TestLogs_AreAllowlistedJSONWithRequestIDs(t *testing.T) {
	oa := oatest.Start(t, household)
	res := authorize(oa.Integration(gatewayToken), "alice-assistant", "x", "k1")
	requestID := res.Header.Get("X-Request-Id")
	if requestID == "" {
		t.Fatal("no X-Request-Id header")
	}

	var found bool
	sc := bufio.NewScanner(strings.NewReader(oa.Logs()))
	for sc.Scan() {
		var line map[string]any
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			t.Fatalf("log line is not JSON: %s", sc.Text())
		}
		if line["request_id"] == requestID {
			found = true
			if line["integration"] != "gateway" || line["code"] != "approval_pending" || line["status"] != float64(403) {
				t.Fatalf("access log line = %v", line)
			}
		}
	}
	if !found {
		t.Fatalf("no access log line for request %s in:\n%s", requestID, oa.Logs())
	}
	for _, secret := range []string{gatewayToken, "alice-subject", "Dana"} {
		if strings.Contains(oa.Logs(), secret) {
			t.Fatalf("logs contain %q", secret)
		}
	}
}
