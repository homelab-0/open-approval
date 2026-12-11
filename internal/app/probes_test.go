package app_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/homelab-0/open-approval/internal/testsupport/oatest"
)

func probe(t *testing.T, oa *oatest.Instance, path string) int {
	t.Helper()
	res, err := http.Get(oa.MetricsURL + path)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

func TestProbes_ReadyOnlyWhileTheDatabaseAnswers(t *testing.T) {
	oa := oatest.Start(t, household)
	if probe(t, oa, "/healthz") != http.StatusOK || probe(t, oa, "/readyz") != http.StatusOK {
		t.Fatalf("a healthy service: healthz %d, readyz %d", probe(t, oa, "/healthz"), probe(t, oa, "/readyz"))
	}

	u, err := url.Parse(oa.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	role := u.User.Username()
	if err := oa.AsDatabaseAdmin(`ALTER ROLE "` + role + `" NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	// Other tests share the role: restore it however this test ends.
	t.Cleanup(func() { _ = oa.AsDatabaseAdmin(`ALTER ROLE "` + role + `" LOGIN`) })
	if err := oa.AsDatabaseAdmin(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1`, role); err != nil {
		t.Fatal(err)
	}
	if got := probe(t, oa, "/readyz"); got != http.StatusServiceUnavailable {
		t.Errorf("readyz without the database = %d, want 503", got)
	}
	if got := probe(t, oa, "/healthz"); got != http.StatusOK {
		t.Errorf("healthz without the database = %d: liveness must not restart the pod for it", got)
	}

	if err := oa.AsDatabaseAdmin(`ALTER ROLE "` + role + `" LOGIN`); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return probe(t, oa, "/readyz") == http.StatusOK })
}
