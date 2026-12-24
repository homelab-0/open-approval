package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// GitHub skips a dependent job on failure by default. A new always() or
// continue-on-error at a publication boundary could silently bypass this.
func TestRelease_RequiresBothNativeRunnersAndPublicVerification(t *testing.T) {
	jobs := workflows(t)["release.yml"].Jobs
	for id, needs := range map[string][]string{
		"e2e":      {"build"},
		"publish":  {"build", "e2e"},
		"draft":    {"build", "e2e"},
		"public":   {"build", "draft", "publish"},
		"complete": {"draft", "public"},
	} {
		j := jobs[id]
		for _, dep := range needs {
			if !slices.Contains(j.Needs, dep) {
				t.Errorf("%s must wait for %s", id, dep)
			}
		}
		if strings.Contains(j.Condition, "always(") || strings.Contains(j.Condition, "failure(") {
			t.Errorf("%s can run after failure", id)
		}
	}
	runners := map[string]string{}
	for _, entry := range jobs["e2e"].Strategy.Matrix.Include {
		runners[entry.Arch] = entry.Runner
	}
	if runners["amd64"] != "ubuntu-latest" || runners["arm64"] != "ubuntu-24.04-arm" {
		t.Errorf("expected two native runners, got %v", runners)
	}
	for id, j := range jobs {
		if j.Continue != nil {
			t.Errorf("%s must propagate failures", id)
		}
		if id != "publish" && id != "draft" && len(grants(j.Permissions)) > 0 {
			t.Errorf("unexpected publishing privileges on %s", id)
		}
		if id == "publish" || id == "draft" || id == "complete" {
			if !strings.Contains(j.Condition, "github.event_name == 'push'") {
				t.Errorf("%s may run on a pull request", id)
			}
		}
		for _, s := range j.Steps {
			if s.Continue != nil {
				t.Errorf("%s must propagate step failures", id)
			}
			if id == "public" && strings.HasPrefix(s.Uses, "actions/checkout@") {
				t.Error("public verification must use public artifacts without a checkout")
			}
			if strings.Contains(s.Run, "draft=false") && id != "complete" {
				t.Errorf("%s can complete the release early", id)
			}
		}
	}
}

// Exercise the public verifier with the same expected registry digests
// but corrupt downloaded bytes. It must stop before accepting signatures.
func TestRelease_RejectsSubstitutedChart(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"oras": `case "$1" in
 resolve) case "$2" in charts/*) echo chart;; *) echo image;; esac;;
 cp) exit 0;;
 *) exit 2;;
 esac`,
		"helm":   `echo tampered > open-approval-1.2.3.tgz`,
		"cosign": `touch checked`,
		"gh":     `touch checked`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs("../../scripts/release/verify-public.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "IMAGE=image", "CHART=charts/open-approval", "VERSION=1.2.3", "DIGEST=image", "CHART_DIGEST=chart", "CHART_SHA=" + strings.Repeat("a", 64), "LC_ALL=C"}
	output, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "FAILED") {
		t.Fatalf("expected a checksum failure, got %v: %s", err, output)
	}
	if _, err := os.Stat(filepath.Join(dir, "checked")); !os.IsNotExist(err) {
		t.Fatal("proceeded after checksum failure")
	}
}

// Execute the workflow's actual last step with a stand-in for GitHub.
// A successful public installation does not authorize publishing a draft
// whose assets changed while it ran.
func TestRelease_OnlyCompletesTheVerifiedDraft(t *testing.T) {
	steps := workflows(t)["release.yml"].Jobs["complete"].Steps
	if len(steps) != 1 || steps[0].Run == "" {
		t.Fatal("expected one completion step")
	}
	for _, tc := range []struct {
		name, ids string
		publish   bool
	}{
		{"verified", "1,2", true}, {"substituted", "1,3", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fake := `#!/bin/sh
case "$*" in
 'api repos/example/repo/commits/v1.2.3 --jq .sha') echo commit ;;
 'api repos/example/repo/releases/7') echo '{"draft":true,"tag_name":"v1.2.3"}' ;;
 'api repos/example/repo/releases/7/assets') echo '[{"id":2},{"id":1}]' ;;
 'api --method PATCH repos/example/repo/releases/7 -F draft=false --jq .html_url') touch published ;;
 *) exit 1 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(fake), 0700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-eo", "pipefail", "-c", steps[0].Run)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "ID=7", "GITHUB_REPOSITORY=example/repo", "GITHUB_REF_NAME=v1.2.3", "GITHUB_SHA=commit", "GITHUB_STEP_SUMMARY=summary", "EXPECTED_ASSETS=" + tc.ids}
			out, err := cmd.CombinedOutput()
			_, statErr := os.Stat(filepath.Join(dir, "published"))
			if (err == nil) != tc.publish || (statErr == nil) != tc.publish {
				t.Fatalf("completion: %v, published: %v, output: %s", err, statErr == nil, out)
			}
		})
	}
}

// Both Kubernetes gates must run unconditionally in their respective jobs.
// Exercise the actual public step with a failing verifier in an empty directory.
func TestRelease_KubernetesFailureBlocksCompletion(t *testing.T) {
	jobs := workflows(t)["release.yml"].Jobs
	var candidate bool
	for _, s := range jobs["e2e"].Steps {
		if strings.Contains(s.Run, `scripts/release/test-images.sh dist/candidate "$MODE"`) && s.Condition == "" &&
			s.Env["MODE"] == "${{ matrix.arch == 'amd64' && 'candidate' || 'compose' }}" {
			candidate = true
		}
	}
	if !candidate {
		t.Fatal("missing mandatory candidate check on amd64")
	}
	var verified bool
	var install string
	for _, s := range jobs["public"].Steps {
		if s.Condition != "" {
			continue
		}
		if strings.TrimSpace(s.Run) == "scripts/release/verify-public.sh" {
			verified = true
		}
		if verified && strings.Contains(s.Run, "e2e/kubernetes/verify public") {
			install = s.Run
		}
	}
	if install == "" || !slices.Contains(jobs["complete"].Needs, "public") {
		t.Fatal("completion must depend on public verification followed by Kubernetes")
	}
	dir := t.TempDir()
	verifier := filepath.Join(dir, "e2e", "kubernetes", "verify")
	if err := os.MkdirAll(filepath.Dir(verifier), 0700); err != nil {
		t.Fatal(err)
	}
	const script = `#!/bin/sh
test "$1" = public && test "$OA_IMAGE" = image@digest &&
test "$OA_CHART" = "$PWD/open-approval-1.2.3.tgz" && test "$OA_VERSION" = 1.2.3 || exit 2
exit 37
`
	if err := os.WriteFile(verifier, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-eo", "pipefail", "-c", install)
	cmd.Dir = dir
	cmd.Env = []string{"VERSION=1.2.3", "IMAGE=image", "DIGEST=digest"}
	if err := cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 37 {
		t.Fatalf("public verification failure was not propagated: %v", err)
	}
}
