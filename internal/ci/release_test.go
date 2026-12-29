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
		"checked":  {"build", "e2e"},
		"publish":  {"build", "checked"},
		"public":   {"build", "publish"},
		"draft":    {"build", "public"},
		"complete": {"build", "draft", "public"},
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
	for id, phase := range map[string]string{"e2e": "candidate", "public": "public"} {
		runners := map[string]string{}
		for _, entry := range jobs[id].Strategy.Matrix.Include {
			runners[entry.Arch] = entry.Runner
		}
		if len(runners) != 2 || runners["amd64"] != "ubuntu-latest" || runners["arm64"] != "ubuntu-24.04-arm" {
			t.Errorf("%s expected two native runners, got %v", id, runners)
		}
		requireReleaseStep(t, jobs[id], "acceptance.py collect "+phase)
	}
	requireReleaseStep(t, jobs["checked"], "acceptance.py candidates")
	requireReleaseStep(t, jobs["draft"], "acceptance.py report")
	requireReleaseStep(t, jobs["complete"], "scripts/release/promote.sh complete")
	for id, j := range jobs {
		if j.Continue != nil {
			t.Errorf("%s must propagate failures", id)
		}
		if id == "complete" {
			if !slices.Equal(grants(j.Permissions), []string{"packages"}) {
				t.Error("completion may only promote existing manifests")
			}
		} else if id != "publish" && id != "draft" && len(grants(j.Permissions)) > 0 {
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
			if (strings.Contains(s.Run, "draft=false") || strings.Contains(s.Run, "promote.sh complete") || strings.Contains(s.Run, "oras tag")) && id != "complete" {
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

func requireReleaseStep(t *testing.T, j job, command string) {
	t.Helper()
	for _, s := range j.Steps {
		if s.Condition == "" && strings.Contains(s.Run, command) {
			return
		}
	}
	t.Errorf("missing unconditional %q", command)
}

// Both Kubernetes gates must run unconditionally in their respective jobs.
// Exercise the actual public step with a failing verifier in an empty directory.
func TestRelease_KubernetesFailureBlocksCompletion(t *testing.T) {
	jobs := workflows(t)["release.yml"].Jobs
	requireReleaseStep(t, jobs["e2e"], "scripts/release/test-images.sh dist/candidate candidate")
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
