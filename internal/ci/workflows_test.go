// Package ci holds tests over the repo's GitHub Actions workflows.
package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// workflow is the part of a workflow file these tests read.
type workflow struct {
	Permissions any            `yaml:"permissions"`
	Jobs        map[string]job `yaml:"jobs"`
}

// job is the part of a job these tests read: its permissions and the Actions
// or reusable workflow it uses.
type job struct {
	Permissions any      `yaml:"permissions"`
	Uses        string   `yaml:"uses"`
	Needs       []string `yaml:"needs"`
	Condition   string   `yaml:"if"`
	Continue    any      `yaml:"continue-on-error"`
	Strategy    struct {
		Matrix struct {
			Include []struct{ Arch, Runner string } `yaml:"include"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`

	Steps []struct {
		Uses      string            `yaml:"uses"`
		Run       string            `yaml:"run"`
		Condition string            `yaml:"if"`
		Env       map[string]string `yaml:"env"`
		Continue  any               `yaml:"continue-on-error"`
	} `yaml:"steps"`
}

// workflows reads every workflow file, by file name.
func workflows(t *testing.T) map[string]workflow {
	t.Helper()
	dir := filepath.Join("..", "..", ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]workflow{}
	for _, e := range entries {
		if ext := filepath.Ext(e.Name()); ext != ".yml" && ext != ".yaml" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var w workflow
		if err := yaml.Unmarshal(raw, &w); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		all[e.Name()] = w
	}
	return all
}

// privileged are the scopes that let a workflow publish or vouch for what it
// built: packages, OIDC tokens for keyless signing, and attestations with
// their storage records.
var privileged = []string{"packages", "id-token", "attestations", "artifact-metadata"}

// grants is which privileged scopes a permissions block writes. A workflow or
// job without one inherits the repo default, which is read.
func grants(permissions any) []string {
	switch p := permissions.(type) {
	case string:
		if p == "write-all" {
			return privileged
		}
	case map[string]any:
		var granted []string
		for _, scope := range privileged {
			if p[scope] == "write" {
				granted = append(granted, scope)
			}
		}
		return granted
	}
	return nil
}

func TestWorkflows_OnlyTheReleaseWorkflowCanWritePackagesOrRequestOIDCTokens(t *testing.T) {
	all := workflows(t)
	if _, ok := all["release.yml"]; !ok {
		t.Fatal("there is no release workflow")
	}
	for name, w := range all {
		if name == "release.yml" {
			continue
		}
		// TestWorkflows_GrantNothingPrivilegedToEveryJob covers the top level.
		for id, j := range w.Jobs {
			if g := grants(j.Permissions); len(g) > 0 {
				t.Errorf("%s's %s job grants %s", name, id, strings.Join(g, ", "))
			}
		}
	}
}

func TestWorkflows_GrantNothingPrivilegedToEveryJob(t *testing.T) {
	for name, w := range workflows(t) {
		if w.Permissions == nil {
			t.Errorf("%s sets no top-level permissions, so its jobs get the repo default", name)
		}
		if g := grants(w.Permissions); len(g) > 0 {
			t.Errorf("%s grants %s to every job; grant it to the jobs that need it", name, strings.Join(g, ", "))
		}
	}
}

// pinned is an Action reference pinned to a full commit SHA.
var pinned = regexp.MustCompile(`@[0-9a-f]{40}$`)

func TestWorkflows_PinEveryActionBySHA(t *testing.T) {
	for name, w := range workflows(t) {
		for id, j := range w.Jobs {
			uses := []string{j.Uses}
			for _, s := range j.Steps {
				uses = append(uses, s.Uses)
			}
			for _, u := range slices.DeleteFunc(uses, func(u string) bool { return u == "" || strings.HasPrefix(u, "./") }) {
				if !pinned.MatchString(u) {
					t.Errorf("%s's %s job uses %s, not pinned by SHA", name, id, u)
				}
			}
		}
	}
}
