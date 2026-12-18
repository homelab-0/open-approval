//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// checkoutImage is the open-approval image the demo builds from the checkout.
const checkoutImage = "ghcr.io/homelab-0/open-approval:checkout"

// imageUnderTest is the open-approval image the suite runs: OA_E2E_IMAGE, as
// the release workflow sets it to the image it is about to publish, or else
// the one built from the checkout.
func imageUnderTest() string {
	if image := os.Getenv("OA_E2E_IMAGE"); image != "" {
		return image
	}
	return checkoutImage
}

func TestStack_EveryOpenApprovalServiceRunsTheImageUnderTest(t *testing.T) {
	want := docker(t, "image", "inspect", "--format", "{{.Id}}", imageUnderTest())

	for _, service := range []string{"migrate", "open-approval", "gate"} {
		container := strings.TrimSpace(mustCompose(t, "ps", "--all", "--quiet", service))
		if container == "" {
			t.Fatalf("no %s container", service)
		}
		if got := docker(t, "inspect", "--format", "{{.Image}}", container); got != want {
			t.Errorf("%s runs %s, not %s (%s)", service, got, imageUnderTest(), want)
		}
	}
}

// docker runs a docker command and returns its trimmed stdout.
func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		t.Fatalf("docker %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}
