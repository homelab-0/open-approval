//go:build capacity && control

package capacity

import (
	"testing"

	"github.com/homelab-0/open-approval/internal/api"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/policy"
)

const baseline = true

func load(dir, issuer string, _ *policy.LiveOptions) (*policy.Set, error) {
	return policy.Load(dir, issuer)
}

func configure(*approval.Options, *api.Deps)          {}
func runtimeConfig(hash string) gate.Runtime          { return gate.Runtime{TokenSHA256: []string{hash}} }
func enroll(*testing.T, *lab, string, string, string) { panic("control cannot enroll") }
func grantConsent(*testing.T, *lab, string, []byte)   {}
