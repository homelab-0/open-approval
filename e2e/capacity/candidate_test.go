//go:build capacity && !control

package capacity

import (
	"testing"

	"github.com/homelab-0/open-approval/internal/api"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/gate"
	"github.com/homelab-0/open-approval/internal/policy"
)

const baseline = false

func load(dir, issuer string, o *policy.LiveOptions) (*policy.Set, error) {
	o.PolicyDispatch = true
	return policy.LoadDispatch(dir, issuer)
}

func configure(o *approval.Options, d *api.Deps) {
	o.ProtectedOperations = true
	d.CredentialOperations = true
}

func runtimeConfig(hash string) gate.Runtime {
	return gate.Runtime{TokenSHA256: []string{hash}, AuthorizationContract: "policy-dispatch-v1"}
}

func enroll(t *testing.T, l *lab, tenant, i, name string) {
	check(t, policy.OperateRuntime(t.Context(), l.owner, []string{"activate", tenant, i, name, "1"}))
}

func grantConsent(t *testing.T, l *lab, name string, login []byte) {
	ctx := t.Context()
	c, err := l.tenant.Control(ctx, l.db, realClock, name, "tools", name)
	check(t, err)
	change := policy.ControlChange{
		SessionHash: login, Operation: "consent", Integration: "tools", RuntimeID: name,
		Revision: l.tenant.RuntimeRevision, Generation: c.Generation, ConsentRevision: c.ConsentRevision,
		Account: "sample", Days: 1, Reference: c.Request.ID, PolicyVersion: l.tenant.Version().Number,
		Terms: []policy.DirectPermission{
			{Connection: "crm", Action: "crm.lookup", Permission: policy.Read},
			{Connection: "crm", Action: "crm.edit", Permission: policy.Write},
		},
	}
	check(t, l.tenant.ChangeControl(ctx, l.db, realClock, name, change))
}
