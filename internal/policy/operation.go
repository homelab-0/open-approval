package policy

import (
	"context"
	"errors"
)

// NewOperationSet records one validated document for an already activated
// contract writer. The service prepares its directory through LoadDispatch.
// Runtime enrollment is a separate operator action.
func NewOperationSet(ctx context.Context, raw []byte, opts LiveOptions) (*Set, error) {
	live, err := NewOperationLive(ctx, raw, opts)
	if err != nil {
		return nil, err
	}
	return live.Current(), nil
}

// NewOperationLive supplies the same authenticated Policy view to both
// credential handlers. It cannot enable the database contract or enroll a Runtime.
func NewOperationLive(ctx context.Context, raw []byte, opts LiveOptions) (*Live, error) {
	var active bool
	if err := opts.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM authorization_minimum)
 AND current_setting('open_approval.authorization_contract',true) IS NOT DISTINCT FROM '2'
 AND row_security_active('runtime_sets')`).Scan(&active); err != nil {
		return nil, err
	}
	if !active {
		return nil, errors.New("operation contract inactive")
	}
	compiled, err := compileExact("policy.yaml", raw)
	if err != nil {
		return nil, err
	}
	set, rejected := assemble([]*Tenant{compiled}, opts.DeploymentIssuer)
	if len(rejected) > 0 {
		return nil, errors.Join(rejected["policy.yaml"]...)
	}
	return NewLive(ctx, set, opts)
}

// EvaluateCall uses the authenticated, current Tenant's rules. A result
// still requires live authority, consent and a separate dispatch claim.
func (t *Tenant) EvaluateCall(c Call) RuleResult {
	return (&Preview{tenant: t}).Evaluate(c)
}
