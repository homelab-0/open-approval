# How many times will Jo need to approve?

The [example Policy](tenant.yaml) gives an automation Runtime, `tools/case-assistant`, one direct read on the `fakecrm` connection. Jo reviews changes. Assume the Gate declares the permissions below, the provider account stays the same and the agent starts without a Grant.

| Call in order | What Jo sees | New requests |
| --- | --- | ---: |
| `fakecrm.contacts.read` with read permission | Activity shows **Allowed by Policy**. No inbox item appears. | 0 |
| `fakecrm.contacts.note` with write permission | Jo reviews the first change and chooses a reusable service lease with a write ceiling. The agent sends the approved call with a fresh ID. | 1 |
| `fakecrm.contacts.update` with write permission | The same active lease covers this second listed action. | 0 |
| `fakecrm.contacts.export` | Policy denies the call even with the lease. | 0 |
| `fakecrm.contacts.list` with read permission | This unlisted action needs one exact inbox approval. The lease cannot cover it. | 1 |

That sequence takes **two reviews**. If Jo chooses **Just this call** for the note, the update needs its own review, bringing the total to three. Repeating the unlisted lookup needs a fresh review each time. Another connection matches no rule.

## Where the lease stops

A service lease can cover other eligible actions on the same service within its scope, ceiling and lifetime. Open Approval checks the current rules on each call. The two named changes qualify here. An exact deny takes precedence, and `review_unlisted` restricts the fallback to one use with the exact arguments. A lease has no task identifier. Ending a task does not revoke the lease. Use one-time approval when a shared lease would be too broad.

## Try it in isolation

1. Start with a reviewed registration. Replace the synthetic OIDC subject and both verifier strings with values for the test installation. Keep the Integration verifier distinct from the [Runtime credential ID](../../docs/runtime-registration.md#fresh-installation).
2. Rehearse [preparation, enrollment and recovery](../../docs/upgrade-recovery.md#activate-policy-dispatch). Enrollment raises the minimum for the whole database. Configure the [credential Gate](../../api/credential-v2.md) for `policy-dispatch-v1`. Use `fakecrm` as the Gate server name. Its tool `contacts.read` becomes the action `fakecrm.contacts.read`. Give each tool an explicit permission.
3. Install the example rules only after enrollment. Use the appropriate revision for the test registration. Automation represents nobody. Personal Runtimes also need [direct consent](../../docs/runtime-registration.md#direct-access-and-pause).
4. Compare the requests, Decision IDs and provider effects with the table. Pause the Runtime and check that even the read stops.

Run the [parser and rule test](../../internal/policy/example_test.go) with `go test ./internal/policy -run TestPolicyDispatchExample`. The [lease test](../../e2e/capacity/lease_test.go) exercises actual Grant use across credential and protected routes. See [measured effects and limits](../../docs/capacity.md) for the workload used in qualification.
