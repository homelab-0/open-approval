# Credential Gate operations

**Available in v0.4.0.** The service exposes the [OpenAPI contract](credential-v2.yaml) when `OA_POLICY_DISPATCH=true`. Follow the [activation procedure](../docs/upgrade-recovery.md#activate-policy-dispatch) to enroll each Runtime. The first enrollment sets the database minimum.

A credential identifies a registered Runtime. Anyone who can present it can act as that Runtime. It provides no independent evidence of a running workload or human session. The [protected listener](protected-v2.md) has its own authentication requirements.

## Choosing the contract

Omitting `authorization_contract` on a Gate Runtime keeps the [v1 contract](openapi.yaml). An enrolled Runtime requires `authorization_contract: policy-dispatch-v1`. Both peers must support Grant and Policy authority, single-use dispatch and result checks. An incompatible peer stops the call. Never fall back to v1.

For an enrolled `tools/call`, use a nonzero UUID as the JSON-RPC request ID, or send one UUID in the `Idempotency-Key` header with a conventional string or integer ID. If both identify a UUID, they must agree. Keep that UUID stable across retries and replicas. A separate intended call needs its own UUID. The key identifies work and conveys no authority.

## One delivery

The Gate authenticates with its Integration bearer token. POST one JSON object under `/credential/v2/`. Send the operation key in the body. The service checks current enrollment and selects the source of authority. The v1 reply cache never handles these operations.

| Operation | What the Gate does |
| --- | --- |
| `attempts` | Capture the Runtime generation before resolving the Invocation. Use the credential matched at the Gate. |
| `authorizations` | Submit the exact Invocation and the origin of the Permission declaration. A 200 response binds a digest, effective Permission, Policy version and dispatch deadline to one Authorization. Check its Grant ID or its nonempty list of direct Policy rule IDs. Only operator declarations qualify for direct access. Personal direct access also requires current consent. |
| `status` | A 202 from `authorizations` identifies a review. Observe it for up to 50 seconds. Even an approved status cannot execute the waiting call. Submit the same Invocation with a fresh key after approval. |
| `dispatch` | Generate a fresh claimant UUID. Send the operation, Authorization ID and claimant ID once. Only a matching acknowledgement before the deadline permits one provider send. The dispatch window is at most 30 seconds. |
| `outcomes` | Report a change under the original Authorization and claimant even if access has since ended. The default reporting period starts at dispatch and lasts five minutes. An ambiguous change stays unsettled until definitive evidence or settlement. |
| `result` | Recheck the claim and current access before releasing a successful provider response. Buffer event streams privately. Never include provider output in this request. |

## Missing replies

A lost Authorization reply can be recovered with the original operation while authority remains valid. A lost dispatch reply cannot be recovered into permission to send. The Gate may retry reporting evidence without repeating the provider call.

If a call may have run, `result_unavailable` tells the caller to check the provider and avoid resubmission. An identical change with an unresolved Outcome returns `outcome_unsettled`, even under a fresh key. A confirmed refusal before dispatch sends nothing.
