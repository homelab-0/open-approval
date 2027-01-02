# Deploy Open Approval and the MCP Gate on Kubernetes

Install a verified release without cloning the repository. A shared chat platform can give two people separate assistants and require a third person to review their writes. The example uses a synthetic CRM. Supply your own MCP server, OIDC provider, chat backend and database.

**Release selection.** Choose a [completed release](https://github.com/homelab-0/open-approval/releases/latest). For development, use the [local chart instructions](../charts/open-approval/README.md#build) and a matching local binary. Skip release verification for that isolated exercise only. For a preloaded tagged image replace the entire `image` section below with `image: {pullPolicy: Never}`. For existing data, start with [upgrades](#upgrade-or-recover-an-installation).

[Install with Helm](#install-with-helm) · [Connect a shared chat platform](#connect-a-shared-chat-platform) · [Verify the deployed route](#verify-the-deployed-route) · [Configuration reference](#configuration-reference)

## Protect the trust boundaries

- **Protect Policy like a credential store.** Its writers control membership, admins, Reviewers and what each Runtime can request. Restrict Git, deployment and Kubernetes write access. Replacing a Person's sign-in also requires [operator authorization](identity-recovery.md).
- **Expose only the inbox over HTTPS.** Keep the Integration API internal. Protect bearer tokens on every hop with TLS or an encrypted service mesh. The HTTP service names below assume that protection. NetworkPolicy controls reachability. It provides no encryption.
- **Isolate the provider.** Only the Gate should reach the protected MCP server and hold its client credential. Remove alternative paths, including privileged built-in actions in the Tool Gateway. Discovery passes through. Protected tool execution fails closed without Authorization.
- **Bind the chat session before dispatch.** The backend selects the credential. The Gate authenticates it and reports a Runtime and credential ID. An Integration can act as its own registered Runtimes. Policy resolves the Person represented by that Runtime and separately decides who can review. A valid credential sent for the wrong session looks legitimate to the Gate. [Test the association](#verify-the-deployed-route) independently.

## Obtain the release

Use Bash 4 or newer on Linux with Helm, kubectl, jq, OpenSSL and the [release verification tools](releases.md#verify-release-artifacts). Select the target cluster explicitly and work in a new private directory. Disable shell tracing. Follow the linked commands in the same shell to verify the image, chart and operator binary. Keep the resulting `package`, `image_digest` and `binary` variables. Use an empty node cache and anonymous registry access when rehearsing a public installation.

```bash
set -euo pipefail
umask 077
kubectl config current-context
install -m 0700 "$binary" ./open-approval
./open-approval help
```

## Prepare the database

Use PostgreSQL 15 or newer from a managed service or [CloudNativePG](https://cloudnative-pg.io/docs/current/). Use a dedicated database and schema. Migrations grant rights across that schema. On an empty server, run the following as a provisioning administrator in psql with autocommit on. Set both passwords using `\password oa_owner` and `\password oa_service` or the provider's credential manager.

```sql
CREATE ROLE oa_owner LOGIN;
CREATE ROLE oa_service LOGIN;
CREATE DATABASE open_approval OWNER oa_owner;
REVOKE CONNECT ON DATABASE open_approval FROM PUBLIC;
GRANT CONNECT ON DATABASE open_approval TO oa_service;
```

Save complete connection URLs for that database in `owner-url` and `service-url`. Use verified TLS, the same search path and a direct or session-pooled connection for the migration lock. The owner must be able to create objects in the schema. The service must have no ownership, owner membership or superuser privileges.

The migration Job uses both URLs to migrate and grant rights. The service gets ordinary table access with restrictions on migration and identity state. It has only SELECT and INSERT on `audit_events`. Retention runs through an owner function. With just one URL, standalone migration falls back to the service login. If that login owns the tables it can tamper with the Audit Trail and identity controls. Treat the startup warning as a deployment failure. [Verify the audit chain](#retention-and-audit) separately.

## Enroll people and register Runtimes

Register a confidential OIDC client with the inbox callback `https://approval.example.org/auth/callback`. Save its secret in `client-secret`. Use the exact provider issuer and HTTPS inbox origin in the Helm values below.

1. Verify each person's issuer and subject through the inbox client's OIDC flow or trusted provider administration. Verify the initial admin independently. Confirm which account belongs to which human. Never derive a binding from an email, display name or group claim. Pairwise subjects may differ across clients.
2. Add one handle per Person to the Tenant's Policy. The issuer defaults to the deployment issuer. Each verified pair must be unique across the installation. Unknown logins have no Tenant access. Membership alone grants no Runtime or review rights. In this example Sam is the first admin and is named separately as the sole Reviewer. Admins can see other people's requests. The inbox cannot edit Policy.
3. Use a distinct Gate token for every assistant or scheduled job and a separate Integration token for the Gate. Obtain a dedicated bearer credential for the MCP server in `gate/provider-token` after creating the directory below. Keep raw Runtime tokens in the corresponding Tool Gateway connections. The backend holds the restricted Tool Gateway tokens.

Run this once in the private directory. The commands write credentials to files. Import them into your secret manager and remove temporary copies after provisioning. Never rerun this to upgrade an existing installation.

```bash
mkdir gate runtime-tokens
./open-approval token generate > integration.txt
awk '$1=="token:" {print $2}' integration.txt > gate/integration-token
integration_hash=$(awk '$1=="sha256:" {print $2}' integration.txt)
declare -A verifier credential
for id in alice-personal alice-coding bob-personal maintenance; do
  openssl rand -hex 32 | tr -d '\n' > "runtime-tokens/$id"
  verifier[$id]=$(sha256sum "runtime-tokens/$id" | cut -d' ' -f1)
  credential[$id]=$(printf '%s\n' "${verifier[$id]}" | ./open-approval runtime credential-id)
done
```

Write one `*.yaml` file per Tenant. Replace the three synthetic subjects with verified string values before deployment. Give each Integration a deployment-wide unique ID. Keep raw tokens out of Policy.

```bash
cat > household.yaml <<EOF
tenant: household
people:
  alice: {subject: "alice-subject"}
  bob: {subject: "bob-subject"}
  sam: {subject: "sam-subject"}
admins: [sam]
integrations:
  mcp-gate:
    token_sha256: ["$integration_hash"]
runtime_revision: 1
runtimes:
  mcp-gate:
    alice-personal: {type: personal, person: alice, credential_ids: ["${credential[alice-personal]}"]}
    alice-coding: {type: personal, person: alice, credential_ids: ["${credential[alice-coding]}"]}
    bob-personal: {type: personal, person: bob, credential_ids: ["${credential[bob-personal]}"]}
    maintenance: {type: automation, credential_ids: ["${credential[maintenance]}"]}
floors:
  fakecrm.contacts.update: write
rules:
  - match: {integration: mcp-gate, connection: fakecrm, action: fakecrm.contacts.update}
    requirements:
      - [sam]
    max_shape: exact
    allow_reusable: false
EOF
```

The action is the Gate server name plus the original tool name. A floor raises the minimum Permission even if the server understates it. Every matching rule applies. A matching `effect: deny` wins and unmatched calls are refused. Allow rules combine their Review Requirements and use the tightest limits. Each inner list gives alternatives for one requirement. Use `group:reviewers` for a group declared in `groups`, or `represented_user` for the Runtime's Person. Automation has no Represented User and needs an explicit Reviewer. The example permits only one-time Exact-Action Grants. For a new Tenant this file establishes the baseline. For every subsequent change to the Runtime mapping, [advance its revision](runtime-registration.md#change-a-registration).

## Use identity provider roles

The inbox requests `openid profile` and displays the verified ID token's `name`, then `preferred_username`, then the enrolled handle. Your own requests, reviews, grants and outcomes use your session name with “(you)” when it differs from your handle. Other people see your stable handle. Sign out and back in to pick up a new name. The issuer and subject still identify the Person. Policy, Runtime registrations and audit records continue to use stable identifiers.

By default, Policy controls roles. To delegate them for one Tenant on v0.2.0 or later, first upgrade all replicas with the existing Policy. Migration 16 adds session and channel cursor columns, plus tables for the current role source and latest role assertion per Person. Assign at least one enrolled admin before switching. Configure the inbox application to supply an ID token with a string array such as `"roles": ["OpenApproval.Admin", "OpenApproval.Reviewer"]`.

- **Authentik** — Create two dedicated groups. In an application-specific [profile scope mapping](https://docs.goauthentik.io/add-secure-apps/providers/property-mappings/), return `name`, `preferred_username` and a list of role values for the user's memberships. Attach the mapping to the provider and enable claims in ID tokens.
- **Microsoft Entra ID** — Use the tenant-specific v2 issuer and the inbox app registration. Define [user app roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps) with the exact values above. Assign users or groups in the enterprise application. Check the [ID token claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference) for the inbox client.

Set `role_source: oidc` at the top level of the Tenant YAML. Remove `admins` and any `groups.reviewers` entry in the same edit. Keep `people`, other groups, Runtimes and rules. The reserved `group:reviewers` now refers to enrolled Reviewers. An Admin can oversee requests. Every decision also requires the Reviewer role and an applicable rule, including for named people and `represented_user`. Missing or malformed roles give neither permission. Generic directory roles and raw group claims grant nothing.

Verify the Policy reload and sign in again. Check the account label, Policy access for Admin only and a synthetic request with an independent Reviewer. A role change at sign-in ends conflicting sessions across replicas. OIDC role sessions expire within 15 minutes of token issuance or sooner at token expiry or normal session limits. A linked channel decision and a prior vote on a pending request both require a current Reviewer session. Removing a group at the provider alone does not immediately end sessions or revoke issued Grants. Use [emergency containment](runtime-registration.md#emergency-containment) for urgent removal. To switch back, restore the previous Policy roles and sign in again.

## Configure the Gate

Save the provider token without a Bearer prefix in `gate/provider-token`. Point the Gate at the private MCP endpoint. Set `account` to a stable identifier for the actual provider account and change it when switching accounts. This operator-supplied value is unverified and participates in the Invocation digest.

```bash
cat > gate/gate.yaml <<EOF
service:
  url: http://oa-approval-api:8081
  token_file: integration-token
  wait: 0
servers:
  fakecrm:
    url: http://crm:8000/mcp
    credential_file: provider-token
    account: synthetic-crm
    tools:
      contacts.update:
        permission: write
        preview: ["/id"]
runtimes:
  alice-personal: {token_sha256: ["${verifier[alice-personal]}"]}
  alice-coding: {token_sha256: ["${verifier[alice-coding]}"]}
  bob-personal: {token_sha256: ["${verifier[bob-personal]}"]}
  maintenance: {token_sha256: ["${verifier[maintenance]}"]}
EOF
```

Relative credential paths resolve beside `gate.yaml`. Use JSON Pointers for the minimum safe preview. The default is empty. Exclude credentials and personal data. The preview is reported by the Gate and cannot establish identity. Set tool Permission explicitly when hints are unreliable.

Set each MCP client and proxy timeout above `wait + 5` seconds **plus** discovery, provider execution and transport overhead. The Authorization deadline includes one retry with the same key. The default wait is 20 seconds and the range is 0–50. Here zero returns pending promptly. Start with a 60-second client budget for a fast test server. Shorten the wait or change the client budget if any upstream deadline is tighter.

## Install with Helm

Use a namespace with an enforcing network plugin. This example assumes an existing Ingress controller, TLS Secret `inbox-tls`, private CRM Service `crm` and CRM pods labelled `run=crm` listening on TCP 8000 in that namespace. Replace the sample URLs, selectors and client ID. Ensure the selector matches **only** the intended provider pods. Keep provider pods isolated before installation and across uninstall. Check for additional allow policies, which can widen access.

```bash
kubectl create namespace approvals
kubectl -n approvals create secret generic open-approval-owner --from-file=database-url=owner-url
kubectl -n approvals create secret generic open-approval-service \
  --from-file=database-url=service-url --from-file=oidc-client-secret=client-secret
kubectl -n approvals create secret generic open-approval-gate \
  --from-file=gate/gate.yaml --from-file=gate/integration-token --from-file=gate/provider-token
kubectl -n approvals create secret generic tenant-policy --from-file=household.yaml
cat > values.yaml <<EOF
image:
  digest: "$image_digest"
publicUrl: https://approval.example.org
oidc:
  issuer: https://id.example.org
  clientId: open-approval
policy:
  existingSecret: tenant-policy
gate:
  enabled: true
networkPolicy:
  enabled: true
  gatedServers:
    - name: crm
      podLabels: {run: crm}
      port: 8000
ingress:
  enabled: true
  tlsSecret: inbox-tls
EOF
helm upgrade --install approval "$package" -n approvals -f values.yaml --wait --timeout 10m
kubectl -n approvals rollout status deployment/oa-approval
kubectl -n approvals rollout status deployment/oa-approval-gate
kubectl -n approvals get services,networkpolicies
```

The pre-install hook initializes an empty database. Allow GitOps to run Helm hooks and provision the referenced objects first. A successful hook deletes its Job. On failure inspect `kubectl -n approvals logs job/oa-approval-db` privately and verify the two database roles. The [chart values](../charts/open-approval/README.md#values) cover optional ingress, scaling, monitoring and Policy sources. Keep credentials out of Helm release history.

These policies admit only the Gate to the API and CRM. Restrict access to the Gate itself to the Tool Gateway and trusted clients. Limit who can create or relabel pods. Set [inbox and metrics sources](../charts/open-approval/README.md#test-protected-listeners) before enabling protected listeners. To rely on existing grants for these ports, set `networkPolicy.inboxSources: []` and `networkPolicy.metricsSources: []` on every upgrade. Check the Gate metrics ports separately. Check HTTPS login, the certificate and both readiness probes before proceeding.

## Connect a shared chat platform

Use unmodified [Open Connector v1.13.0](https://github.com/oomol-lab/open-connector/releases/tag/v1.13.0). The reference pin is the upstream multi-platform index. Deploy it separately from the chart.

```bash
connector=ghcr.io/oomol-lab/open-connector
connector_digest=sha256:169643bed6fd3f78830ef649cec04dd20d29a9ad72b86e8b834739f32acd554b
test "$(oras resolve "$connector:v1.13.0")" = "$connector_digest"
docker pull "$connector@$connector_digest"
```

1. Follow the [upstream container guide](https://github.com/oomol-lab/open-connector/blob/v1.13.0/docs/docker-ghcr.md). Pin the workload to the digest above. Use port 3000, persistent storage at `/app/data`, the correct HTTPS `OOMOL_CONNECT_ORIGIN` and separate secret values for `OOMOL_CONNECT_ENCRYPTION_KEY` and `OOMOL_CONNECT_ADMIN_TOKEN`. Restrict admin access. Use stored Runtime tokens. Leave unrestricted bootstrap credentials out of the agent backend. Check anonymous runtime access returns 401.
2. For a self-hosted private endpoint set `OOMOL_CONNECT_ALLOW_PRIVATE_NETWORK=true`. This widens network access. Limit egress to required destinations including DNS and the Gate. Keep the provider and Integration API inaccessible. Loopback cannot substitute for the Gate Service. Use a private TLS endpoint or the in-mesh address below.
3. Register the Gate once per Runtime per protected server under **Providers → Add MCP service**. Give each a unique service identifier and display name. Use [Streamable HTTP with header authentication](https://github.com/oomol-lab/open-connector/blob/v1.13.0/docs/custom-mcp.md). Here is the first admin `POST /api/custom-mcp` body.

```json
{
  "service": "crm_alice_personal",
  "displayName": "CRM Alice personal",
  "endpoint": "http://oa-approval-gate.approvals.svc.cluster.local:8090/fakecrm/mcp",
  "transport": "streamable_http",
  "auth": {"type": "headers", "headers": [{"name": "Authorization", "prefix": "Bearer "}]}
}
```

4. Create one default connection per service. Use `PUT /api/connections/<service>` with `authType` set to `custom_credential`, `connectionName` set to `default` and the raw corresponding Gate token in `values.Authorization`. The prefix above adds the space and scheme. Save the returned opaque connection ID. Check that discovery lists `contacts.update`.
5. Create a [persistent Runtime token](https://github.com/oomol-lab/open-connector/blob/v1.13.0/docs/runtime-api.md) with `POST /api/runtime-tokens`. Replace the placeholder with the connection **ID**. An empty or omitted connection list permits all connections in scope. Use exact action IDs. Deny every equivalent privileged built-in to every Runtime or move it behind a gated MCP server. Leave proxy and trigger grants empty. Disable other credentials and direct tools that bypass this restriction.

```json
{
  "name": "crm_alice_personal",
  "allowedActions": ["crm_alice_personal.contacts.update"],
  "allowedConnections": ["<connection-id>"],
  "blockedActions": [],
  "allowedProxies": [],
  "allowedTriggers": []
}
```

6. Repeat with the other three rows. Store each returned Runtime token in the backend's secret store. Review the following expected mapping against independent session and assignment records **before** comparing it to live routing. Never derive the expected Person by looking up the credential the backend chose.

| Verified caller | Assistant | Open Connector service | Requester | Represented User |
| --- | --- | --- | --- | --- |
| Alice | Personal | `crm_alice_personal` | `alice-personal` | Alice |
| Alice | Coding | `crm_alice_coding` | `alice-coding` | Alice |
| Bob | Personal | `crm_bob_personal` | `bob-personal` | Bob |
| Scheduler | Maintenance | `crm_maintenance` | `maintenance` | None |

The backend authenticates the session, checks the requested assistant against its server-side assignments and selects only that row's token, action and connection. Verify differing chat and inbox accounts through separate trusted evidence. Reject missing, ambiguous or mismatched human mappings before dispatch. Never fall back to maintenance. Only an authenticated scheduler can use that route. A model, prompt, client header or tool argument cannot select a different credential.

The backend can call `POST /v1/actions/crm_alice_personal.contacts.update` using the selected Runtime bearer token, `x-oo-connector-app-id` set to its connection ID and a body such as `{"input":{"id":"c-1","email":"test@example.org"}}`. The Gate still receives `contacts.update` on `/fakecrm/mcp` from each connection.

## Handle tool results

A missing or unknown Gate token returns HTTP 401 before dispatch. Direct MCP clients receive refusals as tool errors with `isError: true`, a message and a code in `result._meta["open-approval/refusal"]`.

| Code | What the agent should do |
| --- | --- |
| `approval_pending` | Show the request URL and expiry if present. Wait for approval, then retry the identical call once. Changed arguments need another review. |
| `approval_denied` | Stop and consult the user. Respect `denied_until`. |
| `not_permitted` | Stop. Have an operator check registration, Policy and eligible Reviewers. |
| `approval_unavailable` | The Gate did not dispatch this call. Wait for service recovery. |
| `outcome_unsettled` | An earlier write may have run. Check provider evidence and settle the Outcome at `settle_url` or in the inbox before another attempt. |

**Open Connector can wrap a refusal.** With this pin, a pending write through the HTTP action route returned HTTP 500 and `provider_error` with the request link in a shortened message. Its [MCP result handling](https://github.com/oomol-lab/open-connector/blob/v1.13.0/src/providers/mcp-tools.ts) can discard the structured code. Disable automatic retries on these errors. Show the inbox link when available and check the request there. A generic 500 or disconnected client gives no guarantee about execution. The [upstream provider timeout](https://github.com/oomol-lab/open-connector/blob/v1.13.0/src/providers/provider-runtime.ts) defaults to 30 seconds, even with a longer outer client timeout.

## Verify the deployed route

Run against disposable data. Use a real test OIDC provider and a backend that selects credentials from authenticated sessions. Two hand-picked bearer tokens skip the critical first step.

1. Sign in separately as Alice, Bob and Sam. Confirm an unknown subject gets no Tenant access. Check the independent mapping above and reject shared credentials. Ask Alice's session to select Bob's assistant or connection. The backend must refuse. Also send Bob's connection ID with Alice's restricted token to the Tool Gateway and expect 403. Verify neither attempt created a request or reached the provider. An unmapped session must also fail for maintenance.
2. Submit the same synthetic write through both personal assistants. Compare two distinct Approval Request IDs, Requesters and Represented Users to the expected rows. Each user sees only their own waiting request. The other's direct link returns 404. Self-approval fails. Sam sees both for review. Restart the service with one pending and verify it remains decidable.
3. Have Sam approve Alice's request once. Before spending the Grant, retry from Bob and try Alice's coding assistant. Both need independent review. Have Sam deny Bob. Retry Alice's identical personal call. Check the provider change log for exactly one mutation and correlate the Authorization and Outcome in the Audit Trail. A further identical call needs fresh approval. Test the scheduled job separately with Sam and verify it represents nobody.
4. From the Tool Gateway pod's network namespace test the **same private host and port** the Gate reaches. Verify DNS and a successful Gate connection first. A direct TCP connection must fail. HTTP 401 proves reachability and fails this test. Inspect workloads and Secret access to ensure only the Gate holds the provider client token. In the test cluster take all approval service replicas offline, try a protected write and confirm no new mutation. Restore the replicas and check readiness.
5. As a negative control in the test environment only, swap two valid backend token assignments and separately duplicate one. The mapping check must fail both times. If a request appears for the wrong Person, stop dispatch, invalidate affected sessions, [contain the affected Runtimes](runtime-registration.md#emergency-containment) and reconcile provider activity. Compare the verified session and assistant to the backend assignment, Tool Gateway token record and allowed connection ID, Gate registration and applied Tenant Policy. Correct the earliest discrepancy and repeat with new sessions. Never fix a routing error by changing an OIDC subject.
6. Test [rotation, permanent revocation and reassignment](runtime-registration.md#change-a-registration) with synthetic Grants. A stale Gate using a retired credential must fail even with a fresh Grant. Reverting a Policy must never restore revoked access. Verify the current credential still works.

Record the release and workflow URLs, version, commit, image and chart digests, plus sanitized pass or fail results for each step. Use synthetic aliases to correlate session, Requester, Represented User, Reviewer, Authorization and provider mutation. Keep credentials, real subjects, request contents and private infrastructure out of reports. Repeat on a new cluster using public artifacts and anonymous pulls before calling the release verified. See [publication gates and failure handling](releases.md#publication-gates).

## Upgrade or recover an installation

- **Before an upgrade**, back up PostgreSQL, Policy and Gate configuration. Review migration notes, verify the new artifacts and update the image digest and package together. Migrations are forward-only. The pre-upgrade Job serializes database migration. Helm rollback cannot undo a schema change.
- **With SPIFFE enabled**, [stage the matching SPIRE registrations](upgrade-recovery.md#change-an-image-pinned-in-spire) whenever the image digest changes, including in transport-only mode.
- **Before migrations 14 and 15**, drain incompatible writers and follow [Runtime and identity adoption](runtime-registration.md#upgrade-existing-installations). Verify the active inventory and exact rendered Policy bytes. Never run adoption as a shortcut around a rejected change.
- **During ordinary operation**, the service polls mounted files. A rejected edit can leave the last valid Policy in force. Service readiness checks database access and a Policy in force. The compatibility Gate checks process health. The [protected Gate probe](workload-identity.md#interpret-health-and-readiness) depends on its route configuration. Check reload logs, applied revision and actual access before assuming a restriction took effect. Restart the relevant Deployment after updating service credentials or Gate configuration. Follow [emergency containment](runtime-registration.md#emergency-containment) for immediate revocation.
- **For an account replacement**, use the [single-operator recovery procedure](identity-recovery.md#replace-a-sign-in). A subject change under an existing handle could transfer access to another human. Policy alone cannot authorize it. Use a fresh handle and registration for a different human.

## Retention and audit

Final Approval Requests, previews, Decisions, Grants and Authorizations are eligible for pruning after 90 days. Unsettled Outcomes keep the affected requests. Audit events have a separate 400-day default and a 30-day minimum. Pruning leaves a checkpoint. Identity history and retired IDs serve continuing safety checks. **There is no erase-a-person tool.** Include external logs, exports and backups in your retention plan.

Keep the hourly chain-head anchors in protected external log storage. With the service database URL file available in a restricted operator environment, verify the retained chain and compare it to a saved service log with anchors.

```bash
export OA_DATABASE_URL_FILE="$PWD/service-url"
./open-approval audit verify
./open-approval audit verify --anchors /secure/service.jsonl
```

Expect exit 0 on success. Investigate exit 1, including the first broken link or missing anchors. The external comparison can detect removal of anchored tail events. A local chain check alone cannot establish that the newest events are still present.

### Monitor authorization evidence

In v0.4.0, **Activity** distinguishes **Allowed by Grant** from **Allowed by Policy**. A direct call creates no review request or approval notification. An unknown write still needs attention. Open the Outcome from the inbox or Activity and check the provider using the recorded Runtime, action, account, time and digest. Settlement records what happened without calling the provider again.

The service exposes these gauges on its metrics listener at `/metrics`. Each replica reads the same database. Use the maximum across healthy replicas for one deployment instead of summing copies. The five-minute counts use overlapping windows. Do not sum consecutive scrapes.

| Gauge | Meaning |
| --- | --- |
| `open_approval_authorizations_last_5m` | Committed Authorizations by `source`, either `policy` or `grant`. |
| `open_approval_refusals_last_5m` | Audited refusals by `stage`, one of `authorization`, `request` or `decision`. Pending reviews are excluded. |
| `open_approval_unsettled_writes` | Writes reported unknown or past their reporting deadline without a result, by `source`. Investigate before retrying. |
| `open_approval_audit_export_lag_events` | Retained events awaiting the optional stdout copy across all chains. Only present with stdout export enabled. Tenant admins see their own backlog in Activity. |
| `open_approval_evidence_scrape_success` | `1` when all enabled readings succeeded. Investigate `0` before interpreting missing data. |

Metric labels exclude Tenant, Runtime, Person, account, action and call inputs. Use the access-controlled [Agents page](runtime-registration.md#inspect-and-control-a-runtime) and Activity to investigate individual calls.

## Configuration reference

The [Helm values reference](../charts/open-approval/README.md#values) lists the chart's supported overrides. The following are process settings. Extra process variables are not arbitrary chart values. Use the `_FILE` suffix to read a secret from a file. Setting both fails. Durations use positive Go duration strings such as `10s` or `8h`.

| Setting | Default and use |
| --- | --- |
| `OA_DATABASE_URL`, `OA_MIGRATION_DATABASE_URL` | Service and owner connection secrets. See [database setup](#prepare-the-database). |
| `OA_AUTO_MIGRATE` | True for standalone service startup. The chart sets false. |
| `OA_POLICY_DISPATCH` | False by default. Set true to prepare the service for [explicit activation](upgrade-recovery.md#activate-policy-dispatch). Required on every service sharing an activated database. |
| `OA_PUBLIC_URL`, `OA_INSECURE_DEV` | Required inbox origin. Keep development HTTP disabled (default false). |
| `OA_OIDC_ISSUER`, `OA_OIDC_CLIENT_ID`, `OA_OIDC_CLIENT_SECRET` | Required issuer, client ID and secret. One issuer per deployment. |
| `OA_POLICY_DIR`, `OA_POLICY_RELOAD_INTERVAL` | `/etc/open-approval/policy`, `10s`. |
| `OA_INBOX_ADDR`, `OA_API_ADDR`, `OA_METRICS_ADDR` | `:8080`, `:8081`, `:9090`. Both processes serve `/healthz`, `/readyz` and `/metrics` on the metrics listener. |
| `OA_GATE_CONFIG`, `OA_GATE_ADDR` | `/etc/open-approval/gate.yaml`, `:8090` for `open-approval gate`. |
| `OA_MAX_PENDING_PER_RUNTIME`, `OA_CLAIM_WINDOW`, `OA_SWEEP_INTERVAL` | 20 pending, `5m` to report a write before its Outcome becomes unknown, `30s` between sweeps. |
| `OA_SESSION_IDLE_TIMEOUT`, `OA_SESSION_ABSOLUTE_TIMEOUT` | `8h` idle, `24h` absolute. Idle must not exceed absolute. |
| `OA_DISCORD_CLIENT_ID`, `OA_DISCORD_CLIENT_SECRET`, `OA_DISCORD_BOT_TOKEN` | Optional. Set all three together. The last two are secrets. Register `/linked-accounts/discord/callback` on the inbox origin. |
| `OA_DISCORD_REQUIRE_MFA` | True. Link from Linked Accounts after inbox login. Only rules permitting Channel Decisions allow review there. |
| `OA_LOG_LEVEL`, `OA_AUDIT_STDOUT` | `info` (also `debug`, `warn`, `error`), false for the extra audit copy. |
| `OA_AUDIT_ANCHOR_INTERVAL`, `OA_AUDIT_RETENTION`, `OA_RETENTION_INTERVAL` | `1h`, `400d` (whole days or duration), `24h`. |
