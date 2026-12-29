# Prove a dedicated Runtime on Kubernetes

Run this from a clean checkout on a disposable Linux host with Docker and Buildx, Go from `go.mod`, Helm, kubectl, Python 3, OpenSSL, curl and sha256sum. Allow outbound access for image pulls, the pinned SPIRE chart and Go dependencies. You need no existing cluster, issuer, registry login or provider account.

```sh
go install sigs.k8s.io/kind@v0.32.0
export PATH="$(go env GOPATH)/bin:$PATH"
scripts/build-local.sh
OA_DEDICATED_REPORT="$PWD/dist/dedicated.txt" e2e/kubernetes/verify local dedicated
```

The [verifier](../e2e/kubernetes/verify) starts a fresh single-node kind cluster with a private kubeconfig for each of SPIRE 1.16.1 and 1.17.0. It installs the local chart package and imports the local image by digest. It deletes that cluster and its temporary files on exit. Never run the fixture helpers against an existing installation. The outage check stops the fixture's SPIRE server.

Require two `--- PASS: TestDedicated` results. The combined report must contain both `PASS dedicated SPIRE 1.16.1 requests=1 consumed=1 calls=1` and `PASS dedicated SPIRE 1.17.0 requests=1 consumed=1 calls=1`. To diagnose a single version, append `1.16.1` or `1.17.0` to `verify local dedicated`. Require a successful exit for the current run. The optional report contains synthetic case names and counts only. Keep kubeconfigs, credentials, workload evidence, request bodies and session data out of reports.

## What is verified

1. **Issuance.** The fixture checks the SHA-256 of the [hardened SPIRE chart 0.31.2](https://github.com/spiffe/helm-charts-hardened/releases/tag/spire-0.31.2). The [base values](../e2e/kubernetes/dedicated/spire.yaml) pin SPIRE 1.16.1 and the SPIFFE CSI driver by digest. The [1.17.0 overlay](../e2e/kubernetes/dedicated/spire-1.17.0.yaml) replaces both SPIRE images. The test checks the running server and attested agent versions. The server attests the agent using the cluster's [projected ServiceAccount token](https://github.com/spiffe/spire/blob/v1.16.1/doc/plugin_server_nodeattestor_k8s_psat.md). Registrations name the exact attested node in cluster `dedicated`. They require [Kubernetes selectors](https://github.com/spiffe/spire/blob/v1.16.1/doc/plugin_agent_workloadattestor_k8s.md) for namespace, ServiceAccount, requesting container and immutable image. The Runtime also requires its pod UID. The wrong image is denied before the correct registration is issued. A second pod with identical labels, account and image cannot reuse the entry.
2. **Transport and isolation.** The [native Runtime](../e2e/kubernetes/dedicated/client/main.go) calls the Workload API through the CSI socket. It authenticates the exact protected Gate, which authenticates the service separately. The test starts with a reachable synthetic CRM. From every caller pod it checks that the chart blocks direct Service and pod IP access and the inbox, metrics and both Integration listeners. A separate caller egress policy limits traffic to DNS and the protected Gate. It blocks a previously reachable compatibility Gate. That Gate has no protected provider credential.
3. **Consent and review.** Sam proposes one personal assignment and Alice accepts through separate Dex inbox sessions. While the Gate has no ready endpoint, the test uses its pod IP with the same TLS identity checks. It requires authenticated health and an explicit refusal before consent. Alice's Runtime can then request `fakecrm.contacts.read`. Sam checks the Runtime, represented user, action and unverified account label and approves exactly once.
4. **Refusals.** The [scenario](../e2e/kubernetes/dedicated_test.go) tests a wrong valid identity, an unregistered pod with and without a disposable v1 credential, registration reuse, mixed authentication, a fallback route and an unconfigured built-in tool. It repeats them before admission, while pending and with a spendable Grant. TLS must explicitly reject the peer or the Gate must return the expected refusal without disclosing a request or result. A generic error fails the test.
5. **Rotation and outage.** During review, one HTTP pool repeatedly checks the authenticated health endpoint. It must reuse a connection, receive two retirement signals and present at least two successively renewed client certificates without a refused health check. The report records `pooled-two-renewals`. The same pending request must survive. A previously authenticated TLS connection must return HTTP 403 after its original client certificate expires. The test repeats this with the server scaled to zero. The intended caller can still check approval while cached evidence is valid. The Gate loses workload readiness on expiry. The server returns with its original volume, the caller obtains fresh evidence and only the original exact Grant can be spent.
6. **Execution and revocation.** The verifier correlates committed records with assignment, consent, request, Decision, Grant and Authorization events. It counts every `tools/call` at the provider, including failed attempts. Duplicate delivery returns no result. Alice revokes consent, the Gate withdraws readiness and a fresh call is refused.

| Change per step | Requests | Grants consumed | Provider calls |
| --- | ---: | ---: | ---: |
| First eligible request | 1 | 0 | 0 |
| Consent, waiting, approval, rotation or recovery | 0 | 0 | 0 |
| Authorized read | 0 | 1 | 1 |
| Each refusal, duplicate or revocation | 0 | 0 | 0 |

The proof trusts the disposable cluster's operator, node, SPIRE administrators and workload configuration. The synthetic caller pods have no mounted Kubernetes bearer token. A replacement Runtime pod needs a new registration. The test does not establish who can modify workloads or SPIRE registrations in another cluster.

Use the [release verifier](releases.md#kubernetes-verifier-interface) for candidate and published artifacts. Local builds are unsigned. This dedicated proof covers one native workload and a Standing Delegation. Once this passes, run the [shared gateway proof](shared-gateway.md#run-the-proof) in a fresh cluster. Both are required by the [release criteria](https://github.com/homelab-0/open-approval/issues/88#issuecomment-8170123948).
