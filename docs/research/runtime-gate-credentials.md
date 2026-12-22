# [Can a Tool Gateway keep each Runtime’s MCP Gate credential separate?](https://github.com/homelab-0/open-approval/issues/67)

**Yes, for custom MCP tools.** Open Connector can limit a persistent runtime token to one service’s actions and one credential-bearing connection. The [registration defines the endpoint and header layout][definition]. The connection holds the Gate token. The agent backend must choose the right Open Connector token for each authenticated person.

This is a public source trace of [Open Connector][oc] and [Open Approval][oa]. It does not verify a running deployment.

## Two people request the same change

Suppose Ada and Bo each ask the same chat platform to create an issue with identical inputs. Following [ADR-0005][gate-adr], register the same Gate endpoint `/issues/mcp` twice with [distinct service IDs and display names][registration]. Use [Streamable HTTP][transport] and header authentication with `Authorization` and the prefix `"Bearer "`. Store each raw Gate token in its connection’s `values.Authorization` field. The table uses symbolic credentials and connection IDs.

| Authenticated person | Backend’s persistent token | Only allowed action | Only allowed connection ID | Gate token | Runtime in Policy |
| --- | --- | --- | --- | --- | --- |
| Ada | A | `issues_ada.create_issue` | C1 | G1 | `agent-ada` |
| Bo | B | `issues_bo.create_issue` | C2 | G2 | `agent-bo` |

1. **Backend to Tool Gateway.** The backend chooses A or B from trusted session state. It calls `execute_action` with the corresponding action ID and input. Set [`allowedActions`][actions] and [`allowedConnections`][connections] on each token to lists containing only the values in its row. Make each connection its service’s default or [pass the matching connection name][selection]. Omitting the name selects the default, which must itself be allowed.
2. **Tool Gateway to MCP Gate.** The [executor][executor] loads the selected connection’s credential, [builds a fresh bearer header][header] and [calls the tool][tool] with its original name and arguments. Both requests reach `/issues/mcp` as `tools/call` for `create_issue`. The [Gate matches the bearer token’s hash][lookup] to the Runtime. It sees G1 or G2 as the credential. Neither the chat identity nor A or B establishes identity at the Gate.
3. **MCP Gate to Open Approval.** Both [Invocations][inv] name connection `issues` and action `issues.create_issue`. The Gate uses [its Integration token][integration] and asserts the distinct Runtime as Requester. [Policy resolves the Represented User][policy] and determines eligible Reviewers under [ADR-0003][identity]. With review required and no covering Grant, the two calls produce separate [Approval Requests][pending]. Ada’s [Grant cannot cover Bo’s Runtime][grants]. [Inbox visibility][inbox] also extends to eligible Reviewers and Tenant admins. After [Authorization][dispatch], the Gate uses its own [server credential][server].

## What can break separation

- **Shared credentials.** [Upstream’s integration test][test] also demonstrates two connections under one service. It expects HTTP 403 and no tool call for the disallowed ID, then the second connection’s bearer for the allowed ID. A shared service can therefore work. Sharing the credential-bearing connection or mapping both tokens to one Runtime collapses the two Requesters. A backend that lets either person choose both keys loses the binding before the Gate.
- **Broad permissions.** [Omitted or empty connection lists][connections] allow every connection in scope. Bootstrap tokens and JWTs lack the stored connection restriction. A token that can access both actions and both connections can use either identity. Connection restrictions alone leave no-auth actions available.
- **Direct provider access.** Open Connector’s built-in [GitHub issue creation][builtin] posts directly to GitHub. Calling it through Open Connector’s MCP interface adds no Gate check. Deny equivalent privileged built-ins to every Runtime, leave [provider proxy][connections] and [trigger grants][proxy] empty, and give only the Gate network access and credentials for the protected server, as [ADR-0005][gate-adr] requires.
- **Deployment assumptions.** Verify that Open Connector accepts and can reach the Gate URL. [Endpoint validation][url] uses a [private-network policy][network] that defaults to public targets. Verify the authenticated chat-to-token mapping and both independent approval flows on the target installation.

[oc]: https://github.com/oomol-lab/open-connector/tree/2e781d654aeb719a969548868091a1243e469305
[oa]: https://github.com/homelab-0/open-approval/tree/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d
[definition]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/custom-mcp/definition.ts#L44-L54
[registration]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/custom-mcp/service.ts#L45-L56
[transport]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/server/api/custom-mcp-input.ts#L10-L32
[actions]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/core/action-policy.ts#L121-L152
[connections]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/docs/runtime-api.md#L18-L38
[selection]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/docs/runtime-api.md#L289-L303
[executor]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/custom-mcp/runtime.ts#L91-L102
[header]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/custom-mcp/runtime.ts#L15-L44
[tool]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/providers/mcp-tools.ts#L165-L174
[test]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/custom-mcp/integration.test.ts#L302-L340
[builtin]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/providers/github/runtime-issue.ts#L18-L32
[proxy]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/docs/runtime-api.md#L109-L120
[url]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/custom-mcp/registration.ts#L19-L41
[network]: https://github.com/oomol-lab/open-connector/blob/2e781d654aeb719a969548868091a1243e469305/src/core/request.ts#L382-L395
[identity]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/docs/adr/0003-identity-from-policy-not-idp-claims.md
[gate-adr]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/docs/adr/0005-integrate-through-our-own-mcp-gate.md
[lookup]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/gate/gate.go#L203-L248
[inv]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/gate/invocation.go#L35-L50
[integration]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/gate/service.go#L120-L130
[policy]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/approval/approval.go#L503-L531
[pending]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/approval/approval.go#L555-L569
[grants]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/approval/approval.go#L291-L304
[inbox]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/approval/inbox.go#L63-L66
[dispatch]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/gate/call.go#L88-L110
[server]: https://github.com/homelab-0/open-approval/blob/ca092f5064f11f7eb163d21bf2b70ad6b9ed435d/internal/gate/catalog.go#L58-L80
