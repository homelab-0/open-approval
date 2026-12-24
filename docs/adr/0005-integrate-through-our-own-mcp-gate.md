# Integrate through open-approval's own MCP Gate, never by patching or bundling another project

Status: accepted. The MCP Gate is `open-approval gate` (#57); the Open Connector patch series and adapter it replaced are removed.

open-approval reaches agents' tools through its own MCP Gate: a subcommand of the open-approval binary that sits in front of each privileged MCP server. It speaks MCP to whatever calls the server, such as a Tool Gateway like Open Connector, an agent harness or an MCP client. It lets a `tools/call` through only once an Authorization covers it, and it reports the Outcome. open-approval never patches, embeds, repackages or republishes another project, so nothing about the Gate depends on a Tool Gateway's internals or its release cycle. The Tool Gateway stays exactly as its authors ship it.

Each Runtime reaches the Gate with its own gate token, so Grants stay bound to one Runtime even when a Tool Gateway is in between. A Tool Gateway in front registers the gated server once per Runtime, each registration with that Runtime's token, and gives each of its agent keys only its own registration. The Gate holds the server's credential itself. It enforces approval only for a server that the Gate alone can reach, so the operator must place each server where only the Gate can reach it.

[ADR-0007](0007-runtime-registration.md) extends this contract for v0.1.0. The Gate sends a non-secret credential ID alongside the Runtime ID so the service can refuse a retired credential even when a Gate still has its old configuration. The Gate keeps the bearer token private. This check relies on the Gate to identify the credential correctly and the chat backend to select the right connection.

A Tool Gateway's built-in provider actions, which it dispatches itself rather than through an MCP server, never pass the Gate, and open-approval doesn't gate them. For each privileged built-in action, the operator either denies it to every Runtime in the Tool Gateway's own policy, or serves that provider through an MCP server behind the Gate instead. One or the other is required.

What this costs, compared with a hook inside the Tool Gateway:

- **The account.** The Gate can't see which provider account a Tool Gateway's connection resolves to. The operator names the account behind each server's credential, and the Invocation reports it unverified. Changing the name invalidates Grants.
- **The Permission.** It comes from the Gate's configuration, or else from the server's tool annotations, never from the Tool Gateway's own action metadata. Policy floors still decide the effective Permission.
- **Dispatch.** The Gate knows a call wasn't dispatched only when it never reached the server. Every other failure is an `unknown` Outcome that someone has to settle.
- **Bypass.** Bypass protection moves from code into deployment, which means network reachability and custody of the server's credential.

## Considered Options

- **A patched Tool Gateway with the approval hook and an adapter, shipped as our own image of it**: this was specified and partly built, then retired. It puts someone else's code, release cycle and licence inside this product. It needs a drift check against every upstream release. It also only ever serves the one gateway it patches.
- **One approval per MCP connection, with a receipt the agent carries**: there is no per-Runtime token, so any agent that uses the connection shares the approval. That breaks the Runtime isolation of ADR-0003.
- **A gate per Tool Gateway, written in that gateway's language**: a second language and toolchain in the product, for every gateway. One MCP Gate serves any MCP client.
