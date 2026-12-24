# The Compose demo

The whole loop on a laptop: a scripted agent calls a fake CRM through the MCP Gate, and open-approval holds every call until a person approves it in the inbox.

```text
demo agent ──MCP──▶ MCP Gate ──MCP──▶ fake CRM
                        │
                        └──Integration API──▶ open-approval ◀── you, in the inbox (signed in through Dex)
```

A fresh demo generates matching Runtime registrations and Gate credentials. The seed preserves existing state. For older volumes, follow the [registration upgrade](../docs/runtime-registration.md#upgrade-existing-installations) before restarting the demo.

You need Docker Engine 26 or later with Compose v2, for volume subpaths. From the repo root:

```sh
docker compose -f demo/compose.yaml up --build
```

| What | Where |
| --- | --- |
| The inbox | <http://localhost:8080> |
| Dex, the sign-in | <http://localhost:5556/dex> |
| The fake CRM's contacts and change log | <http://localhost:8001> |

Sign in as `alice@example.com`, `bob@example.com` or `sam@example.com`. Every password is `demo`.

- Alice and Bob each have an assistant: `alice-assistant` and `bob-assistant`, the two Runtimes.
- Sam is the admin and the only member of the `reviewers` group.
- The fake CRM has two tools: `contacts.list` (a read) and `contacts.update` (a write).

The Tenant Policy (`policy.yaml.tmpl`) lets an assistant's own Person, or a reviewer, approve its calls. It also sets the floor `fakecrm.contacts.update: write`, so an update stays a write whatever the server says about it.

Postgres, the Integration API, the MCP Gate and the fake CRM's MCP endpoint aren't published. The gate is the only service that can reach the CRM, and the only holder of its credential.

## The demo agent

The agent makes one tool call as a Runtime and prints the tool result exactly as a model would receive it:

```sh
docker compose -f demo/compose.yaml run --rm agent RUNTIME TOOL ['JSON-ARGUMENTS']
```

The gate holds each call for up to 20 seconds while it waits for a decision. If you approve within that time, the same call goes through. Otherwise the agent is told to tell its user and to retry later.

## Scene 1: Alice's read, approved as a 1-hour lease

```sh
docker compose -f demo/compose.yaml run --rm agent alice-assistant contacts.list
```

1. While the call waits, open <http://localhost:8080> and sign in as Alice.
2. Open the request for `fakecrm.contacts.list`.
3. Choose **A time-boxed lease** for 1 hour, and approve it.

The waiting call returns the contacts. If it ran out of time first, it printed a link to the request instead; run it again. Further reads go straight through for the next hour.

## Scene 2: Alice's update, approved just this once

```sh
docker compose -f demo/compose.yaml run --rm agent alice-assistant contacts.update '{"id":"c-1","email":"dana.whitfield@example.com"}'
```

1. As Alice, approve the request with **Just this call**.
2. The update runs, and <http://localhost:8001> shows it in the change log.
3. Run the identical command again. The Grant was for just one call, and it has been used, so open-approval asks again and the change log stays as it was.

## Scene 3: Bob's assistant asks for the same update, and Bob denies it

Scene 2 left Alice's repeated update waiting. Once that call has stopped waiting and printed its link, approve the request as Alice, but don't run her assistant again yet. If you approve while the call is still waiting, the call goes through and spends the Grant. Alice's Runtime now holds an unspent Grant for exactly this call.

```sh
docker compose -f demo/compose.yaml run --rm agent bob-assistant contacts.update '{"id":"c-1","email":"dana.whitfield@example.com"}'
```

Alice's Grant is for her Runtime only. Bob's identical call neither uses it nor joins her request, so a new request opens for Bob.

1. Sign out, or use a private window, and sign in as Bob.
2. Deny the request.
3. Run Bob's command again. The agent reads that a reviewer denied the call.
4. Run Alice's command from scene 2 again. Bob's denial doesn't touch Alice's Grant, so her call goes through.

Sign in as Sam to see every request. As the admin, Sam also sees the Policy and the activity of every Runtime.

## Point a real MCP client at the gate

The gate isn't published by default. To publish it on <http://localhost:8090>, add the override file:

```sh
docker compose -f demo/compose.yaml -f demo/compose.mcp-client.yaml up --build
```

Each Runtime's gate token is in the demo's state volume:

```sh
docker run --rm -v open-approval-demo_state:/state:ro busybox cat /state/agent/alice-assistant.token
```

Then add the gated server to any MCP client that speaks Streamable HTTP, sending the token as a Bearer token. For example:

```json
{
  "mcpServers": {
    "fakecrm": {
      "type": "http",
      "url": "http://localhost:8090/fakecrm/mcp",
      "headers": { "Authorization": "Bearer <alice-assistant's gate token>" }
    }
  }
}
```

A Tool Gateway, such as Open Connector, connects in the same way. Register `http://<gate>:8090/fakecrm/mcp` as an MCP server with the Runtime's gate token. The gateway then needs no changes and no credential for the CRM; the gate holds that. [ADR-0005](../docs/adr/0005-integrate-through-our-own-mcp-gate.md) explains where the gate sits.

## Discord

Discord is off unless you provide its keys. To switch it on, put all three keys in `demo/.env`, which git ignores:

```sh
OA_DISCORD_CLIENT_ID=...
OA_DISCORD_CLIENT_SECRET=...
OA_DISCORD_BOT_TOKEN=...
```

In the Discord application, add the redirect `http://localhost:8080/linked-accounts/discord/callback`. A restart keeps a container's old environment, so recreate open-approval with the keys:

```sh
docker compose -f demo/compose.yaml up -d
```

Then link your account from the inbox.

## A published release

By default the demo builds open-approval from your checkout. Setting `OA_VERSION` runs that published image instead. If there is no such version, the demo stops with an error rather than building the checkout:

```sh
OA_VERSION=X.Y.Z docker compose -f demo/compose.yaml up --build
```

The demo's own tools (the seed, the fake CRM and the agent) always build from the checkout.

The fake CRM keeps its contacts and change log in memory, so restarting it starts them afresh.

## Start again

```sh
docker compose -f demo/compose.yaml down -v
```

This removes the database and the seeded tokens. The next `up` seeds new ones.
