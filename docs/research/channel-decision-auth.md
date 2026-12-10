# Channel decision authentication and account linking (Discord, Telegram)

Research for [#4](https://github.com/homelab-0/open-approval/issues/4). Terms (**Channel**, **Linked Account**, **Person**, **Reviewer**, **Decision**, **Approval Request**, **Scope**) follow `GLOSSARY.md`. Sources were read in December 2026. Discord's developer docs now live at `docs.discord.com`; the old `discord.com/developers/docs/...` URLs redirect there.

## Answer

- **How a button press is authenticated.**
  - **Discord**, HTTP mode: every interaction POST carries an Ed25519 signature over the timestamp plus the raw body. The service verifies it with the application's public key and answers `401` if it fails. Discord's signing key never leaves Discord, so a leaked bot token cannot forge a press.
  - **Discord**, Gateway mode: interactions arrive over the bot's own WebSocket session, which it opened with the bot token.
  - **Telegram**, webhook mode: Telegram sends a static shared secret, the `secret_token`, in a header. Nothing signs the body or a timestamp.
  - **Telegram**, polling mode (`getUpdates`): the bot fetches updates itself with its token.
- **Who pressed.** Every press carries the presser's platform-assigned numeric ID:
  - Discord: `member.user.id` in a server, or `user.id` in a DM. It is a snowflake string.
  - Telegram: `callback_query.from.id`, an integer of up to 52 bits.

  That ID is the only thing to bind. Usernames are not unique or are optional, and they can change.
- **The button's data proves nothing.** A Discord button's `custom_id` and Telegram's `callback_data` are just echoed back. Telegram says outright that `data` may not match any button on the message. Treat either as an opaque lookup handle.
- **Who may decide.** Authorize every press server-side: presser ID → Linked Account → Person → is this Person an eligible Reviewer for this still-pending Approval Request? Then record the Decision with its Channel provenance. Where the message was sent, or forwarded to, doesn't matter.
- **Recommended linking flow.** Start from the Person's authenticated OIDC web session.
  - **Discord:** run a Discord OAuth2 authorization-code flow with the `identify` scope, PKCE and `state`, then read `/users/@me`. The platform itself proves the user ID, and there is no code to leak. This is the browser-sign-in linking pattern that PagerDuty and GitHub use for Slack.
  - **Telegram:** use a single-use, short-lived deep link (`t.me/<bot>?start=<token>`), handled only in a private chat, then confirm in the web session ("link Telegram user X?"). Telegram's new OIDC login is an alternative. Avoid the legacy Login Widget and `LoginUrl` buttons, because their HMAC is keyed by the bot token.
- **Main risks and mitigations.**
  - **Replay:** Discord documents no freshness window, so enforce one, and deduplicate on the interaction or update ID.
  - **Telegram's secret:** it is static, so rely on TLS, deduplication and an optional IP allowlist, or use polling.
  - **Group chats and forwarding:** solved by authorizing the presser, not the message. Still prefer DMs.
  - **Chat-account takeover:** limit chat decisions per Scope. High-risk Scopes get a link to the authenticated request page instead of a button.
  - **Bot-token leak:** on Discord, it can redirect the endpoint but not forge a press. On Telegram, it can redirect updates and forge legacy-login hashes. Reset the token and watch the endpoint configuration.
  - **Discord's 3-second deadline:** verify, deduplicate, then answer with a deferred update (type 6) and edit the message later. You have 15 minutes.

## 1. How a press reaches the service and how it is authenticated

### Discord

**Two transports, mutually exclusive.** Discord says apps "receive interactions in two mutually-exclusive ways." Interactions come over the Gateway by default, or the app opts in to HTTP by setting an **Interactions Endpoint URL**. ([Interactions overview](https://docs.discord.com/developers/interactions/overview))

**HTTP mode: Ed25519 request signing.**
- **Headers.** Each interaction carries `X-Signature-Ed25519` and `X-Signature-Timestamp`. The app "must validate the request each time you receive an interaction." If validation fails, it "should respond with a `401` error code." ([Interactions overview](https://docs.discord.com/developers/interactions/overview))
- **What is signed.** The prose doesn't say. Discord's code samples verify the signature over `timestamp + body`, the raw request body. ([Interactions overview](https://docs.discord.com/developers/interactions/overview))
- **Which key.** The verifying key is the application object's `verify_key`, "Hex encoded key for verification in interactions." ([Application resource](https://docs.discord.com/developers/resources/application))
- **Endpoint validation.** Before Discord accepts the URL, the endpoint must answer a `PING` (`type: 1`) with a `PONG`. ([Interactions overview](https://docs.discord.com/developers/interactions/overview))
- **Ongoing checks.** Discord will "perform automated, routine security checks against your endpoint, including purposefully sending you invalid signatures." If the endpoint fails, Discord removes the URL. ([Interactions overview](https://docs.discord.com/developers/interactions/overview)) The service therefore can't accept unsigned requests, even by accident.
- **No documented freshness window.** Discord's docs don't define a maximum age for `X-Signature-Timestamp` and don't mention replay. ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding)) For comparison, Slack's equivalent scheme signs the timestamp, and its docs tell apps to reject requests whose timestamp differs from local time by more than five minutes, to guard against replay. ([Slack: verifying requests](https://docs.slack.dev/authentication/verifying-requests-from-slack))

**Gateway mode.** The bot opens a `wss://` connection and sends `Identify` with its bot token. ([Gateway](https://docs.discord.com/developers/events/gateway)) No inbound endpoint is exposed. Even so, responses to Gateway-delivered interactions go over HTTP, not over the Gateway. ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding))

**Responding, and the 3-second deadline.**
- **Deadline.** The app "must send an initial response within 3 seconds." The interaction token is then "valid for 15 minutes" for follow-ups and edits. ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding))
- **How to respond.** The app either answers the POST inline with `200` and a response body, or calls the callback endpoint and answers the POST with `202`. ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding))
- **Response types for components** ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding)):
  - `DEFERRED_UPDATE_MESSAGE` (6): acknowledge now and edit later, with no loading state.
  - `UPDATE_MESSAGE` (7): edit the message now.
  - `EPHEMERAL` flag (`1 << 6`): send a reply that only the presser sees.

**Buttons.**
- **`custom_id`.** A button's `custom_id` is developer-defined, 1–100 characters, and "returned in the interaction payload sent when a user interacts with the component." ([Components reference](https://docs.discord.com/developers/components/reference))
- **Link buttons.** "Link buttons do not send an interaction to your app when clicked." ([Components reference](https://docs.discord.com/developers/components/reference)) This makes them the right control for "open the authenticated request page."

### Telegram

**Two transports, mutually exclusive.** These are `getUpdates` (polling) and webhooks. Telegram keeps undelivered updates for up to 24 hours. ([Bot API: Getting updates](https://core.telegram.org/bots/api#getting-updates))
- **Polling.** The bot calls `https://api.telegram.org/bot<token>/METHOD_NAME` over HTTPS, authenticated by the token in the URL. ([Bot API: Making requests](https://core.telegram.org/bots/api#making-requests))
- **Webhooks: a shared secret, not a signature.** `setWebhook` accepts a `secret_token` of 1–256 characters. Telegram then sends it in an `X-Telegram-Bot-Api-Secret-Token` header "in every webhook request." The header "is useful to ensure that the request comes from a webhook set by you." ([Bot API: setWebhook](https://core.telegram.org/bots/api#setwebhook)) It is a static bearer value. Nothing ties it to the body or to a time.
- **Webhook network requirements.** Telegram posts from `149.154.160.0/20` and `91.108.4.0/22`, to ports 443, 80, 88 or 8443, and warns that "Our IP-range might change in the future." ([Marvin's Marvellous Guide to All Things Webhook](https://core.telegram.org/bots/webhooks))
- **Retries.** If a webhook doesn't answer with a 2XX status, Telegram retries "and give[s] up after a reasonable number of attempts." ([Bot API: setWebhook](https://core.telegram.org/bots/api#setwebhook))
- **Deduplication.** `update_id` increases sequentially and "allows you to ignore repeated updates." ([Bot API: Update](https://core.telegram.org/bots/api#update))

**Callback buttons.**
- **What a press contains.** Pressing an inline-keyboard callback button produces a `CallbackQuery`: a unique `id`, `from` (the presser), the originating `message`, `chat_instance` and `data`. ([Bot API: CallbackQuery](https://core.telegram.org/bots/api#callbackquery))
- **Size limit.** `callback_data` is 1–64 bytes. ([Bot API: InlineKeyboardButton](https://core.telegram.org/bots/api#inlinekeyboardbutton))
- **`data` is untrusted.** Telegram warns: "Be aware that the message that originated the query can contain no callback buttons with this data." In other words, `data` is client-supplied. ([Bot API: CallbackQuery](https://core.telegram.org/bots/api#callbackquery))
- **Answering.** Clients show a progress bar until the bot calls `answerCallbackQuery`, so the bot must always call it. ([Bot API: CallbackQuery](https://core.telegram.org/bots/api#callbackquery)) The answer appears as a notification or an alert. ([Bot API: answerCallbackQuery](https://core.telegram.org/bots/api#answercallbackquery)) The Bot API page states no hard deadline for answering.

## 2. Stable user identifiers

| | Field on a press | Type | Stability notes |
|---|---|---|---|
| Discord | `member.user.id` (server); `user.id` (DM) | Snowflake, as a string | Snowflakes are "guaranteed to be unique across all of Discord" and are "always returned as strings in the HTTP API" because they are up to 64 bits. ([API reference](https://docs.discord.com/developers/reference)) `member` is sent in a server and `user` in a DM. ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding)) `username` is "not unique across the platform." ([User resource](https://docs.discord.com/developers/resources/user)) |
| Telegram | `callback_query.from.id` | Integer, up to 52 significant bits | "Unique identifier for this user or bot". The docs say a 64-bit integer stores it safely. `username` is optional. ([Bot API: User](https://core.telegram.org/bots/api#user)) |

**What to store.** Key a Linked Account on `(channel, platform_user_id)`. Store Discord IDs as strings or `bigint`, and Telegram IDs as `bigint`. Treat names as display-only.

**Telegram's OIDC token.** Telegram's new OIDC login returns both `sub` and an `id` claim (the "user ID" from the `profile` scope). In Telegram's example the two values differ, so bind on `id`, which is the value a `CallbackQuery` carries. Confirm in an integration test that `id` equals `from.id`. ([Log In With Telegram: OpenID Connect](https://core.telegram.org/widgets/login#openid-connect))

## 3. Recommended linking flow

**The principle.** A Linked Account binds one platform user ID to one Person. Both halves must be proven in the same flow, and the binding must be confirmed inside the Person's authenticated OIDC session. That session should use the existing PKCE, CSRF and server-side-session setup, and should be recent: request `max_age` and check `auth_time`, per [OIDC Core §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).

### Discord (MVP): OAuth2 from the web session

1. The signed-in Person clicks **Link Discord** in the inbox.
2. The service redirects to `https://discord.com/oauth2/authorize` with `response_type=code`, `scope=identify`, an S256 PKCE challenge, and a `state` bound to the server session. Discord supports PKCE and "highly recommend[s]" `state` for CSRF protection. ([Discord OAuth2](https://docs.discord.com/developers/topics/oauth2)) This matches [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), which the requirements brief already cites.
3. The service exchanges the code at `https://discord.com/api/oauth2/token`. It then calls `GET /users/@me` with the bearer token. The `identify` scope returns the user object without email. ([Discord OAuth2](https://docs.discord.com/developers/topics/oauth2); [User resource](https://docs.discord.com/developers/resources/user))
4. The service binds `id` to the Person. It rejects the link if that ID is already linked to a different Person. Then it discards the OAuth token, since only the ID is needed.
5. Optional policy check: `mfa_enabled` comes back with `identify` ([User resource](https://docs.discord.com/developers/resources/user)), so an admin could require two-factor authentication on accounts that may decide.

This needs no codes, so nothing can be phished or leaked. Discord itself vouches for the ID, and the flow starts from the authenticated Person, so it cannot be used to graft an attacker's Discord account onto a victim's Person.

**Fallback, a code typed in Discord.** The web session shows a short-lived, single-use code, and the user runs `/link <code>` in a DM with the bot. If the code leaks, whoever submits it first binds *their* Discord ID to the victim's Person. RFC 8628's "Remote Phishing" and "Session Spying" sections describe exactly this pattern. They recommend telling the user what they are authorizing, displaying information about the other party, and keeping codes short-lived. ([RFC 8628 §5.4–5.5](https://www.rfc-editor.org/rfc/rfc8628#section-5.4)) If this fallback is used, add a confirmation step in the web session: "Link Discord user `<global_name>` (`<id>`)? Confirm."

### Telegram (later): a deep link plus web confirmation

1. The signed-in Person clicks **Link Telegram**. The service creates a random token: 128 bits, base64url-encoded, which comes to 22 characters. It is single-use, expires in minutes, and is bound to the Person and the session. The service then shows `https://t.me/<bot>?start=<token>`. Telegram names this exact use, "an authentication token to connect the user's Telegram account to their account on another platform." Parameters may use `A-Z a-z 0-9 _ -`, up to 64 characters, and base64url is recommended. ([Bot features: Deep linking](https://core.telegram.org/bots/features#deep-linking))
2. Opening the link sends `/start <token>` from the user to the bot. The service accepts it only when `chat.type` is `private`. It ignores `startgroup`, which arrives as `/start@bot <param>` from a group. ([Bot features: Deep linking](https://core.telegram.org/bots/features#deep-linking)) The service consumes the token atomically and records `from.id` as a *pending* link.
3. The web session shows "Link Telegram user `<first_name>` `@<username>` (`<id>`)? Confirm." Only after confirmation does the Linked Account become active. This closes the gap where a leaked or shoulder-surfed link binds the wrong Telegram account ([RFC 8628 §5.4–5.5](https://www.rfc-editor.org/rfc/rfc8628#section-5.4)).

**Alternative, Telegram Login over OIDC.** It is a standard authorization-code flow with PKCE. Discovery is at `https://oauth.telegram.org/.well-known/openid-configuration`, and ID tokens are signed with RS256 by default and verified via JWKS. The client must check `iss`, `aud` and `exp`. Allowed URLs are registered with @BotFather. ([Log In With Telegram](https://core.telegram.org/widgets/login#openid-connect)) It is structurally the same as the Discord OAuth flow, and probably the cleanest option once Telegram is built.

**Avoid the legacy Login Widget and `LoginUrl` buttons for linking.** Their `hash` is HMAC-SHA-256 keyed by `SHA256(<bot_token>)` ([Legacy Login Widget: checking authorization](https://core.telegram.org/widgets/login-legacy#checking-authorization)). `LoginUrl` reuses the same scheme ([Bot API: LoginUrl](https://core.telegram.org/bots/api#loginurl)). Anyone holding the bot token can therefore forge a login for any Telegram ID.

### Prior art

- **PagerDuty for Slack.** "Users must link their PagerDuty and Slack user accounts to perform PagerDuty actions in Slack." Linking opens "a browser window" with a sign-in prompt. `/pd unlink` removes the link. ([PagerDuty Slack user guide](https://docs.pagerduty.com/integrations/slack-integration-guide/slack-user-guide))
- **GitHub for Slack.** "Connect your GitHub account" runs through a browser authorization (`/github signin`, `/github signout`). This "enables GitHub to map your Slack identity to your GitHub identity." ([Use GitHub in Slack](https://docs.github.com/en/integrations/how-tos/slack/use-github-in-slack))
- **Teleport's Discord Access Request plugin.** It deliberately does *not* decide in chat. It posts a notification with a link, and reviewers approve or deny in the Teleport Web UI or CLI, authorized by their Teleport roles. Recipients are configured by Discord channel or DM ID per Teleport role. ([Teleport: Run the Discord Access Request Plugin](https://goteleport.com/docs/identity-governance/access-requests/plugins/discord/))

open-approval's MVP goes further than Teleport, because Linked Accounts may decide in chat. Teleport's notify-plus-link model is therefore the natural fallback for Scopes that policy marks as too sensitive to decide in chat.

## 4. Handling a press: a sketch for the Channel interface

1. **Authenticate the transport.**
   - Discord: verify Ed25519 over the raw body, otherwise `401`. Reject timestamps outside a small window. The five-minute figure is borrowed from Slack's guidance; Discord specifies none.
   - Telegram: compare `X-Telegram-Bot-Api-Secret-Token` in constant time, or use polling.
2. **Deduplicate.** Use the Discord interaction `id`, or the Telegram `update_id` and `callback_query.id`. A repeat returns the earlier outcome. This makes the requirement that retries are idempotent hold at the Channel edge too.
3. **Resolve the handle.** `custom_id` or `callback_data` is an opaque random handle of about 22 characters, which fits both 100 characters and 64 bytes. The handle maps server-side to the Approval Request, the announcement, the proposed decision (approve or deny), and the invocation digest or policy version that was displayed. If the request changed after the message went out, the press is refused, consistent with "Any change … needs a fresh approval." Never parse authority out of the handle.
4. **Authorize the presser.** Map the platform user ID to an active Linked Account, then to a Person. That Person must be an eligible Reviewer for this request under the *current* policy, with self-approval rules applied. The request must still be pending, and the Scope must allow Channel decisions. An unknown or unlinked presser is denied and told so privately:
   - Discord: an `EPHEMERAL` reply.
   - Telegram: `answerCallbackQuery` with alert text.
5. **Record the Decision** with its provenance: the Channel, the platform user ID, the interaction or update ID, the server or chat ID, and the Linked Account ID. Without that, the audit record cannot show *how* the Person decided.
6. **Acknowledge within the deadline.**
   - Discord: if steps 1–5 can't reliably finish in under 3 seconds, return `DEFERRED_UPDATE_MESSAGE` (6) right after step 2. Finish asynchronously, then edit the original message or send an ephemeral follow-up within 15 minutes. The acknowledgement must never claim the Decision was recorded. ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding))
   - Telegram: always call `answerCallbackQuery`. ([Bot API: CallbackQuery](https://core.telegram.org/bots/api#callbackquery))

## 5. Risks and mitigations

| Risk | What the platforms give you | Mitigation |
|---|---|---|
| **Replay of a captured request** | Discord signs the timestamp but sets no freshness window ([overview](https://docs.discord.com/developers/interactions/overview)). Telegram's `secret_token` is static and unsigned ([setWebhook](https://core.telegram.org/bots/api#setwebhook)), and retries are normal ([setWebhook](https://core.telegram.org/bots/api#setwebhook)). | TLS only. Use a timestamp window on Discord, as [Slack](https://docs.slack.dev/authentication/verifying-requests-from-slack) recommends. Deduplicate on the interaction or update ID. Decisions are immutable and idempotent, so a replay cannot flip an outcome. On Telegram, optionally allowlist Telegram's IP ranges ([webhook guide](https://core.telegram.org/bots/webhooks)) or use `getUpdates` polling, so there is no inbound endpoint. |
| **Forged button data** | `custom_id` and `callback_data` are echoed values, and Telegram warns `data` may not match the message ([CallbackQuery](https://core.telegram.org/bots/api#callbackquery)). | Use opaque handles resolved server-side, with all authority checks done server-side (§4). |
| **Forwarded or shared messages** | Discord forwards include `components` in the immutable `message_snapshots` ([Message resource](https://docs.discord.com/developers/resources/message)); the docs don't say whether those buttons stay clickable. Telegram's `LoginUrl.forward_text` implies inline keyboards can survive forwarding ([LoginUrl](https://core.telegram.org/bots/api#loginurl)), and `protect_content` "Protects the contents of the sent message from forwarding and saving" ([sendMessage](https://core.telegram.org/bots/api#sendmessage)). | Authorize the *presser*, not the message's location, so a press on a forwarded copy is judged like any other. Use `protect_content` on Telegram. Keep sensitive fields out of the preview, as the brief requires. |
| **Group chats** | Anyone who can see the message can press. The press identifies them: `member.user.id` on Discord, `from.id` on Telegram ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding); [CallbackQuery](https://core.telegram.org/bots/api#callbackquery)). | Prefer a DM to each eligible Reviewer. In shared channels, give non-eligible pressers a private refusal. Accept link commands only in private chats (§3). |
| **Chat-account takeover** (stolen Discord or Telegram session) | The platform's ID is the only proof. Discord exposes `mfa_enabled` at link time ([User resource](https://docs.discord.com/developers/resources/user)). | Make Channel decisions a per-Scope policy flag. For high-risk Scopes, send a Link button to the authenticated request page, which sends no interaction ([Components reference](https://docs.discord.com/developers/components/reference)). This is the Teleport model ([Teleport](https://goteleport.com/docs/identity-governance/access-requests/plugins/discord/)). Notify the Person in the web inbox of every link and every Channel Decision. Allow unlinking from the web, and optionally from chat, as PagerDuty's `/pd unlink` does ([PagerDuty](https://docs.pagerduty.com/integrations/slack-integration-guide/slack-user-guide)). Optionally require MFA, or re-verify links periodically. |
| **Linking-code theft or phishing** | Not addressed by either platform. | Prefer platform-proven linking (Discord OAuth2, Telegram OIDC). Otherwise use single-use, short-TTL, high-entropy tokens plus a confirmation in the OIDC session showing the platform identity ([RFC 8628 §5.4–5.5](https://www.rfc-editor.org/rfc/rfc8628#section-5.4)). Allow one Linked Account per Channel per Person. Reject IDs that are already bound. |
| **Bot token leak: Discord** | Inbound interactions are signed by Discord, and the app holds only the public `verify_key` ([Application resource](https://docs.discord.com/developers/resources/application)), so a bot token cannot forge a press. A bot token *can* call `PATCH /applications/@me`, including `interactions_endpoint_url` ([Application resource](https://docs.discord.com/developers/resources/application)). It can also message users as the bot. | Keep the token in the secret store and reset it in the developer portal on suspicion. Periodically check that `interactions_endpoint_url` is unchanged. Prefer OAuth linking, so a hijacked bot has no codes to phish. |
| **Bot token leak: Telegram** | The token authenticates every Bot API call ([Making requests](https://core.telegram.org/bots/api#making-requests)). It lets an attacker re-point or delete the webhook (`setWebhook`, inspectable via [getWebhookInfo](https://core.telegram.org/bots/api#getwebhookinfo)), poll updates, send messages as the bot, and forge legacy Login Widget or `LoginUrl` hashes ([legacy widget](https://core.telegram.org/widgets/login-legacy#checking-authorization)). Without the separate `secret_token`, though, it cannot inject updates into the service's webhook. | Revoke with @BotFather `/token` ([Bot features](https://core.telegram.org/bots/features#generating-an-authentication-token)). Keep `secret_token` distinct from the bot token, and rotate it. Monitor `getWebhookInfo`. Never use bot-token-keyed login for linking. |
| **Discord's 3 s acknowledgement deadline** | An initial response is required within 3 s, and the token then lasts 15 min ([Receiving and responding](https://docs.discord.com/developers/interactions/receiving-and-responding)). | Verify, deduplicate and defer (type 6) fast. Record the Decision asynchronously, but durably. Report the real outcome by editing the message or with an ephemeral follow-up. Never let the acknowledgement imply success. |

## 6. Implications for the Channel interface (input for #11)

The interface must fit both platforms, because the brief says Telegram must fit even though the MVP doesn't build it.

- **Inbound authenticator.** Per Channel: Discord uses Ed25519 plus a timestamp window. Telegram uses a constant-time secret-header check, or no check at all when polling.
- **Event normalization.** Both platforms reduce to the same event: `{channel, platform_event_id, platform_user_id, conversation_id, handle}`.
- **Acknowledgement.** Each Channel needs a way to acknowledge within its deadline and then update the message or reply privately.
- **Linking.** A link-start and link-complete pair. Discord uses OAuth2; Telegram uses a deep link or OIDC. A Linked Account then becomes `(tenant, channel, platform_user_id) → person_id`, with created, confirmed and revoked timestamps.
- **Policy.** A per-Scope policy bit, "Channel decisions allowed," plus a Link-button fallback to the authenticated request page.
