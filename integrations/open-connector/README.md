# Open Connector patch

[Open Connector](https://github.com/oomol-lab/open-connector) is a Tool Gateway. open-approval plugs into it through a small, generic hook that runs immediately before an action is dispatched. Until upstream merges it, the hook is carried here as a patch series on a pinned upstream release, [`UPSTREAM`](UPSTREAM). The patches contain no open-approval code: the [Open Connector adapter](adapter/README.md), which implements the hook with open-approval's Integration API, is in `adapter/`.

Each patch is one change, meant to go upstream as its own pull request, in order:

| Patch | Change |
|---|---|
| 0001 | An opt-in `authorizeAction` hook, which `ActionRunner` asks after action policy, input validation and connection resolution, immediately before dispatch. It is given the action with its description and required scopes. A run it declines fails with its code and isn't dispatched. A hook that throws fails the run closed. |
| 0002 | An `onResult` callback for every run cleared to dispatch, with the result and whether the provider call was started. |
| 0003 | A run the hook declined, or that was cancelled before dispatch, isn't replayed under the HTTP `Idempotency-Key`, so a retry is authorized afresh. |
| 0004 | The hook's connection context says whether the provider verified the account (`providerAccountVerified`). |

Every patch carries its own tests, beside upstream's.

## Applying it

```sh
integrations/open-connector/apply.sh /tmp/open-connector          # the pinned release
integrations/open-connector/apply.sh /tmp/open-connector v1.12.0  # another release
```

The script exits 2 when a patch doesn't apply. It names the patch and prints the conflicting hunks.

CI applies the series to the pinned release whenever it or the adapter changes. It runs upstream's lint, format check, typecheck, tests and storage probes, then type-checks the adapter's hooks against the patched types. Every Monday it tries upstream's latest release instead, and opens an issue if the series no longer applies, or applies but upstream's typecheck, tests or probes, or the adapter's type check, then fail.

## Changing it, or moving to a new release

1. Apply the series to the release it should be on, for example `apply.sh /tmp/open-connector v1.12.0`. If that conflicts, apply it to the pinned release instead, in a fresh directory, then rebase it in the checkout, resolving each patch as it comes. The checkout is shallow, so fetch the new release first:

   ```sh
   rm -rf /tmp/open-connector
   integrations/open-connector/apply.sh /tmp/open-connector
   git -C /tmp/open-connector fetch --depth 1 origin tag v1.12.0
   git -C /tmp/open-connector rebase --onto v1.12.0 <pinned> open-approval
   ```
2. Make changes as commits in the checkout: one commit per patch, amending the patch it belongs to. Run upstream's checks: `npm ci && npm run lint && npm run format && npm run typecheck && npx vitest run && npx vitest run --config vitest.probe.config.ts`.
3. Export the series over the old one, and record the release:

   ```sh
   rm integrations/open-connector/patches/*.patch
   git -C /tmp/open-connector format-patch --zero-commit --no-signature -o "$PWD/integrations/open-connector/patches" v1.12.0
   echo v1.12.0 > integrations/open-connector/UPSTREAM
   ```

When upstream merges the hook, the patches it covers are dropped from the series.
