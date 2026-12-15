// CI copies this file, with the adapter's sources, into a patched Open
// Connector checkout's src/open-approval-adapter/ and type-checks it with
// Open Connector's own settings: the adapter's hooks must fit the patch's.
import type { ActionResultCallback, AuthorizeActionHook } from "../server/actions/action-authorization.ts";
import { createOpenApprovalAdapter } from "./adapter.ts";

const adapter = createOpenApprovalAdapter({ url: "http://open-approval:8081", token: "token" });

export const authorizeAction: AuthorizeActionHook = adapter.authorizeAction;
export const onResult: ActionResultCallback = adapter.onResult;
