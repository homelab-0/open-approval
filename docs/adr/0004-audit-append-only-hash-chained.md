# Audit is an append-only, hash-chained table written in the same transaction as each change

Every Approval Request, Decision, Grant, Authorization, Outcome, Policy, linking, kill-switch and session transition writes a typed event to an append-only `audit_events` table in Postgres, in the same transaction as the change it records. So no change is ever missing its event, and a rolled-back change never leaves one. The service's database role may only insert and read the table, and a trigger rejects updates and deletes except from the retention job. Each Tenant's events form a SHA-256 hash chain whose head is written to the service log every hour, so `open-approval audit verify` can detect an edited or deleted record even when a database admin rewrites the table. Logs and stdout export are copies of the trail, never the trail itself.

## Considered Options

- **Audit as structured log lines only**: cheap, but a lost log line or a log pipeline outage silently loses an approval record, and nothing ties an event to the change it describes.
- **An external audit store** (a SIEM or a cloud audit log): stronger separation of duties, but it adds a dependency that a household deployment can't be expected to run, and a write can't share a transaction with the state change.
- **Append-only without a hash chain**: simpler, but any database admin can rewrite history undetectably. The chain and its hourly anchors cost little at household scale.

## Consequences

Inserts are serialized per Tenant with an advisory lock, to keep the chain linear. Events that belong to no Tenant, such as a refused sign-in by someone no Policy names, go in one more chain, `_deployment`, which `audit verify` checks like the others. Pruning for retention writes a checkpoint event so the chain stays verifiable from its new start. Request, Grant, Decision and Authorization rows are pruned on their own schedule, 90 days after all of a request is final, and that prune records no event: the trail, not those rows, is the record of what happened. Erasing one person's events isn't supported, because it would break the chain; retention is what bounds how long they're kept.
