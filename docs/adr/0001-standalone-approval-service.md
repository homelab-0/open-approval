# Standalone approval service in Go and PostgreSQL

open-approval is a standalone Go service backed by PostgreSQL that Tool Gateways and other Integrations call over a versioned API; it is not built into any one gateway, agent harness or workflow engine. Approvals must outlive any single gateway, survive restarts, keep one audit trail across every Integration, and serve harnesses that don't exist yet, none of which holds when approval logic lives inside the thing it gates.

## Considered Options

- **Approval logic inside each Tool Gateway** (a patch or plugin): every gateway reimplements identity, policy and audit, and approvals die with the gateway's process.
- **A workflow engine with a chat poll as the approval surface**: no verified reviewer identity, no atomic one-time consumption, and the decision lives in a chat message rather than a durable record.
