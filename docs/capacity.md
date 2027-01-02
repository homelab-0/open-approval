# Capacity and provider effects

Use this check to size a trial and to see whether each dispatched tool call has the right authority. It exercises the credential Gate, a dedicated SPIFFE Runtime and two people alternating behind a shared gateway. Each run starts its own database, Gates, Session Authority and synthetic provider. It accepts no deployment URL, provider secret or database address.

**The v0.4.0 development build completed all 59,400 scheduled calls.** The provider received each call once. The 39,600 Policy-backed calls produced no new Approval Requests, Decisions or Grants. The reviewed control used existing Grants for 19,800 calls. All 40 additional exact reviews in the mixed runs arrived at the test account and resulted in one call each.

**Allow headroom for contention.** At ten calls per second on each of three routes, dedicated p95 completion rose from 189 ms in the direct run to 1.44 s in the mixed run. Fourteen mixed calls were still in progress at the cutoff. All finished. At least one PostgreSQL session was waiting for a lock in 59% of mixed samples at that rate. Several inputs changed together, so this comparison cannot identify a single cause. Measure tail latency and lock waits with the intended mix of Tenants and session checks before choosing concurrency limits.

## Reproduce the run

Use a Linux host with Docker, Go from [go.mod](../go.mod), Bash and a checkout containing the v0.3.1 commit. Run from the repository root with new output directories.

```sh
go test -race -tags capacity -count=1 ./e2e/capacity
e2e/capacity/run smoke dist/capacity-smoke
e2e/capacity/run measure dist/capacity
```

The [runner](../e2e/capacity/run) builds the reviewed service and Gate from commit `99738796ca64d21daed70c7eb25f019910369941` in a temporary directory. It builds the candidate from the working tree. CI runs the matrix and a six-second smoke test at ten calls per second per route. Only `measure` runs the full schedule. It runs six processes concurrently and writes six aggregate JSON files after all checks pass.

| Scenario | Authority | Additional work |
| --- | --- | --- |
| Control | v0.3.1 reviewed access | A simulated Reviewer issues eight named reusable Grants before warm-up, one per Runtime and action. |
| Direct | Candidate with Policy dispatch enabled | Exact read and write rules. Each personal Runtime has a separate Delegation and direct consent. |
| Mixed | Candidate with the same direct rules | Split credential calls across two Runtimes in one Tenant and one in a second Tenant. Delay each session check by 5 ms. Add an exact reviewed read every 30 seconds. Stall the audit exporter once for two seconds. |

Each process runs all three routes concurrently at **1 or 10 calls per second per route**. Every fifth call is a write. After a three-second warm-up the driver schedules calls by elapsed time for 600 seconds, independently of earlier replies. That gives 600 or 6,000 calls per route. The mixed run adds 20 reviewed reads outside that schedule. The same worker scans the Audit Trail for notifications in all runs.

## What counts as a successful call

The [verifier](../e2e/capacity/effects_test.go) starts with the intended calls and reconstructs each Invocation digest. It matches the Tenant, Integration, Runtime, represented Person, connection, account, action, Permission and authority to a database row and the corresponding audit events. It checks the operation key on enrolled routes, the matching direct rule and consent where required, the dispatch claim and each write's executed Outcome. The provider records each attempt before replying, including rejected attempts. An independent marker ties each effect to the expected call and returned result. Missing, extra, duplicate and misattributed records fail verification.

The [step checks](../e2e/capacity/matrix_test.go) require these deltas on each route. The last row covers refusal before admission and redelivery of a previously dispatched operation with the **same key**.

| Step | Requests | Decisions | Grants issued | Consumed | Policy authorizations | Grant authorizations | Provider attempts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct read or successful write | 0 | 0 | 0 | 0 | 1 | 0 | 1 |
| Stricter review or unlisted action | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| Reviewer approves one exact call | 0 | 1 | 1 | 0 | 0 | 0 | 0 |
| Execute that call | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| Use an active reusable Grant | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| Denied, paused or redelivered | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

The [lease test](../e2e/capacity/lease_test.go) verifies that two explicitly listed actions use the same service lease. A third action in that service requires a new exact review. The verifier checks the actual Grant IDs for all three calls.

The [pause tests](../e2e/capacity/barrier_test.go) hold a write immediately before the claim or after commit but before acknowledgement. When pause wins, the write closes as unexecuted. When the claim wins, a single provider effect can still occur. The Gate withholds the result and the service records the late Outcome. The matrix also interrupts the Session Authority. These deliberate failures run separately from the throughput measurements.

## Reading the measurements

- **Latency** starts at the caller. Authorization ends at the first service response carrying the Authorization ID. Dispatch ends when the provider receives the request. Completion includes returning the matched result. All percentiles use nearest rank. Shared calls include the gateway challenge and origin confirmation.
- **Throughput** uses completions over the scheduled interval plus any tail. The report counts offers, completions, refusals, failures and calls still outstanding at the cutoff by route. Every scheduled call must finish successfully for the run to pass.
- **Review** measures the simulated Reviewer's inbox lookup and submission separately. Notification delay runs from request submission through the first observed delivery to a test account, including a 50 ms channel delay. These are automated timings. They cannot estimate how long a person takes to review a change.
- **Storage** uses changes in PostgreSQL user table and index sizes and the WAL insertion position between warm-up and reader drain. Table bytes include TOAST. WAL includes background writes on that database server. Reader lag counts events behind the current heads across Tenants. The driver samples lag and waiting database sessions roughly every 100 ms, so short waits can go unseen.
- **Maintenance** runs after the traffic. The candidate pauses one Runtime with history, checks refusal and verifies an independent Runtime. The service verifies the Audit Trail. A test clock then advances 91 days for operational pruning, preserving separate replay and audit history. The verifier checks the trail again. The timed prune excludes the control's Grant expiry sweep.


## Measured results

One Linux amd64 run used Go 1.27.5 and PostgreSQL 17.12 with `fsync` and synchronous commits on. Each database container had a limit of two CPUs and 1 GiB of memory. Each Go process used `GOMAXPROCS=2`, a 768 MiB soft memory limit and a pool of 16 service connections. The six processes shared one host and storage. Each used the real service and Gate handlers over loopback, test Workload API sockets, X.509 mutual TLS and the shared client protocol. [Kubernetes acceptance](releases.md#kubernetes-verifier-interface) separately exercises real SPIRE and Open Connector.

This is a short sample with synthetic provider responses. It does not establish a maximum rate, a latency guarantee or a long-term storage requirement. The explicit read and write rules are test inputs. Real changes may require review under the deployed Policy.

### Call latency and throughput

Times in each cell are **p50 / p95 / p99 in milliseconds**. The offered rate is calls per second per route. Each row completed 600 or 6,000 calls with zero refusals and failures. The cutoff column counts outstanding calls at 600 seconds. The last column includes time to finish them and rounds to three decimals.

| Scenario | Offered/s | Route | Authorization | Dispatch | Completion | At cutoff | Completed/s |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Control | 1 | credential | 11.2 / 21.3 / 24.3 | 11.3 / 21.4 / 24.3 | 11.4 / 21.5 / 24.4 | 0 | 1 |
| Control | 1 | dedicated | 20.1 / 24.3 / 34.3 | 39.6 / 48.0 / 56.4 | 59.4 / 83.1 / 95.5 | 0 | 1 |
| Control | 1 | shared | 30.5 / 42.0 / 46.8 | 50.5 / 62.9 / 70.1 | 69.9 / 93.8 / 107.4 | 0 | 1 |
| Direct | 1 | credential | 28.4 / 32.7 / 46.8 | 57.0 / 65.9 / 88.1 | 77.1 / 112.1 / 132.0 | 0 | 1 |
| Direct | 1 | dedicated | 37.9 / 43.1 / 68.4 | 67.2 / 76.2 / 107.7 | 87.3 / 132.2 / 141.8 | 0 | 1 |
| Direct | 1 | shared | 47.6 / 56.0 / 78.4 | 85.0 / 95.5 / 117.6 | 106.9 / 143.6 / 156.4 | 0 | 1 |
| Mixed | 1 | credential | 27.7 / 39.4 / 48.5 | 48.7 / 74.4 / 86.7 | 70.9 / 116.2 / 145.8 | 0 | 1 |
| Mixed | 1 | dedicated | 36.1 / 43.3 / 57.1 | 72.8 / 85.3 / 98.6 | 88.5 / 141.4 / 160.7 | 0 | 1 |
| Mixed | 1 | shared | 55.9 / 69.0 / 78.3 | 93.5 / 107.1 / 136.0 | 124.2 / 161.4 / 178.9 | 0 | 1 |
| Control | 10 | credential | 10.9 / 21.1 / 25.0 | 11.0 / 21.1 / 25.1 | 11.0 / 21.2 / 25.2 | 0 | 10 |
| Control | 10 | dedicated | 19.6 / 23.6 / 33.7 | 39.1 / 45.0 / 58.6 | 58.9 / 83.2 / 95.4 | 0 | 10 |
| Control | 10 | shared | 30.0 / 41.1 / 50.0 | 49.9 / 61.9 / 73.1 | 69.7 / 93.9 / 105.6 | 0 | 10 |
| Direct | 10 | credential | 30.1 / 69.6 / 193.6 | 58.7 / 118.2 / 342.3 | 82.4 / 169.0 / 490.1 | 1 | 10 |
| Direct | 10 | dedicated | 39.9 / 75.2 / 290.8 | 70.0 / 127.7 / 518.7 | 95.6 / 188.9 / 790.7 | 1 | 9.999 |
| Direct | 10 | shared | 48.0 / 66.0 / 107.1 | 84.6 / 107.5 / 160.3 | 104.5 / 152.7 / 213.0 | 1 | 9.999 |
| Mixed | 10 | credential | 35.5 / 371.0 / 746.3 | 66.3 / 557.0 / 1143.4 | 92.3 / 763.0 / 1551.6 | 2 | 9.999 |
| Mixed | 10 | dedicated | 57.9 / 526.6 / 650.8 | 108.2 / 974.6 / 1163.1 | 166.8 / 1438.5 / 1692.0 | 11 | 9.994 |
| Mixed | 10 | shared | 66.3 / 188.7 / 338.5 | 112.1 / 292.1 / 512.9 | 151.8 / 411.6 / 713.9 | 1 | 9.999 |

### Storage and backlogs

The direct run at the higher rate added **76.17 MiB** of tables and indexes for 18,000 scheduled calls. That is about 4.33 KiB per call, plus 8.26 KiB of WAL generated per call. Budget for WAL separately. Pruning finalized operational rows leaves audit and replay records on their own retention schedules. Deleting rows also need not return allocated pages to the filesystem.

Lock samples count observations with at least one waiter. Peak lag is measured in events. Drain time measures the wait for both readers and pending messages after calls finish. Both readers reached the end of the trail in every run.

| Scenario | Offered/s | Tables MiB | Indexes MiB | WAL MiB | Lock samples | Samples | Peak waiters | Peak export lag | Peak channel lag | Drain ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Control | 1 | 3.88 | 0.88 | 10.79 | 0 | 6000 | 0 | 6 | 6 | 0.5 |
| Direct | 1 | 6.29 | 1.52 | 16.87 | 71 | 6000 | 2 | 8 | 8 | 0.7 |
| Mixed | 1 | 6.55 | 1.73 | 17.77 | 89 | 5981 | 2 | 25 | 8 | 0.9 |
| Control | 10 | 35.13 | 8.52 | 86.09 | 5 | 6000 | 1 | 6 | 6 | 1.0 |
| Direct | 10 | 61.51 | 14.66 | 145.15 | 1334 | 6000 | 14 | 9 | 23 | 36.2 |
| Mixed | 10 | 62.14 | 15.86 | 150.36 | 3509 | 5919 | 14 | 137 | 75 | 58.4 |

### Maintenance and review

Verified calls include warm-up, the scheduled load, any extra reviewed calls and the independent call after pause. Each had one Authorization and one provider attempt. The 91-day cleanup removed all those Authorizations. Replaying an old dedicated operation after cleanup produced no provider call. The audit chains verified before and after cleanup.

Verify, prune and pause are single elapsed times per run in milliseconds. Notification and simulated Decision times show p50 / p95 / p99 in milliseconds. A dash marks a step absent from that scenario.

| Scenario | Offered/s | Verified calls | Audit events | Verify | Prune | Pause | Notification | Simulated Decision |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Control | 1 | 1809 | 2208 | 39.7 | 23.5 | — | — | 9.0 / 14.3 / 14.3 |
| Direct | 1 | 1810 | 3999 | 69.7 | 53.7 | 53.3 | — | — |
| Mixed | 1 | 1830 | 4145 | 75.1 | 68.6 | 26.6 | 168.2 / 179.2 / 185.0 | 12.9 / 16.5 / 18.8 |
| Control | 10 | 18090 | 21747 | 378.4 | 746.2 | — | — | 9.2 / 14.4 / 14.4 |
| Direct | 10 | 18091 | 39819 | 686.2 | 1946.3 | 553.9 | — | — |
| Mixed | 10 | 18111 | 39965 | 682.7 | 2087.5 | 155.2 | 156.9 / 574.5 / 953.7 | 53.5 / 123.5 / 208.3 |
