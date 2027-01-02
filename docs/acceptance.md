# MVP acceptance

This table maps current tests to the [MVP specification](https://github.com/homelab-0/open-approval/issues/19). `TestAcceptanceDocument_NamesOnlyTestsThatExist` fails if a test named here goes missing, so rename a test here when you rename it in the code.

## Verification suites

- **In process**, under `internal/`: the Integration API and the inbox with real Postgres, a fake Clock and a test OIDC issuer. `go test -race ./...` runs them.
- **End to end**, under `e2e/`: the Compose demo with `e2e/compose.yaml` over it. The demo agent calls through the MCP Gate, people sign in through Dex's login form, and the fake CRM's change log is the evidence of what ran. `go test -tags e2e -count=1 ./e2e/` runs them.
- **[Capacity and effects](capacity.md)** compares the reviewed release with Policy dispatch on credential, dedicated and shared routes. Run `go test -race -tags capacity -count=1 ./e2e/capacity` to exercise the per-step checks and both pause orderings. The ten-minute measurement runs separately.

- **Kubernetes release acceptance** runs the [packaged candidate and clean installation](releases.md#kubernetes-verifier-interface) on separate kind clusters. The [dedicated proof](dedicated-proof.md) exercises real SPIRE issuance, personal consent, review, expiry and recovery. The separate [compatibility scenario](../e2e/kubernetes/scenario_test.go) starts with OIDC sessions and follows the backend through Open Connector and the Gate. It checks provider mutations, network isolation, independent review and revocation after rollback. The standalone verifier module runs separately from the root Go tests.

- **Upgrade and recovery** uses separate [v0.2.0](../e2e/kubernetes/recovery_test.go) and [v0.3.1](../e2e/kubernetes/activation_test.go) Helm rehearsals. The latter verifies a restored backup, reviewed access on both sides of a compatible rollback, the first activation before direct use, old process refusal and recovery after rule removal. Each step compares durable records with independent provider counters.

| Brief item | Tests |
| --- | --- |
| Each user sees only the requests they're authorized to see | `TestAcceptance_EachPersonSeesOnlyTheRequestsTheyMaySee` |
| Only an eligible Reviewer can decide | `TestAcceptance_OnlyAnEligibleReviewerCanDecide` |
| Independent review keeps Grants separate for two people, a second assistant and an unattended job | `TestAcceptance_IndependentReviewKeepsGrantsSeparateAcrossRuntimes` |
| Read Grants can't authorize writes | `TestAcceptance_AReadGrantCannotAuthorizeAWrite` |
| Grants can't cross Runtimes | `TestAcceptance_AGrantNeverAuthorizesAnotherRuntimeOrConnection`, and end to end `TestAcceptance_DemoScene3_BobsAssistantAsksForTheSameUpdate_AndBobDeniesIt` |
| Temporary Scope restrictions prevent use | `TestAcceptance_AGrantStopsWhileAFloorRaisesTheInvocationAboveItsCeiling`, `TestAcceptance_AGrantStopsWhileARuleNoLongerAllowsItsShape`, `TestAcceptance_AGrantStopsWhileTheConnectionsAccountIsAnother`, and end to end `TestAcceptance_APolicyEditRaisingTheFloorStopsALease` |
| Verified active membership and issuer on upgrade, including an older restored Policy | `TestIdentity_AdoptRestoredPolicyAndEffectiveIssuer`, `TestIdentity_PolicyCannotReplaceOrTransferASignIn`, `TestSignIn_AStrangerSeesTheNotAMemberPage` |
| Operator authorization, durable suspension and Discord refusal | `TestIdentity_SuspensionStopsEveryReplica` |
| Transaction failure, status, safe retry, fresh sign-in and linking, rollback and late Outcomes | `TestIdentity_AtomicRecoveryRequiresFreshAccessOnBothRuntimes`, `TestIdentity_ResumeWithLivePolicyAndPendingLink` |
| Reviewer continuity and selective compromise cleanup | `TestIdentity_ReviewersEarlierDecisions` |
| Explicit registration and verified upgrade | `TestRuntimeDeclaration_RejectsImplicitOrConflictingTypes`, `TestRuntimeMigration_AdoptsOnlyTheVerifiedDocument` |
| Registration revisions, rename, retirement and atomic audit | `TestRuntimeRevision_DisplayNameKeepsTheIDVisible`, `TestRuntimeRevision_RejectsRollbackAndRetiredIDs`, `TestRuntimeRevision_RejectsTheEntireChangeOnAuditFailure` |
| Permanent loss of access and stale retries | `TestAcceptance_DisablementPermanentlyRevokesGrants`, `TestAcceptance_ReassignmentPermanentlyRevokesGrants`, `TestRevocation_PreventsReplayOfAnEarlierSuccess` |
| Credential overlap and staggered rollout | `TestRotation_PreservesAccessOnlyForCurrentCredentials`, `TestGate_RetiredCredentialCannotSpendAGrantDuringRollout` |
| Emergency containment during GitOps delay, long polling and concurrent review | `TestEmergencyDisable_SurvivesReconciliationAndNeedsOperator`, `TestEmergencyDisable_StopsAWaitingAuthorization`, `TestConcurrentEmergencyDisableAndDecision` |
| Expiry | `TestAcceptance_TheSweepExpiresUnansweredRequestsAndUnusedGrants`, and end to end `TestAcceptance_AShortLeaseRunsOutAndTheNextCallAsksAgain` |
| Revocation | `TestAcceptance_ARevokedGrantStopsAtTheNextAuthorizationAndItsClaimStillReportsItsOutcome`, `TestAcceptance_TheKillSwitchRevokesEveryActiveGrantOfTheRuntime`, `TestAcceptance_ConcurrentAuthorizationsNeverUseAGrantAfterItsRevocation`, and end to end `TestAcceptance_ARevokedLeaseStopsAndTheNextCallAsksAgain` |
| Duplicate submissions: the same key | `TestAcceptance_ARetriedAuthorizationReturnsTheSameClaim` |
| Duplicate submissions: the same digest under a new key | `TestAcceptance_TheSameCallUnderANewKeyJoinsItsPendingRequest` |
| Duplicate submissions: a double-submitted form | `TestAcceptance_ConcurrentDecisionSubmissionsRecordOneDecision` |
| Concurrent consumption: 50 goroutines race for one one-time Grant, and exactly one claim succeeds | `TestAcceptance_ConcurrentCallsConsumeAOneTimeGrantOnce` |
| A service restart: a pending request survives, and approving it still works | End to end `TestAcceptance_APendingRequestSurvivesARestartAndApprovingItStillWorks` |
| An approval-service outage: protected actions fail closed with `approval_unavailable`, and the change log shows no write | End to end `TestAcceptance_WhileOpenApprovalIsDownCallsFailClosedAndChangeNothing` |
| Postgres down: a 503, and the call fails closed | End to end `TestAcceptance_WhilePostgresIsDownTheServiceAnswers503AndCallsFailClosed` |
| The three demo scenes | End to end `TestAcceptance_DemoScene1_AlicesReadIsApprovedAsAOneHourLease`, `TestAcceptance_DemoScene2_AlicesUpdateIsApprovedJustThisOnce_ThenAsksAgain` and `TestAcceptance_DemoScene3_BobsAssistantAsksForTheSameUpdate_AndBobDeniesIt` |

## Remaining v0.1.0 identity checks

The [release decision](https://github.com/homelab-0/open-approval/issues/71#issuecomment-7976446854) requires additional evidence. The independent review test starts at the Integration API with a Runtime already selected. The Compose demo uses preconfigured Gate tokens.

- **Kubernetes.** Run the [clean-install checks](https://github.com/homelab-0/open-approval/issues/65#issuecomment-7973263145) on the candidate and again from the public artifacts. Use a small authenticated test application and a pinned, unmodified Open Connector. Check the actual session-to-Runtime mapping against an independent expectation, including shared credentials, a misrouted valid token and an unmapped session. Verify isolation, rollback and the provider's observed mutations.

```text
OIDC session → test application → Open Connector → MCP Gate → fake provider
                                                     ↕
                                               Integration API
                                                     ↕
OIDC session → Reviewer inbox ─────────────────→ Open Approval ↔ PostgreSQL
```

The MCP Gate checks Authorization with Open Approval through the Integration API before calling the provider. Only the Gate holds the provider credential and can reach the protected server.
