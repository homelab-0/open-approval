# MVP acceptance

Each item of the MVP acceptance brief, from the [spec](https://github.com/homelab-0/open-approval/issues/19), and the tests that prove it. `TestAcceptanceDocument_NamesOnlyTestsThatExist` fails if a test named here goes missing, so rename a test here when you rename it in the code.

Two kinds of test carry the brief:

- **In process**, under `internal/`: the Integration API and the inbox with real Postgres, a fake Clock and a test OIDC issuer. `go test -race ./...` runs them.
- **End to end**, under `e2e/`: the Compose demo with `e2e/compose.yaml` over it. The demo agent calls through the MCP Gate, people sign in through Dex's login form, and the fake CRM's change log is the evidence of what ran. `go test -tags e2e -count=1 ./e2e/` runs them.

| Brief item | Tests |
| --- | --- |
| Each user sees only the requests they're authorized to see | `TestAcceptance_EachPersonSeesOnlyTheRequestsTheyMaySee` |
| Only an eligible Reviewer can decide | `TestAcceptance_OnlyAnEligibleReviewerCanDecide` |
| Read Grants can't authorize writes | `TestAcceptance_AReadGrantCannotAuthorizeAWrite` |
| Grants can't cross Runtimes | `TestAcceptance_AGrantNeverAuthorizesAnotherRuntimeOrConnection`, and end to end `TestAcceptance_DemoScene3_BobsAssistantAsksForTheSameUpdate_AndBobDeniesIt` |
| Grants can't survive a Scope change | `TestAcceptance_AGrantStopsWhileAFloorRaisesTheInvocationAboveItsCeiling`, `TestAcceptance_AGrantStopsWhileARuleNoLongerAllowsItsShape`, `TestAcceptance_AGrantStopsWhileItsRuntimeIsDisabled`, `TestAcceptance_AGrantStopsWhileItsRuntimeIsRemapped`, `TestAcceptance_AGrantStopsWhileTheConnectionsAccountIsAnother`, and end to end `TestAcceptance_APolicyEditRaisingTheFloorStopsALease` |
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
