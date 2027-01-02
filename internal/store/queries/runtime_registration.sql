-- name: ShareRuntimeSet :one
-- Take before a Runtime lock. Reconciliation and emergency actions take
-- the exclusive lock, so no old request can commit after containment.
SELECT revision FROM runtime_sets WHERE tenant = @tenant FOR SHARE;

-- name: RuntimeBlocked :one
SELECT EXISTS (
    SELECT FROM runtime_controls WHERE integration = @integration AND runtime_id = @runtime_id
      AND (paused OR disabled)
)::boolean;

-- name: ActiveRuntimeGeneration :one
-- Pin at the start of an Attempt, including a shared challenge. Zero means
-- unavailable. A confirmation must carry the original value through dispatch.
SELECT coalesce(active_runtime_generation(@integration::text, @runtime_id::text), 0)::bigint;

-- name: CredentialActive :one
-- The compatibility API cannot supply a Runtime generation. Never accept
-- an unversioned Attempt, including replay, on an enrolled route.
SELECT EXISTS (
    SELECT 1 FROM runtime_credentials c JOIN runtime_bindings b USING (integration,runtime_id)
    WHERE c.integration = @integration AND c.runtime_id = @runtime_id
      AND c.credential_id = @credential_id AND NOT c.retired AND NOT c.compromised
      AND (c.expires_at IS NULL OR c.expires_at > @now::timestamptz)
      AND NOT b.retired AND NOT b.suspended
      AND NOT EXISTS (SELECT FROM runtime_controls x WHERE x.integration=b.integration AND x.runtime_id=b.runtime_id)
)::boolean;

-- name: ReplayAllowed :one
SELECT EXISTS (
    SELECT 1 FROM authorizations a JOIN grants g ON a.grant_id = g.id
    WHERE a.integration = @integration AND a.runtime_id = @runtime_id AND a.id = @id
      AND NOT a.replay_blocked AND g.state IN ('active','consumed')
      AND g.expires_at > @now::timestamptz
)::boolean;

-- name: CancelRuntimeRequests :many
UPDATE approval_requests SET state='cancelled', cancel_reason = @reason::text, decided_at = @now::timestamptz
WHERE integration = @integration AND runtime_id = @runtime_id AND state='pending'
  AND NOT (action_id=ANY(@keep_actions::text[]) AND effective_permission=ANY(@keep_levels::text[]))
RETURNING *;

-- name: EndRuntimeGrants :many
-- Close every outstanding row even if a delayed sweep has yet to expire it.
UPDATE grants SET state=CASE WHEN @expire::boolean THEN 'expired' ELSE 'revoked' END,
    revoked_at = CASE WHEN @expire THEN NULL ELSE @now::timestamptz END
WHERE integration = @integration AND runtime_id = @runtime_id AND state='active'
  AND NOT (action_pattern=ANY(@keep_actions::text[]) AND ceiling=ANY(@keep_levels::text[]))
RETURNING *;

-- name: AllowsCredentials :one
SELECT (NOT EXISTS (SELECT FROM protected_integrations WHERE integration = @integration))::boolean;

-- name: MatchesAuthority :one
SELECT EXISTS (SELECT FROM protected_requests WHERE request_id = @request_id AND authority = @authority)::boolean;

-- name: BlockProtectedAuthorizations :exec
-- The Kill Switch also closes the interval between spending a one-time
-- Grant and dispatch. Never prevent later settlement of a write.
UPDATE authorizations a SET replay_blocked = true
WHERE a.integration = @integration AND a.runtime_id = @runtime_id
  AND NOT replay_blocked
  AND EXISTS (SELECT FROM protected_integrations p WHERE p.integration = a.integration);

-- name: CurrentConsent :one
-- A personal protected Decision also needs the original, unexpired consent.
SELECT EXISTS (
    SELECT FROM protected_requests p JOIN standing_delegations d ON d.id=p.delegation_id
    JOIN workload_bindings w USING (integration,runtime_id)
    JOIN approval_requests r ON r.id=p.request_id
    LEFT JOIN originating_sessions s ON s.id=r.originating_session
    WHERE d.interactive=(r.originating_session IS NOT NULL) AND s.ended_at IS NULL
      AND p.request_id = @request_id AND d.state='active' AND d.expires_at > @now::timestamptz
      AND NOT w.disabled AND w.review_due > @now AND d.assignment_revision=w.assignment_revision
)::boolean;

-- name: RequiresOperations :one
-- Reject unversioned clients before a wait, key reservation or cached
-- reply. Leave the route for reporting historical v1 writes available.
SELECT (EXISTS (SELECT FROM runtime_controls c WHERE c.integration = @integration AND c.runtime_id = @runtime_id)
 OR EXISTS (SELECT FROM approval_requests r JOIN runtime_controls c USING(integration,runtime_id)
            WHERE r.integration = @integration AND r.id = sqlc.narg(request_id)::uuid)
 OR EXISTS (SELECT FROM authorizations a WHERE a.integration = @integration AND a.id = sqlc.narg(authorization_id)::uuid
            AND a.operation_key_hash IS NOT NULL))::boolean;

-- name: BlockRuntimeWork :many
WITH blocked AS (
    UPDATE authorizations SET replay_blocked=true,
        outcome=CASE WHEN operation_key_hash IS NOT NULL AND dispatched_at IS NULL AND permission<>'read' THEN 'not-executed' ELSE outcome END,
        outcome_at=CASE WHEN operation_key_hash IS NOT NULL AND dispatched_at IS NULL AND permission<>'read' THEN @now::timestamptz ELSE outcome_at END
    WHERE authorizations.integration = @integration AND authorizations.runtime_id = @runtime_id AND NOT replay_blocked
        AND NOT(action_id=ANY(@keep_actions::text[]) AND permission=ANY(@keep_levels::text[]))
        AND (sqlc.narg(consent_id)::uuid IS NULL OR direct_consent_id=sqlc.narg(consent_id)::uuid)
    RETURNING id, operation_key_hash, dispatched_at, permission
)
SELECT a.* FROM authorizations a JOIN blocked b ON a.id=b.id
WHERE b.operation_key_hash IS NOT NULL AND b.dispatched_at IS NULL AND b.permission<>'read'
ORDER BY a.id;
