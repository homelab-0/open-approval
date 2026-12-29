-- name: ShareRuntimeSet :one
-- Take before a Runtime lock. Reconciliation and emergency actions take
-- the exclusive lock, so no old request can commit after containment.
SELECT revision FROM runtime_sets WHERE tenant = @tenant FOR SHARE;

-- name: CredentialActive :one
SELECT EXISTS (
    SELECT 1 FROM runtime_credentials c JOIN runtime_bindings b USING (integration,runtime_id)
    WHERE c.integration = @integration AND c.runtime_id = @runtime_id
      AND c.credential_id = @credential_id AND NOT c.retired AND NOT c.compromised
      AND (c.expires_at IS NULL OR c.expires_at > @now::timestamptz)
      AND NOT b.retired AND NOT b.suspended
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
