-- name: ListRequestIdentities :many
-- Only already-visible requests, inside the same inbox snapshot.
SELECT p.request_id, p.delegation_id, p.runtime_name, p.origin, p.gate_id, p.binding_id,
       p.assignment_revision, p.gateway, p.gateway_route, s.authority AS session_authority, s.ended_at,
       d.state AS consent_state, w.generation
FROM protected_requests p JOIN approval_requests r ON r.id = p.request_id
LEFT JOIN originating_sessions s ON s.id = r.originating_session AND s.tenant = r.tenant
LEFT JOIN standing_delegations d ON d.id = p.delegation_id AND d.tenant = r.tenant
    AND d.integration = r.integration AND d.runtime_id = r.runtime_id AND d.assignment_revision = p.assignment_revision
LEFT JOIN workload_bindings w ON w.integration = r.integration AND w.runtime_id = r.runtime_id
    AND w.origin = p.origin AND w.binding_id = p.binding_id AND w.assignment_revision = p.assignment_revision
WHERE r.tenant = @tenant AND r.id = ANY(@ids::uuid[]);
