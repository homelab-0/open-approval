-- Run against both the released schema and the candidate. A legacy
-- Authorization has a Grant but no source field in its audit records.
-- Compare multisets so a duplicate cannot stand in for a missing event.
WITH facts AS (
    SELECT a.*, to_jsonb(a)->>'dispatched_at' IS NOT NULL AS claimed,
           CASE WHEN to_jsonb(a)->>'operation_key_hash' IS NOT NULL
                THEN to_jsonb(a)->>'source' END AS recorded_source,
           coalesce(to_jsonb(a)->>'connection_id', g.connection_id) AS conn,
           coalesce(to_jsonb(a)->>'account_id', g.account_id) AS acct,
           coalesce(to_jsonb(a)->>'represented_user', g.represented_user) AS person
    FROM authorizations a LEFT JOIN grants g ON a.grant_id=g.id
), expected AS (
    SELECT 'approval_request.created' AS kind, jsonb_build_array(tenant,id) AS evidence FROM approval_requests
    UNION ALL SELECT 'decision.recorded', jsonb_build_array(tenant,approval_request_id,reviewer,verdict) FROM decisions
    UNION ALL SELECT 'grant.issued', jsonb_build_array(tenant,id,approval_request_id) FROM grants
    UNION ALL SELECT 'grant.consumed', jsonb_build_array(tenant,id,approval_request_id) FROM grants WHERE consumed_at IS NOT NULL
    UNION ALL
    SELECT step.kind, jsonb_build_array(f.tenant,f.id,f.grant_id,f.recorded_source,
           f.integration,f.runtime_id,f.person,f.conn,f.acct,f.action_id,f.permission,f.digest,step.result)
    FROM facts f CROSS JOIN LATERAL (VALUES
        ('authorization.allowed', true, NULL::text),
        ('dispatch.claimed', f.claimed, NULL::text),
        ('outcome.reported', f.outcome IS NOT NULL, f.outcome)
    ) step(kind,needed,result) WHERE step.needed
), observed AS (
    SELECT type AS kind, CASE
        WHEN type='approval_request.created' THEN jsonb_build_array(tenant,event->>'approval_request_id')
        WHEN type='decision.recorded' THEN jsonb_build_array(tenant,event->>'approval_request_id',event->>'reviewer',event#>>'{data,verdict}')
        WHEN type IN ('grant.issued','grant.consumed') THEN jsonb_build_array(tenant,event->>'grant_id',event->>'approval_request_id')
        ELSE jsonb_build_array(tenant,event->>'authorization_id',event->>'grant_id',event#>>'{data,source}',
             event->>'integration',event->>'requester',event->>'represented_user',event#>>'{scope,connection}',
             event#>>'{scope,account}',event#>>'{scope,action}',event#>>'{scope,permission}',event#>>'{digest,value}',event#>>'{data,outcome}')
        END AS evidence
    FROM audit_events
    WHERE type IN ('approval_request.created','decision.recorded','grant.issued','grant.consumed',
                   'authorization.allowed','dispatch.claimed','outcome.reported')
), discrepancies AS (
    (TABLE expected EXCEPT ALL TABLE observed)
    UNION ALL
    (TABLE observed EXCEPT ALL TABLE expected)
)
SELECT (SELECT count(*) FROM discrepancies),
       (SELECT count(*) FROM approval_requests),
       (SELECT count(*) FROM grants WHERE consumed_at IS NOT NULL),
       (SELECT count(*) FROM decisions),
       (SELECT count(*) FROM grants),
       count(*) FILTER (WHERE recorded_source='policy' AND grant_id IS NULL),
       count(*) FILTER (WHERE grant_id IS NOT NULL),
       count(*) FILTER (WHERE claimed),
       count(*) FILTER (WHERE outcome='executed'),
       count(*)
FROM facts;
