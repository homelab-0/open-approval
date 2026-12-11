-- name: LockPolicyTenant :exec
-- Serializes version numbering for one Tenant across replicas.
SELECT pg_advisory_xact_lock(hashtextextended('open_approval.policy:' || @tenant::text, 0));

-- name: FindPolicyVersion :one
SELECT * FROM policy_versions WHERE tenant = @tenant AND hash = @hash;

-- name: InsertPolicyVersion :one
-- The next version for the Tenant. Callers hold LockPolicyTenant.
INSERT INTO policy_versions (tenant, version, hash, source, document, loaded_at)
SELECT @tenant, COALESCE(MAX(version), 0) + 1, @hash, @source, @document, @loaded_at
FROM policy_versions WHERE tenant = @tenant
RETURNING *;

-- name: InsertPolicyRejection :execrows
-- Records an invalid document once; 0 rows when it was already recorded.
INSERT INTO policy_rejections (source, hash, rejected_at)
VALUES (@source, @hash, @rejected_at)
ON CONFLICT (source, hash) DO NOTHING;

-- name: BindIntegration :one
-- Binds an Integration to its first Tenant and returns the Tenant it belongs
-- to. A concurrent binding of the same Integration waits for the other to
-- commit or roll back, so exactly one Tenant wins.
INSERT INTO integration_tenants (integration, tenant, bound_at)
VALUES (@integration, @tenant, @bound_at)
ON CONFLICT (integration) DO UPDATE SET tenant = integration_tenants.tenant
RETURNING tenant;
