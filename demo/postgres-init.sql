-- Two roles, as in a hardened deployment: the owner runs migrations, and the
-- service connects as a role that can only append to the audit trail.
CREATE ROLE open_approval_owner LOGIN PASSWORD 'demo';
CREATE ROLE open_approval LOGIN PASSWORD 'demo';
CREATE DATABASE open_approval OWNER open_approval_owner;
