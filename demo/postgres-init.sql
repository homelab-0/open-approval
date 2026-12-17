-- Two roles, as in a hardened deployment: the owner runs migrations, and the
-- service connects as a role that can only append to the audit trail. Each
-- has its own password, and only the one-shot migrate service holds the owner's.
CREATE ROLE open_approval_owner LOGIN PASSWORD 'demo-owner';
CREATE ROLE open_approval LOGIN PASSWORD 'demo-service';
CREATE DATABASE open_approval OWNER open_approval_owner;
