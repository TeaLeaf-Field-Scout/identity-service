-- Proposed privilege change. Rehearsal only until Phase 10B approval.
-- Run as identity_migrator after 0006. Existing INSERT and SELECT stay intact.
BEGIN;
REVOKE UPDATE ON TABLE public.users FROM identity_runtime;
GRANT UPDATE (password_hash, is_active, inactive_reason, updated_at, authorization_version)
  ON TABLE public.users TO identity_runtime;
COMMIT;
