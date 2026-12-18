\set ON_ERROR_STOP on
BEGIN;
-- Run as the owner of the new tables (identity_migrator), after the MFA migration.
REVOKE ALL ON TABLE public.user_mfa_totp, public.mfa_enrollment_grants,
  public.mfa_attempts, public.mfa_recovery_codes, public.mfa_rate_limits,
  public.mfa_audit_events FROM PUBLIC, identity_runtime;
GRANT SELECT, INSERT ON TABLE public.user_mfa_totp, public.mfa_attempts,
  public.mfa_recovery_codes, public.mfa_rate_limits TO identity_runtime;
GRANT UPDATE (encrypted_secret, version, last_step, updated_at)
  ON public.user_mfa_totp TO identity_runtime;
GRANT UPDATE (encrypted_secret, failures, closed_at)
  ON public.mfa_attempts TO identity_runtime;
GRANT UPDATE (consumed_at) ON public.mfa_recovery_codes TO identity_runtime;
GRANT UPDATE (window_start, failures) ON public.mfa_rate_limits TO identity_runtime;
GRANT SELECT, UPDATE (consumed_at) ON public.mfa_enrollment_grants TO identity_runtime;
GRANT INSERT ON public.mfa_audit_events TO identity_runtime;
COMMIT;
