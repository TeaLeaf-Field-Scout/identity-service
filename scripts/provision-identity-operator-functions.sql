\set ON_ERROR_STOP on
BEGIN;

DO $$
BEGIN
  IF current_database() <> 'identity_db' OR current_user <> 'identity_migrator' THEN
    RAISE EXCEPTION 'Run as identity_migrator in identity_db';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_bootstrap' AND NOT rolcanlogin) THEN
    RAISE EXCEPTION 'Create the NOLOGIN identity_bootstrap group first';
  END IF;
  IF to_regclass('public.identity_operator_audit') IS NULL THEN
    RAISE EXCEPTION 'Apply the identity operator audit migration first';
  END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS identity_operator AUTHORIZATION identity_migrator;
REVOKE ALL ON SCHEMA identity_operator FROM PUBLIC, identity_runtime;
GRANT USAGE ON SCHEMA identity_operator TO identity_bootstrap;

CREATE OR REPLACE FUNCTION identity_operator.reserve_first_admin_number()
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  next_number bigint;
  next_company_id text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('identity.first-administrator.bootstrap', 0));
  IF EXISTS (SELECT 1 FROM public.users WHERE role = 'ADMINISTRATOR') THEN
    RAISE EXCEPTION 'An Administrator already exists' USING ERRCODE = 'P0001';
  END IF;
  LOOP
    next_number := nextval('public.company_user_numbers');
    next_company_id := 'USR-' || lpad(next_number::text, 3, '0');
    EXIT WHEN NOT EXISTS (
      SELECT 1 FROM public.users WHERE company_user_id = next_company_id
    );
  END LOOP;
  RETURN next_number;
END
$$;

CREATE OR REPLACE FUNCTION identity_operator.create_first_admin(
  p_company_user_id varchar,
  p_full_name varchar,
  p_email varchar,
  p_password_hash text,
  p_activation_digest text,
  p_activation_expires_at timestamptz
)
RETURNS TABLE(user_id uuid, company_user_id varchar)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  created_id uuid;
  created_version integer;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('identity.first-administrator.bootstrap', 0));
  IF EXISTS (SELECT 1 FROM public.users WHERE role = 'ADMINISTRATOR') THEN
    RAISE EXCEPTION 'An Administrator already exists' USING ERRCODE = 'P0001';
  END IF;
  IF p_company_user_id IS NULL OR p_company_user_id !~ '^USR-[0-9]{3,}$'
    OR p_full_name IS NULL OR length(trim(p_full_name)) NOT BETWEEN 1 AND 150
    OR p_email IS NULL OR length(trim(p_email)) NOT BETWEEN 3 AND 255
    OR position('@' IN p_email) < 2
    OR p_password_hash IS NULL
    OR p_password_hash !~ '^\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'
    OR p_activation_digest IS NULL OR p_activation_digest !~ '^[a-f0-9]{64}$'
    OR p_activation_expires_at IS NULL
    OR p_activation_expires_at <= clock_timestamp()
    OR p_activation_expires_at > clock_timestamp() + interval '24 hours'
  THEN
    RAISE EXCEPTION 'Invalid first Administrator bootstrap input' USING ERRCODE = '22023';
  END IF;

  INSERT INTO public.users (
    company_user_id, full_name, email, password_hash, role, is_active, inactive_reason
  )
  VALUES (
    p_company_user_id, trim(p_full_name), lower(trim(p_email)), p_password_hash,
    'ADMINISTRATOR', false, 'pending'
  )
  RETURNING id INTO created_id;

  INSERT INTO public.account_permissions (user_id, permission)
  VALUES (created_id, 'identity.users.manage');

  -- The permission trigger increments the authorization version.
  SELECT u.authorization_version INTO STRICT created_version
  FROM public.users AS u WHERE u.id = created_id;

  INSERT INTO public.password_proofs (digest, user_id, version, purpose, expires_at)
  VALUES (p_activation_digest, created_id, created_version, 'activation', p_activation_expires_at);

  INSERT INTO public.management_events (actor_id, user_id, event)
  VALUES (created_id, created_id, 'create');

  INSERT INTO public.identity_operator_audit (operator_login, action, target_user_id)
  VALUES (session_user, 'administrator_bootstrapped', created_id);

  RETURN QUERY SELECT created_id, p_company_user_id;
END
$$;

CREATE OR REPLACE FUNCTION identity_operator.inspect_admin_for_mfa_grant(
  p_user_id uuid
)
RETURNS TABLE(
  user_id uuid,
  company_user_id varchar,
  full_name varchar,
  email varchar,
  role public.user_role,
  is_active boolean,
  factor_version integer,
  factor_secret_present boolean
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    u.id,
    u.company_user_id,
    u.full_name,
    u.email,
    u.role,
    u.is_active,
    COALESCE(f.version, 0),
    f.encrypted_secret IS NOT NULL
  FROM public.users AS u
  LEFT JOIN public.user_mfa_totp AS f ON f.user_id = u.id
  WHERE u.id = p_user_id
$$;

CREATE OR REPLACE FUNCTION identity_operator.issue_admin_mfa_grant(
  p_user_id uuid,
  p_expected_email varchar,
  p_purpose text,
  p_digest text
)
RETURNS TABLE(expires_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  account public.users%ROWTYPE;
  factor_version integer;
  factor_secret text;
  expiry timestamptz := clock_timestamp() + interval '5 minutes';
BEGIN
  IF p_purpose IS NULL OR p_purpose NOT IN ('initial', 'reset')
    OR p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$'
    OR p_expected_email IS NULL
  THEN
    RAISE EXCEPTION 'Invalid enrollment grant input' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO account
  FROM public.users AS u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF account.id IS NULL
    OR account.role <> 'ADMINISTRATOR'
    OR NOT account.is_active
    OR account.email IS NULL
    OR p_expected_email IS NULL
    OR lower(account.email) <> lower(trim(p_expected_email))
  THEN
    RAISE EXCEPTION 'Administrator enrollment target is not eligible' USING ERRCODE = 'P0001';
  END IF;

  SELECT COALESCE(f.version, 0), f.encrypted_secret INTO factor_version, factor_secret
  FROM (SELECT p_user_id AS user_id) AS target
  LEFT JOIN public.user_mfa_totp AS f ON f.user_id = target.user_id;

  IF factor_secret IS NOT NULL
    OR (p_purpose = 'initial' AND factor_version <> 0)
    OR (p_purpose = 'reset' AND factor_version = 0)
  THEN
    RAISE EXCEPTION 'Administrator is not eligible for this grant purpose' USING ERRCODE = 'P0001';
  END IF;

  UPDATE public.mfa_enrollment_grants AS g
  SET consumed_at = clock_timestamp()
  WHERE g.user_id = p_user_id AND g.consumed_at IS NULL;

  INSERT INTO public.mfa_enrollment_grants (digest, user_id, purpose, expires_at)
  VALUES (p_digest, p_user_id, p_purpose, expiry);

  INSERT INTO public.mfa_audit_events (user_id, event)
  VALUES (p_user_id, 'grant');

  INSERT INTO public.identity_operator_audit (operator_login, action, target_user_id, purpose)
  VALUES (session_user, 'mfa_enrollment_grant_issued', p_user_id, p_purpose);

  RETURN QUERY SELECT expiry;
END
$$;

CREATE OR REPLACE FUNCTION identity_operator.issue_admin_activation(
  p_user_id uuid,
  p_expected_email varchar,
  p_digest text,
  p_expires_at timestamptz
)
RETURNS TABLE(company_user_id varchar, full_name varchar, email varchar)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  account public.users%ROWTYPE;
BEGIN
  IF p_expected_email IS NULL
    OR p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$'
    OR p_expires_at IS NULL
    OR p_expires_at <= clock_timestamp()
    OR p_expires_at > clock_timestamp() + interval '24 hours'
  THEN
    RAISE EXCEPTION 'Invalid Administrator activation input' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO account
  FROM public.users AS u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF account.id IS NULL
    OR account.role <> 'ADMINISTRATOR'
    OR account.is_active
    OR account.inactive_reason <> 'pending'
    OR account.email IS NULL
    OR lower(account.email) <> lower(trim(p_expected_email))
  THEN
    RAISE EXCEPTION 'Administrator activation target is not eligible' USING ERRCODE = 'P0001';
  END IF;

  UPDATE public.password_proofs AS p
  SET consumed_at = clock_timestamp()
  WHERE p.user_id = p_user_id
    AND p.purpose = 'activation'
    AND p.consumed_at IS NULL;

  INSERT INTO public.password_proofs (digest, user_id, version, purpose, expires_at)
  VALUES (p_digest, account.id, account.authorization_version, 'activation', p_expires_at);

  INSERT INTO public.identity_operator_audit (operator_login, action, target_user_id)
  VALUES (session_user, 'administrator_activation_reissued', p_user_id);

  RETURN QUERY
  SELECT account.company_user_id, account.full_name, account.email;
END
$$;

CREATE OR REPLACE FUNCTION identity_operator.revoke_admin_activation(
  p_user_id uuid,
  p_expected_email varchar,
  p_digest text
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  account public.users%ROWTYPE;
  revoked_count integer;
BEGIN
  IF p_expected_email IS NULL
    OR p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$'
  THEN
    RAISE EXCEPTION 'Invalid Administrator activation revocation input' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO account
  FROM public.users AS u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF account.id IS NULL
    OR account.role <> 'ADMINISTRATOR'
    OR account.is_active
    OR account.inactive_reason <> 'pending'
    OR account.email IS NULL
    OR lower(account.email) <> lower(trim(p_expected_email))
  THEN
    RAISE EXCEPTION 'Administrator activation target is not eligible' USING ERRCODE = 'P0001';
  END IF;

  UPDATE public.password_proofs AS p
  SET consumed_at = clock_timestamp()
  WHERE p.user_id = p_user_id
    AND p.digest = p_digest
    AND p.purpose = 'activation'
    AND p.consumed_at IS NULL;
  GET DIAGNOSTICS revoked_count = ROW_COUNT;

  IF revoked_count > 0 THEN
    INSERT INTO public.identity_operator_audit (operator_login, action, target_user_id)
    VALUES (session_user, 'administrator_activation_revoked', p_user_id);
  END IF;

  RETURN revoked_count > 0;
END
$$;

CREATE OR REPLACE FUNCTION identity_operator.revoke_admin_mfa_grants(
  p_user_id uuid,
  p_expected_email varchar
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  account public.users%ROWTYPE;
  revoked_count integer;
BEGIN
  SELECT * INTO account
  FROM public.users AS u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF account.id IS NULL
    OR account.role <> 'ADMINISTRATOR'
    OR account.email IS NULL
    OR lower(account.email) <> lower(trim(p_expected_email))
  THEN
    RAISE EXCEPTION 'Administrator enrollment target is not eligible' USING ERRCODE = 'P0001';
  END IF;

  UPDATE public.mfa_enrollment_grants AS g
  SET consumed_at = clock_timestamp()
  WHERE g.user_id = p_user_id AND g.consumed_at IS NULL;
  GET DIAGNOSTICS revoked_count = ROW_COUNT;

  UPDATE public.mfa_attempts AS a
  SET closed_at = clock_timestamp(), encrypted_secret = NULL
  WHERE a.user_id = p_user_id
    AND a.purpose = 'enrollment'
    AND a.closed_at IS NULL;

  IF revoked_count > 0 THEN
    INSERT INTO public.identity_operator_audit (operator_login, action, target_user_id)
    VALUES (session_user, 'mfa_enrollment_grants_revoked', p_user_id);
  END IF;

  RETURN revoked_count;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA identity_operator FROM PUBLIC, identity_runtime;
GRANT EXECUTE ON FUNCTION identity_operator.reserve_first_admin_number() TO identity_bootstrap;
GRANT EXECUTE ON FUNCTION identity_operator.create_first_admin(varchar, varchar, varchar, text, text, timestamptz) TO identity_bootstrap;
GRANT EXECUTE ON FUNCTION identity_operator.inspect_admin_for_mfa_grant(uuid) TO identity_bootstrap;
GRANT EXECUTE ON FUNCTION identity_operator.issue_admin_mfa_grant(uuid, varchar, text, text) TO identity_bootstrap;
GRANT EXECUTE ON FUNCTION identity_operator.issue_admin_activation(uuid, varchar, text, timestamptz) TO identity_bootstrap;
GRANT EXECUTE ON FUNCTION identity_operator.revoke_admin_activation(uuid, varchar, text) TO identity_bootstrap;
GRANT EXECUTE ON FUNCTION identity_operator.revoke_admin_mfa_grants(uuid, varchar) TO identity_bootstrap;

COMMIT;
