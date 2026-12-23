\set ON_ERROR_STOP on
BEGIN;

DO $$
BEGIN
  IF current_database() <> 'identity_db' THEN
    RAISE EXCEPTION 'Run this script only in identity_db';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_migrator') THEN
    RAISE EXCEPTION 'identity_migrator must exist before operator provisioning';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_runtime') THEN
    RAISE EXCEPTION 'identity_runtime must exist before operator provisioning';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_bootstrap') THEN
    EXECUTE 'CREATE ROLE identity_bootstrap NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS';
  ELSIF EXISTS (
    SELECT FROM pg_roles
    WHERE rolname = 'identity_bootstrap'
      AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'identity_bootstrap exists with unsafe role attributes';
  END IF;
END
$$;

REVOKE ALL ON DATABASE identity_db FROM identity_bootstrap;
GRANT CONNECT ON DATABASE identity_db TO identity_bootstrap;
REVOKE ALL ON SCHEMA public FROM identity_bootstrap;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM identity_bootstrap;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM identity_bootstrap;
COMMIT;
