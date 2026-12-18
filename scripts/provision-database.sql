\set ON_ERROR_STOP on
BEGIN;

DO $$
BEGIN
  IF current_database() <> 'identity_db' OR current_user <> 'identity_user' THEN
    RAISE EXCEPTION 'Run this script as identity_user in identity_db';
  END IF;

  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_migrator') THEN
    CREATE ROLE identity_migrator LOGIN;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_runtime') THEN
    CREATE ROLE identity_runtime LOGIN;
  END IF;

  IF EXISTS (
    SELECT FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
    WHERE r.rolname IN ('identity_migrator', 'identity_runtime')
  ) THEN
    RAISE EXCEPTION 'Review existing role memberships before provisioning';
  END IF;

  IF EXISTS (
    SELECT FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid
    WHERE d.refclassid = 'pg_authid'::regclass
      AND d.deptype = 'o'
      AND r.rolname = 'identity_runtime'
      AND (d.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database())))
  ) THEN
    RAISE EXCEPTION 'Review existing runtime ownership before provisioning';
  END IF;

  IF EXISTS (
    SELECT FROM pg_namespace
    WHERE nspname = 'drizzle'
      AND nspowner <> 'identity_migrator'::regrole
  ) THEN
    RAISE EXCEPTION 'Review existing Drizzle schema ownership before provisioning';
  END IF;
END
$$;

ALTER ROLE identity_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE identity_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

REVOKE CONNECT, TEMPORARY ON DATABASE identity_db FROM PUBLIC;
REVOKE ALL ON DATABASE identity_db FROM identity_migrator, identity_runtime;
GRANT CONNECT ON DATABASE identity_db TO identity_migrator, identity_runtime;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM identity_migrator, identity_runtime;
GRANT USAGE, CREATE ON SCHEMA public TO identity_migrator;
GRANT USAGE ON SCHEMA public TO identity_runtime;

CREATE SCHEMA IF NOT EXISTS drizzle AUTHORIZATION identity_migrator;
REVOKE ALL ON SCHEMA drizzle FROM PUBLIC, identity_runtime;

-- The initial service only needs to read the future users table.
ALTER DEFAULT PRIVILEGES FOR ROLE identity_migrator IN SCHEMA public
  GRANT SELECT ON TABLES TO identity_runtime;

COMMIT;
