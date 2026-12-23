\set ON_ERROR_STOP on
\prompt 'New individual operator login role name: ' operator_role

BEGIN;
DO $$
BEGIN
  IF current_database() <> 'identity_db' THEN
    RAISE EXCEPTION 'Run this script only in identity_db';
  END IF;
  IF NOT EXISTS (
    SELECT FROM pg_roles
    WHERE rolname = 'identity_bootstrap'
      AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
      AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
  ) THEN
    RAISE EXCEPTION 'The restricted identity_bootstrap group must exist first';
  END IF;
END
$$;

CREATE ROLE :"operator_role"
  LOGIN
  INHERIT
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOREPLICATION
  NOBYPASSRLS;
GRANT identity_bootstrap TO :"operator_role";
GRANT CONNECT ON DATABASE identity_db TO :"operator_role";
COMMIT;

\password :operator_role
