# Isolated PostgreSQL 17 and Drizzle

Use only a fresh, dedicated development database under the approved project. Never point these steps at a personal database. The regression harness requires no development setup.

## Automated disposable verification

Run `npm run check:migrations` to verify filenames, order, journal timestamps and all eight SHA-256 hashes. Use `npm run test:postgres` with Docker and an existing postgres:17 image. It creates identity_mfa_test in an auto-removed container with random credentials and an ephemeral loopback port excluding 15432 and 25432. It upgrades a synthetic two-migration database through 0007, repeats the migrator, verifies preserved fixtures, operator-role boundaries, bootstrap/grant routines and journal count, then revokes temporary database CREATE. The harness cannot load the Phase 11B draft. Do not provide test URLs manually.

## Operator procedure for an approved empty development volume

1. Confirm the isolated [environment](ENVIRONMENT.md), project name, database host and port. Start only this project's postgres service with `docker compose --env-file .env.postgres up -d --wait postgres`. Use a private psql session as identity_user in identity_db. Review and apply scripts/provision-database.sql. It checks role membership and ownership, limits public privileges, creates separate roles and reserves the Drizzle schema.
2. Set separate private login passwords interactively using psql's password prompt for identity_runtime and identity_migrator. Never put them on a command line. Only for the migration window grant CREATE on database identity_db to identity_migrator. Revoke it as bootstrap administrator on all exit paths including failure.
3. Verify the manifest before using `npx --no-install drizzle-kit migrate` under the migrator configuration. Do not run push, generate or unregistered SQL. The application does not apply migrations on startup.
4. While the runtime remains stopped, as table owner grant INSERT on public.users to identity_runtime in addition to the default SELECT. Apply scripts/provision-mfa-permissions.sql and scripts/phase10a-proposed-permissions.sql. The latter is the reviewed column restriction used in Phase 10B. It revokes table-wide UPDATE and grants only the required columns. Confirm the runtime cannot alter identifiers, create schema objects or read the migration journal. Do not grant blanket UPDATE.
5. Verify the journal, permissions and readiness before first use. No real account creation or MFA provisioning is part of this procedure. Existing databases require separate backup, restore rehearsal and change approval.
6. To enable the operator-only first-Administrator tools on a newly provisioned database, follow the separate [operator role procedure](OPERATOR-OPERATIONS.md). It provisions a NOLOGIN group, narrowly scoped functions, and individual operator logins. Do not grant the group to the runtime or migration role.

## Preserved history

0000 users, 0001 Administrator TOTP, 0002 assignments and sessions, 0003 login protection, 0004 password lifecycle, 0005 sequences and outbox, 0006 management, and additive 0007 operator audit. The original seven SQL files and journal entries are preserved byte-for-byte. Keep existing sequence allocation and grant triggers intact. Application rollback must preserve revocations, records and audit history. No destructive rollback is included.

## Final migration evidence

Eight SQL digests and journal order are checked by the migration-integrity script. The isolated upgrade retains the pre-upgrade inactive user and encrypted MFA fixture. The dedicated runner verifies eight journal records, operator function privileges, and first-Administrator/grant behavior before it reports success. The original database is never used by that runner. Phase 11B identifier protection remains outside the applied set.

Keep database sequence allocation for USR and EST with minimum three-digit padding. Division references remain estate-qualified. Never synthesize identifiers from row counts or assume gap-free numbering. Use internal UUIDs on the declared v1 management routes. Do not infer stronger database immutability guarantees from the deferred protection draft.
