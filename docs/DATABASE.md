# Isolated PostgreSQL 17 and Drizzle

Use only a fresh, dedicated development database under the approved project. Never point these steps at a personal database. The regression harness requires no development setup.

## Automated disposable verification

Run `npm run check:migrations` to verify filenames, order, journal timestamps and all nineteen SHA-256 hashes. Use `npm run test:postgres` with Docker and an existing postgres:17 image. It creates identity_mfa_test in an auto-removed container with random credentials and an ephemeral loopback port excluding 15432 and 25432. It upgrades a synthetic two-migration database through 0018, repeats the migrator, verifies preserved fixtures, operator-role boundaries, bootstrap/grant routines and journal count, then revokes temporary database CREATE. The harness cannot load the Phase 11B draft. Do not provide test URLs manually.

## Operator procedure for an approved empty development volume

1. Confirm the isolated [environment](ENVIRONMENT.md), project name, database host and port. Start only this project's postgres service with `docker compose --env-file .env.postgres up -d --wait postgres`. Use a private psql session as identity_user in identity_db. Review and apply scripts/provision-database.sql. It checks role membership and ownership, limits public privileges, creates separate roles and reserves the Drizzle schema.
2. Set separate private login passwords interactively using psql's password prompt for identity_runtime and identity_migrator. Never put them on a command line. Only for the migration window grant CREATE on database identity_db to identity_migrator. Revoke it as bootstrap administrator on all exit paths including failure.
3. Ensure the restricted NOLOGIN group exists before 0009 using scripts/provision-identity-bootstrap-role.sql under the authorized database owner. Verify the manifest before using `npx --no-install drizzle-kit migrate` under the migrator configuration. Do not run push, generate or unregistered SQL. The application does not apply migrations on startup.
4. While the runtime remains stopped, as table owner grant INSERT on public.users to identity_runtime in addition to the default SELECT. Apply scripts/provision-mfa-permissions.sql and scripts/phase10a-proposed-permissions.sql. The latter is the reviewed column restriction used in Phase 10B. It revokes table-wide UPDATE and grants only the required columns. Confirm the runtime cannot alter identifiers, create schema objects or read the migration journal. Do not grant blanket UPDATE.
5. Verify the journal, permissions and readiness before first use. No real account creation or MFA provisioning is part of this procedure. Existing databases require separate backup, restore rehearsal and change approval.
6. To enable the operator-only first-Administrator tools on a newly provisioned database, follow the separate [operator role procedure](OPERATOR-OPERATIONS.md). It provisions a NOLOGIN group, narrowly scoped functions, and individual operator logins. Do not grant the group to the runtime or migration role.

## Preserved history

0000 users, 0001 Administrator TOTP, 0002 assignments and sessions, 0003 login protection, 0004 password lifecycle, 0005 sequences and outbox, 0006 management, additive 0007 operator audit, 0008 normalized email uniqueness, 0009 restricted activation recovery and 0010 Administrator grant provisioning. Migrations 0011-0018 cover activation guards, personal history, organization controls, unique active pairs, operator capabilities, verified contact changes, security alerts and operator audit retrieval. Keep existing sequence allocation and grant triggers intact. Application rollback must preserve revocations, records and audit history. No destructive rollback is included.

## Final migration evidence

Verify all 19 SQL digests and the complete journal before starting the runtime. Before an upgrade, take a protected backup and test restoration in isolation. Verify role ownership, restricted privileges, sequences, audit history and encrypted MFA records. Keep the original encryption keys separately protected.

Keep database sequence allocation for USR and EST with minimum three-digit padding. Division references remain estate-qualified. Never synthesize identifiers from row counts or assume gap-free numbering. Use internal UUIDs on the declared v1 management routes. Do not infer stronger database immutability guarantees from the deferred protection draft.

### Account provisioning

Create User inserts into `users`, `password_proofs`, and `management_events` in one transaction. It allocates the public ID with PostgreSQL's `public.company_user_numbers` sequence and the existing `USR-` formatter, which pads to at least three digits. The database enforces public ID uniqueness, sequence gaps are expected and the internal UUID remains separate. The create audit row records the actor UUID, target UUID, action and timestamp. This audit schema has no request-correlation or role/scope snapshot fields. The role is stored on the user. Only newly created Administrators receive the explicit management grant atomically. No scopes, sessions or MFA factors are created. See [provisioning](ADMINISTRATOR-PROVISIONING.md).

Before approving migration 0008 on an existing database, run the read-only preflight below with an authorized database role. A nonzero count requires manual reconciliation and approval. The migration rejects duplicate data and performs no deduplication or account updates. Null emails remain allowed for existing records.

```sql
SELECT count(*) AS duplicate_email_groups
FROM (
  SELECT lower(btrim(email))
  FROM public.users
  WHERE email IS NOT NULL
  GROUP BY lower(btrim(email))
  HAVING count(*) > 1
) AS duplicates;
```
