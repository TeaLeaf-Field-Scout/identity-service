# Regression evidence

18 December 2026, Node 26.13, npm 11.20. Follow the [checkout commands](../README.md). Local installation used the offline cache with lifecycle scripts disabled. Migration integrity, type checking, lint and build passed.

| Final run | Passed | Failed | Skipped in run |
|---|---:|---:|---:|
| Unit | 41 | 0 | 0 |
| HTTP and isolated contracts | 79 | 0 | 53 |
| Separate PostgreSQL run | 53 | 0 | 0 |
| Additional starter | 1 | 0 | 0 |

All 173 historical cases passed. The separate database run covered every initial skip. The starter brings the total to 174 unique passes. No unresolved skips. Coverage includes MFA, sessions, authorization, v1 contracts, unavailable experimental routes, migration and isolated transport checks. Capture's 66 design cases are outside this count.

Run npm run test:postgres with Docker and postgres:17 available. The runner creates a disposable loopback identity_mfa_test instance and applies the seven baseline migrations. Never substitute an existing database. The Phase 11B draft is excluded. A 30-second database test timeout accommodates isolated setup.

Compose configuration and Docker build checks passed. No deployment, hosted CI run or live frontend exercise was performed.

## Final audit rerun

A fresh npm ci with lifecycle scripts disabled installed 641 packages after dependency reconciliation. All counts above were reproduced. The 53 database tests passed in four separate suites. No hosted runner or browser was used.

The full local Docker build of tealeaf-identity-audit:3417b81 completed. The tag identifies the baseline ancestry, while the image includes the uncommitted migration. The local image started as the Dockerfile's node user sharing an ephemeral PostgreSQL container's network namespace. An internal request to loopback port 3001 confirmed database readiness. This avoids exposing a bridge listener. Compose configuration passed. The disposable database used docker run with a random password and loopback publication on 25432, separate from persistent Compose volumes.

The compiled host application then ran at http://127.0.0.1:3001/api/v1 against that disposable database. The audit used a temporary in-memory adaptation of the isolated provisioning runner, independent random MFA settings and synthetic accounts. No operational keys, delivery or personal accounts were required. The first fixture used incompatible Argon2 defaults and returned 401. Recreating it with the application's password hasher corrected the fixture. Two host passes confirmed the following checks outside the 174-test count.

| Probe | Observed |
| --- | --- |
| Health, database, allowed origin | Both 200 with matching CORS origin |
| Development Swagger | Paths and components equal to local snapshot, 26 operations and 32 schemas |
| Administrator password without enrollment authorization | 403 |
| Authorized enrollment login, start, confirmation | 200 each, ten recovery codes |
| Current user, logout and reuse | 200, 204, 401 |
| Second Administrator challenge and verification | 200 each |
| Supervisor accessing protected management | 403 |
| Administrator suspension and reuse of Supervisor session | 204, 401 |
| Administrator logout-all and reuse | 204, 401 |

## CI readiness

The 13-step YAML parses. Pull requests and pushes to main run with contents read and checkout credential persistence disabled. Ubuntu needs Node 26, npm registry and Docker Hub connectivity, a Docker daemon and postgres:17. No custom GitHub secrets, DATABASE_URL, signing or operator keys are required. The runner generates independent credentials, uses a random loopback port excluding 15432 and 25432 and stops the new container in cleanup. The separate PostgreSQL step is required before claiming full coverage.

Local equivalents of installation, checksums, type check, lint, build, starter, Jest, HTTP, isolated PostgreSQL and production audit passed. CI blocks high or critical production findings. The full development audit and container smoke checks are separate local checks. Hosted GitHub Actions has not executed as part of this audit.

## Identity operations completion rerun

The final local rerun covered the operator, delivery, activation, MFA, and frontend grant-handoff changes. Backend lint, typecheck, build, and migration integrity passed; unit tests passed 65/65; the standard E2E run passed 79 tests and skipped 54; the starter test passed 1/1. The dedicated disposable PostgreSQL runner applied all eight migrations and passed 54/54 tests across MFA, identifiers, common authorization, and mTLS. The 54 standard-E2E skips are those database-dependent suites, gated on `MFA_INTEGRATION_RUNTIME_URL` and `MFA_INTEGRATION_OPERATOR_URL`; they were executed by the isolated runner, not removed or weakened.

Frontend lint, typecheck, and production build passed; unit tests passed 648/648; serial browser E2E passed 144/144. The browser suite includes login layout checks at 390 px and 1440 px. No live authentication was attempted because no approved operator/database setup or test credentials were provided. Local synthetic Mailpit delivery was verified separately; no real messages were sent.

`npm audit --omit=dev` reported zero production dependency vulnerabilities. The full development dependency audit reports 22 moderate findings and no high or critical findings; no audit fixes were applied because suggested changes include unrelated tooling upgrades. No database outside the disposable test instance was modified, and no operator bootstrap or grant-issuance command was run.
