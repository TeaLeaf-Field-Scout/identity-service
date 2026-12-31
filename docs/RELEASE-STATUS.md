# Identity through migration 0018

The current v1 specification includes personal security alerts, assigned permissions and sanitized operator capability events in the administrative audit feed. Check the 64 operations in identity.openapi.json and the 19 migration entries using npm run check:migrations.

## Historical implementation audit

26 December 2026. Local development, API v1. See IDENTITY-INTEGRATION.md, contracts/V1-REGISTRY.md and identity.openapi.json. Run node scripts/verify-handoff.cjs from the package root.

## Implemented and blocked operations

| Area | Working behavior | Release blocker and owner |
|---|---|---|
| Users | Directory, detail, statistics, invitation creation, supported lifecycle transitions and session revocation | Identity needs staff edit and role change policy |
| Estates and divisions | Registered counts, internal codes and exact parent relationship | Identity P0 catalog reads, creation, lifecycle, scope tree and public code lookup. No general CRUD API |
| Assignments | Supervisor Review grants only. Scope page opens from a directory record. It verifies the target through the guarded details endpoint and uses the Company User ID for confirmation | Identity P0 general assignment contract. Pair UUIDs must come from an independently trusted source until the catalog exists |
| Roles and permissions | Closed operational permission set, approved automatic grant for newly created Administrators, restricted operator grant and Supervisor Review replacement | No web permission editor or role mutation. Legacy roles path redirects to audit. Security owner must approve any new grants |
| Personal account | Server profile, authenticated header, role, email, Company User ID, active pair codes, effective account and pair permissions, change password, personal sessions, logout | Self edits, retained history and notification preference persistence need approval. No access to another person's sessions |
| Audit and settings | Backend security, MFA, operator and management records exist | No authorized audit feed or persisted user-facing settings contract. No invented events, device metadata, alert counts or defaults |
| Supervisor | Owner dashboard mounted only for a current queue grant. Independent detail grant does not enable the queue. No simulated observation data | Review owner must provide the protected workspace contract and service credential. Current owner query boundary displays unavailability |
| Reporting | Owner Analytics Dashboard, filters and unavailable states with demo feeds disabled | Analytics owner needs scoped reports, independent identity, filters and export authorization. No additional report routes enabled |
| Disease Expert | Role guard and existing workspace unavailable state | Cases branch feature/cases-module at f564582 is not merged. No delegated operation is currently active |
| Field Worker | Mobile-only authentication, profile and sessions in the API | Local Mobile bootstrap renders DeveloperStatusScreen. Remote repository returned repository not found during verification. A maintained dashboard, device proof and Capture approval remain outstanding |

Web branch inspection found main 829589f, Review c85c574, 945e73a, f3df544 and afb9499, Analytics 8b38ff1 and Cases f564582. No team branches were merged. The release excludes preview routes and fixture datasets. The dashboard heading is shared with production. The production check now tests its authenticated route and still rejects preview paths and fixture content.

## Verification by feature

Verified means covered within the isolated test boundary. External delivery, personal credentials, physical devices and other service deployments are outside that boundary.

| Area | Classification | Evidence and acceptance still needed |
|---|---|---|
| Authentication | Fully implemented and verified locally | Company ID and password, Argon2id verification, account status, supported role and application checks, error handling, rate limits and failed attempts. Test distributed abuse controls before scaling. |
| Administrator MFA | Fully implemented and verified locally | Independent initial and reset grants, enrollment expiry, QR setup, TOTP challenge, recovery codes, replay denial and audit. Repeat private operator and device checks before rollout. |
| Invitations and passwords | Implemented but partially verified | Creation, normalized unique email, verification, single-use expiration, setup, forgot, reset, change and invalidation. Verify delivery and remote links with approved recipients. Confirm restricted failure recovery eligibility against permission-driven version changes before expanding use. |
| Sessions | Fully implemented and verified locally | Bearer session, expiration, logout, revocation, status and authorization version enforcement. No refresh endpoint. Require a security decision on rotation, reuse detection and storage before adding one. |
| PostgreSQL and Drizzle | Fully implemented and verified locally | Eleven migrations, journal, snapshot chain, keys, indexes, constraints, transactions, concurrent ID allocation, credential, session, factor and audit persistence. Rehearse restoration before any shared migration. |
| Accounts and access | Partially implemented | Creation, generated Company ID, duplicate checks, directory search and filters, status actions, predefined roles, explicit grants, escalation denial and exact pair checks. See gaps above. |
| Dashboard | Partially implemented | Account statistics are available. Confirm required role and status breakdowns against the statistics DTO. Historical activity and service measures need approved authorized sources, time windows and aggregate isolation tests. |
| Organization CRUD, general assignment editor, personal preferences and audit feed | Not implemented as live workflows | See RELEASE-DECISIONS.md for proposed data, validation, allocation and authorization. No new contract is implied. |
| Central authorization | Implemented but partially verified | Versioned OpenAPI, standard errors, session and grant checks, private Review evaluation. Prove revocation across actual service boundaries before release. |
| Service workspaces | Blocked by external dependencies | See SERVICE-INTEGRATION.md for caller identities, permitted operations and denial tests. |
| Web authentication and administration | Implemented but partially verified | Login, visibility controls, enrollment and challenge, activation, forgot and reset, protected routes, role navigation, form feedback, loading, denial and error states. Browser tests include desktop and mobile layouts and isolated previews. Complete manual keyboard, screen reader, device and live API testing. |

## Acceptance sequence

1. Validate existing v1 clients against a disposable joined environment. Use configured web origin, explicit CORS, API mode and bearer headers. Check status and error DTOs, MFA transitions, subject isolation, stale sessions and direct navigation. Keep Company IDs separate from internal UUIDs. No additional schema or endpoint is needed for these checks.
2. Resolve the P0 catalog and scope decisions, then verify service integrations with each owner. Reject cross-pair access, credential substitution, stale permissions and dependency outages. Keep preview data outside live routes.
3. Review P1 changes in RELEASE-DECISIONS.md. Bind existing pages to approved DTOs only. Require conflict, invalid input, denial, rollback, audit privacy and accessible empty-state tests for each write or read. Unspecified fields, grants, identifiers and storage changes remain owner decisions.
4. Run the full five-role journey including actual delivery, MFA where required, logout and revocation. Cloud deployment is deferred. Hosting, certificate and secret management, monitoring, rollback and restore evidence require operational approval. No hosting-specific API or migration is assumed.

## Local checks

Backend passed 114 unit, 79 ordinary HTTP, 69 separately gated PostgreSQL, one starter and two relay tests. Type checks, migration verification, build and handoff checks passed. Lint reported one unbound-method warning in review-guard.spec.ts. Web passed 666 unit tests and 31 preview checks. Chromium passed 163 of 166 on the first run. All 14 scenarios in the three affected files passed unchanged on rerun. Both production dependency audits reported zero findings after the web dependency update.
