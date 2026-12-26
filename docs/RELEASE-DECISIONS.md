# Identity release decisions, 25 December 2026

**One proposal for approval.** Nothing below grants authority or changes a deployed contract. These proposals require separate approval. The four implemented GET routes in IDENTITY-READS.md are already approved. They are excluded from this request.

## P0. Organization directory and assignments

Approve an additive catalog and exact-pair assignment contract under /api/v1. Require a current web Administrator with password and OTP, identity.users.manage and an explicit additional identity.organization.manage grant for these new operations. This proposed grant is absent by default, unavailable for self-grant and provisioned only by a separately audited operator. Do not backfill Administrators. No implicit Review, Cases, Analytics or Capture authority. Keep existing Review grant behavior and restrict it to its two keys.

| Route | Request | Result |
|---|---|---|
| GET /estates and /estates/{id} | List query or UUID | List or Estate |
| POST /estates | name, region, status, reason | Estate with assigned code |
| PUT /estates/{id} | name, region, status, version, reason | Estate |
| GET /divisions and /divisions/{id} | List may filter by estateId | List or Division |
| POST /divisions | estateId, name, status, reason | Division with assigned code |
| PUT /divisions/{id} | name, status, version, reason | Division with immutable parent |
| GET /accounts/{id}/assignments | UUID | version, pairs of estateId and divisionId with public codes |
| PUT /accounts/{id}/assignments | version, reason, pairs of estateId and divisionId | Complete new version and pairs |
| GET /accounts | Optional additional estateId and divisionId filters for organization managers | Existing page filtered by exact assignments |

Estate fields are id, code, name, region, status, version, divisionCount. Division fields are id, code, estateId, estateCode, name, status, version. Codes are immutable. Allocate estate codes from the existing dedicated estate sequence and division codes from a dedicated allocator, after owner agreement on public formatting. Never use the user sequence. Resolve legacy missing names explicitly. Counts for observations, diagnoses or verified captures need authorized owner projections and stay unavailable. Do not infer a primary supervisor or expert from membership.

Use UUIDs for internal references. Lists return items and total, page 1 to 1000000, pageSize 1 to 100 default 25, literal search up to 150 characters, status active or inactive, sort name or code with UUID tiebreaker and asc or desc direction. Require trimmed names 1 to 150 characters, region 1 to 100, reason 1 to 500, positive integer versions, strict bodies and no unknown properties. Reject duplicate active pairs and lists above 100. Return 400 for invalid input, 401 for expired authentication, 403 for insufficient authority, 404 for missing authorized resources, 409 for version, dependency or uniqueness conflict and 503 for unavailable dependencies.

Use the original scope tree and expand an estate selection into an explicit confirmed snapshot of divisions. New divisions never inherit grants automatically. Block inactive parents and mismatched parent-child pairs. Lock actor, target, catalogs and assignments in deterministic order. Reject self, Administrator targets and inactive targets for new assignments. Removing a pair revokes associated grants in the same transaction. Record actor, reason, safe change summary and resulting version. Advance authorization version monotonically and invalidate affected sessions. Enforce active status also on existing Review grant creation and evaluation. Block deactivation of populated estates or assigned divisions until dependent associations are transferred. No destructive delete. Keep historical rows.

Proposed additive schema work includes estate name, region, lifecycle status, version, division name, status and version, public code allocation, unique active assignment constraint following duplicate inspection, management audit event types and restricted operator grant support. Preserve the composite foreign key. Restrict writes to approved operations. Rehearse rollback, duplicate allocation, concurrent transfers, stale versions, audit failure and unauthorized direct writes in isolation.

## P1. Identity and personal data

| Proposal | Permission and DTO | Storage and validation |
|---|---|---|
| GET /roles and /roles/{role} | Current MFA management guard. Return role, application, mfaRequired, eligible keys with lifecycle and scope type | Read the closed domain catalog. Never equate eligibility and grants |
| PUT /accounts/{id}/role | MFA management plus proposed identity.roles.manage, role, version, reason | Non-Administrator to non-Administrator only. Block self and incompatible assignments. Clear incompatible grants, revoke sessions, audit. Never change Administrator membership via this route |
| PUT /auth/profile | Self only, fullName, phone, preferredLanguage, version | Add versioned personal fields. Validate trimmed name, supported language and normalized phone. Email, role, staff ID and credentials excluded |
| PUT /accounts/{id}/staff | MFA management plus proposed identity.staff.manage, employeeId, version, reason | Unique normalized staff ID. No NIC, DOB or sensitive role-specific data until privacy review |
| GET /auth/login-history | Authenticated self, page >= 1, pageSize 1 to 50 default 20 | Return items of signedInAt, page, pageSize, total, newest retained session starts first with internal stable tie order. No other-user selector, session ID, token, IP or invented device information |
| GET and PUT /auth/notification-preferences | Self only, reviewEscalations, deviceSessionAlerts, weeklySummary, version | Store only supported per-user booleans, restrict by role, separate from mandatory security messages. No delivery authorization |
| GET /audit-events | MFA management plus proposed identity.audit.read, time range up to 31 days, event type, actor or target Company User ID, cursor and limit 1 to 100 | Allowlisted projection of timestamp, actor, target, action and outcome where recorded. Redact private audit payloads, proofs, reasons and secrets. Keyset pagination, immutable source and audited reads |
| GET /settings, GET /settings/history, PUT /settings/draft, POST /settings/publish | MFA management plus proposed identity.settings.manage, version, reason, validated document or draftId | Versioned draft, immutable publication history and conflict detection. Limit initial settings to display language, date format and timezone. No changes to MFA, authentication, mail, feature enforcement or other services |

All proposed grants require explicit independent provisioning and matching audit constraints. No generic permission-table writer. Reject unauthorized fields, self-escalation and stale requests. Require privacy approval for retention and visibility. Profile updates must not authorize changes to the sign-in email. Test subject substitution, two-account cache isolation, missing MFA, stale and revoked sessions, conflicting writes, role transfers, audit redaction and historical pagination.

## P0. Cross-service gates

Approve owner review and isolated implementation of the service decisions in SERVICE-INTEGRATION.md, with the following limits.

1. Provision a Review-only development service identity jointly with Review operations after secure store locations and rotation ownership are confirmed. Keep the current v1 header contract. Validate independent queue and detail access with synthetic assigned users.
2. For Capture, Cases and Analytics, ratify separate private workload identities, caller-specific operation allowlists, a private evaluator and exact public-code mapping. Use individually issued mTLS identities in the proposed v2 design. Keep the existing v1 token algorithm private to Identity. No general bearer introspection or shared secrets. Require service-owner and security agreement before enabling each caller.
3. Capture starts with submit only, subject to registered device binding and worker grant approval. Cases needs owner-defined list, detail and diagnosis keys, live assignment and version rules. Analytics requires explicit Reporting User bindings and whole-estate export checks. Mobile is a client, never a trusted service. Keep all these decisions disabled until acceptance tests pass.
4. Integrate the owner Cases branch only after repository review and explicit merge authorization. Obtain the maintained Mobile repository and dashboard. Require observation workspace and reporting service endpoints with scoped responses before enabling protected data or additional sidebar actions.

## Approval boundary

One project-owner decision can authorize implementation and isolated testing of these proposed changes. Require separate review of exact migration artifacts and backup evidence before application, and explicit authorization for any actual grants, credential issuance, account edits, merges, deployments or real mail. No production changes are proposed.
