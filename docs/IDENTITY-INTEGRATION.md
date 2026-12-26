# TeaLeaf Identity integration handoff • 24 December 2026

Current custom service, REST v1. Use [the checked-in OpenAPI document](../identity.openapi.json) for exact field types, required fields and unions. The v2 and mTLS prototypes are isolated tests, absent from bootstrap. Planning documents are not deployed contracts.

## Handoff 1.2

Read [service decisions and registry](SERVICE-INTEGRATION.md), [Review provisioning](REVIEW-PROVISIONING.md), [Mobile and Capture lab](MOBILE-CAPTURE-LAB.md), [current reads](IDENTITY-READS.md), [consolidated decisions](RELEASE-DECISIONS.md) and [validation](RELEASE-STATUS.md). Only v1 is available. Approval decisions A, B and C remain open.

## Local connection and trust

Base http://127.0.0.1:3001 or http://localhost:3001 on the Windows host. Nest listens on IPv4 loopback. GET /api/v1/health and /api/v1/health/database returned 200. Development Swagger lives at /api/docs. CORS accepts the exact http://localhost:5173 origin with Content-Type, Authorization and X-Correlation-Id and GET, POST, PUT, DELETE, OPTIONS. No browser service key. A phone, container or other machine cannot use its own localhost to reach this service. For a trusted Android emulator use adb reverse tcp:3001 tcp:3001 and a development-only HTTP policy. Use approved HTTPS routing for shared environments. Production rejects insecure requests. No shared deployment verified.

## Authentication and session contract

Relative to /api/v1/auth. JSON requests. POST login takes companyUserId (up to 64 characters), password (up to 256), application (web by default, or mobile) and optional enrollmentAuthorization for approved Administrator setup. Company User ID is the login name. Never use email as the login identifier.

| Application | Roles | Login result |
|---|---|---|
| web | SUPERVISOR, DISEASE_EXPERT, REPORTING_USER | LoginResponseDto |
| web | ADMINISTRATOR | MFA challenge, enrollment or 403 requiring independent grant |
| mobile | FIELD_WORKER only | LoginResponseDto |

LoginResponseDto has accessToken, tokenType Bearer, expiresIn seconds, and user with id UUID, companyUserId, fullName and role. Protect the bearer in memory or OS secure storage. Do not log request or response bodies. A challenge grants no session.

* mfa_required gives challenge.challengeId. POST mfa/verify with challengeId and six-digit code returns LoginResponseDto.
* MFA_ENROLLMENT_AUTHORIZATION_REQUIRED requires an independent operator identity check and initial grant. Repeat login with enrollmentAuthorization. mfa_enrollment_required gives enrollment.enrollmentId. POST mfa/enrollment/start with enrollmentId for qrCodeImage, setupKey and accountLabel. POST mfa/enrollment/confirm with enrollmentId and code gives session and one-time-display recoveryCodes. Store these privately offline.
* POST mfa/recover with companyUserId, password and one unused recoveryCode returns new enrollment, never a login session. Complete enrollment again. Operator reset remains separate.
* POST activation/verify with activationToken returns userId, companyUserId, fullName, requiresMfaEnrollment. Each successful inspection increments the bounded attempt counter. POST activation/complete with activationToken and newPassword (12–256 characters) returns status activated. It consumes the proof and establishes the Argon2id password without signing in. The configured activation lifetime is bounded at 24 hours.
* POST password/forgot with companyUserId returns recoveryId, codeExpiresAt, resendAvailableAt without confirming account existence. POST password/recovery/verify with recoveryId and six-digit code within ten minutes returns resetToken and expiresAt. POST password/reset with resetToken and newPassword within five minutes returns 204. Authenticated POST password/change with currentPassword and newPassword returns 204. Reauthenticate after password changes.
* GET me resolves the current public user. GET authorization-context returns userId, sessionId, role, authorizationVersion, expiresAt, authenticationMethods, permissions and grants. GET sessions lists the caller's active id, createdAt and expiresAt. DELETE sessions/{sessionId}, POST logout and POST logout-all return 204. Sessions have no device fingerprint or remote device wipe capability. No refresh endpoint exists. Reauthenticate on invalid or expired credentials.
* 400 malformed, 401 invalid credentials, wrong application, stale session or proof, 403 missing independent authorization or denied access, 410 unavailable MFA challenge, 429 throttled, 503 unavailable. MFA errors may use error.code, message and correlationId. Do not assume all errors share that envelope. Never retry an ambiguous write automatically.

## Token and session checks

Verified development configuration and JwtTokenService.issue agree on HS256, issuer tealeaf-identity-dev, web audience tealeaf-client-dev and mobile audience tealeaf-client-dev-mobile. JWT_ACCESS_TOKEN_TTL is 900 seconds in the local configuration. The isolated Jest environment uses 60. Use expiresIn and exp from the actual issuance. No real employee token was requested for this verification.

Claims are iss, aud, sub (internal user UUID), iat and exp (Unix seconds), sid (session UUID), jti (token UUID), version (positive authorization version), amr ([pwd] or [pwd, otp]) and mfaVersion only for Administrator assurance. No role, company ID or assignment claims. The verifier restricts issuer, audiences and algorithm, rejects future iat and excessive lifetime and sets no clock tolerance. Keep clocks synchronized. The DB checks active state, role, session ownership, revocation, expiry and current authorization version. Password, role and active-state changes advance the version. Grant changes can invalidate existing sessions. A decoded token is never an authorization decision.

Only Identity reads the symmetric JWT_SECRET from protected configuration. There is no JWKS, public verification key, key ring or overlapping rotation. Never distribute the signing secret. Replacement invalidates signatures from the old key. Consumers forward the bearer to the approved Identity operations and enforce their own business rules.

## Review service only

POST /api/v1/internal/authorization/evaluate requires the delegated Authorization Bearer header and X-Review-Service-Key. REVIEW_SERVICE_KEY must be a distinct random 32-byte base64url value, independently provisioned to Identity and Review through a private secret channel, with no padding or reuse of JWT/MFA material. Restart through operations after authorized provisioning. Direct loopback is required outside production and HTTPS in production. The current development instance returned 503 with integration disabled. Do not borrow the key for another service.

JSON body uses permission plus four UUID strings estateId, divisionId, workspaceEstateId, workspaceDivisionId. Use the stored resource pair and server-validated workspace pair. The pairs must match exactly. Only review.queue.read_scoped and review.details.read are active for a SUPERVISOR with a live matching assignment and unexpired, unrevoked matching grant. Queue permission never grants detail or history access.

200 returns allowed true, permission, userId, sessionId, role, authenticationMethods, authorizationVersion, expiresAt, estateId and divisionId. Check the returned identifiers and current expiry. There is no allowed false response or detailed denial reason. An unavailable key returns 503 before bearer validation. Invalid service identity returns 403, invalid session 401, invalid UUID or unsupported permission 400 after authentication, missing grant, wrong role, wrong workspace or unknown valid pair 403. Database failures fail closed. Review must establish resource existence and business eligibility itself. Treat timeout, non-200 and malformed replies as no authorization. Never cache an allow across revocation.

## Ownership and integration gates

Identity owns users.id, company_user_id (USR-…), estate and division UUIDs and their public codes (EST-… and DIV-…). Use internal UUIDs for v1 evaluation and management, not public codes. Never derive UUIDs from suffixes. Resolve a division in its estate. The public identifier directory is internal. No general lookup API exists. Identity owns roles, account state and grants. Resource ownership stays with each consuming service.

| Consumer | Ready contract | Blocking decision |
|---|---|---|
| Shared Web | Authentication, profile, context, directory, details, statistics, create, status, revoke and Supervisor Review grants | Profile writes, audit and organizational CRUD lack endpoints |
| Mobile | FIELD_WORKER authentication and self session APIs | Device connectivity and Capture authorization require separate verification |
| Review | v1 pair evaluator tested in isolation | Provision independent credential and valid Supervisor assignments before shared integration |
| Capture | User identity via me | capture.observation.submit is catalogued only. No active caller contract |
| Cases | Authenticated user identity | No Cases evaluator permissions or caller contract |
| Analytics | Authenticated user identity | Catalogue entries have no active v1 evaluator or export authorization |

## Synthetic integration run

1. In identity-service run npm run check:migrations, npm test -- --runInBand and npm run test:postgres with Docker running. The runner uses an ephemeral PostgreSQL container and separate roles. It refuses the known shared ports for the synthetic suite. No development accounts are needed.
2. tests/mfa-postgres.e2e-spec.ts starts Nest with an isolated database, temporary keys and injected in-memory delivery. It creates synthetic users through the accounts API, consumes their proofs privately and verifies all five roles, login restrictions, MFA and Review decisions. Add fixtures only in the isolated harness. Never copy its keys, challenges or passwords to another environment.
3. For a shared lab use a separate empty database and approved operator bootstrap, new environment-only secrets and approved synthetic mailboxes on a non-forwarding capture sink. Create each user with POST /api/v1/accounts using a current MFA Administrator with identity.users.manage. Submit fullName, email and role only. Record the returned id and companyUserId. Never manually activate users. Complete real activation and MFA. Do not reuse employee identities.
4. For Supervisor testing, use an existing valid lab estate and division. GET /api/v1/accounts/{id}/review-grants, then PUT the returned version and complete grants array with permission, estateId, divisionId and optional future ISO expiresAt. This replaces the set. Reauthenticate after changes. Exercise exact allow, mismatched pair denial and revocation. Never log sensitive headers.
5. Use an isolated database for expiry, password reset, suspension, revocation and restart tests. Do not send lab email via the private Gmail relay. The browser suite uses synthetic intercepted HTTP where indicated. A separate consumer integration run is required before release.
