# Web integration review

For direct development use VITE_DATA_SOURCE=api and VITE_IDENTITY_API_URL=http://localhost:3001. Align the API port explicitly with PORT. Older examples use 3000. Set WEB_APP_ORIGIN to the exact browser origin such as http://localhost:5173. Fixture mode cannot verify live authorization. Never put server secrets in Vite settings.

See [the API inventory](../contracts/V1-REGISTRY.md) and [profile and directory integration](IDENTITY-READS.md). Paths below are relative to /api/v1.

1. POST /auth/login with companyUserId and password. Web is the default application. FIELD_WORKER uses Mobile. Handle all three 200 variants from the [registry](../contracts/V1-REGISTRY.md).
2. Only establish a session after receiving credentials. Complete challenges through /auth/mfa/verify. Enrollment requires separate operator authorization, start and confirmation. Show recovery codes privately once. Never persist setup material in browser logs.
3. Send the bearer to /auth/me. POST /auth/logout to invalidate the session or /auth/logout-all for all sessions. Expect 204. Clear local state and surface any unconfirmed server logout.
4. Handle ordinary Nest errors and nested MFA errors per operation. Distinguish validation 400, authentication 401, authorization 403, conflict 409, expiry 410, throttling 429 and unavailable 503. Never infer a grant from an error.

Keep internal UUIDs for v1 user, session and Review references where declared. Treat public USR-, EST- and parent-qualified DIV- values as opaque. USR sequence padding has a minimum of three digits. Avoid fixed-width client validation. See [role requirements](ARCHITECTURE.md) before displaying protected actions. No approved public-subject cutover or Capture access follows from this review.

## API handover for Web and Mobile

Use http://127.0.0.1:3001/api/v1 on the development host for both applications. Loopback on a handset addresses that handset. Use an approved local tunnel or a separately approved HTTPS endpoint for device testing. No network-facing Mobile deployment is available. Do not expose database port 25432. Browser CORS permits the configured origin, GET, POST, PUT, DELETE and OPTIONS with Content-Type, Authorization and X-Correlation-Id. Service keys never belong in a client.

| Flow | Server contract | Client readiness |
| --- | --- | --- |
| Web sign-in | POST /auth/login with companyUserId, password and optional application web | Supervisor verified on disposable instance |
| Worker | The same route requires application mobile for FIELD_WORKER | Server authentication available. Device and Capture authorization blocked |
| Administrator | Web sign-in may return mfa_required or mfa_enrollment_required | Web challenge, recovery and enrollment implemented. Repeat live operator verification for each new enrollment |
| Sessions | Bearer GET /auth/me and GET /auth/sessions | Profile, session list, individual and global logout verified |
| Administration | Explicit management permission plus Administrator MFA | Directory, details, statistics, creation, status, session revocation and Supervisor Review grants |
| Password lifecycle | Proof-based activation and reset, authenticated password change | Activation, recovery and password change are supported with configured delivery |

### Authentication state machine

Send JSON. A completed login carries accessToken, tokenType Bearer, expiresIn in seconds and user with id, companyUserId, fullName and role. Keep tokens in memory where possible. Use platform-protected storage if Mobile persistence is approved. Never decode claims to grant a capability. Web uses JWT_AUDIENCE and Mobile appends -mobile. JWT_ACCESS_TOKEN_TTL defaults to 900 seconds and cannot exceed 3600. No v1 refresh route exists. On expired or invalid session clear authenticated state and sign in again.

- For mfa_required send challenge.challengeId as challengeId and the six-digit string code to POST /auth/mfa/verify. Use the returned login result.
- For initial enrollment, the login page displays a masked, in-memory-only grant field only after the backend returns `MFA_ENROLLMENT_AUTHORIZATION_REQUIRED` for valid credentials. It submits `enrollmentAuthorization` with those credentials, clears the value on submission/cancel/navigation, and does not store it in Web Storage or a URL. Send enrollment.enrollmentId as enrollmentId to POST /auth/mfa/enrollment/start. Treat qrCodeImage, setupKey and accountLabel as nullable and sensitive. Confirm at POST /auth/mfa/enrollment/confirm with enrollmentId and code. Use session as the login result. Present recoveryCodes once for private offline storage.
- POST /auth/mfa/recover takes companyUserId, password and recoveryCode and returns a new enrollment flow. Never treat the response as a completed login.
- Pass Authorization with the Bearer scheme on protected routes. DELETE /auth/sessions/{sessionId} ends an owned session. A 204 has no JSON body. Clear authenticated caches on logout and invalidate cached capabilities after grant changes.

### Activation and recovery

POST /auth/activation/verify takes activationToken and returns userId (internal UUID), companyUserId (sign-in ID), fullName and requiresMfaEnrollment. Display the name and companyUserId only. Older responses without companyUserId should display just the name. POST /auth/activation/complete takes activationToken and newPassword. Check requiresMfaEnrollment from verification before planning the next login. The example activation lifetime is 1,440 minutes. POST /auth/password/forgot takes companyUserId. When delivery is enabled, honor recoveryId, codeExpiresAt and resendAvailableAt. POST /auth/password/recovery/verify takes recoveryId and code. Exchange the ten-minute code for a five-minute resetToken. POST /auth/password/reset takes resetToken and newPassword. POST /auth/password/change requires a bearer, currentPassword and newPassword. Require 12 through 256 characters for new passwords. Request fresh authentication after password changes. Do not put proofs in analytics or exception reports.

### Navigation and administration

Read GET /auth/authorization-context with the current bearer. Use permissions and active grants to limit navigation. Backend checks remain authoritative. Show administration only for a current MFA Administrator with identity.users.manage. POST /accounts takes fullName, email and role. Expect 201 only when delivery is configured. POST /accounts/{id}/status accepts active, suspended or deactivated as status. DELETE /accounts/{id}/sessions revokes the target's sessions.

For Supervisor review-grants use GET then PUT with the current version and the complete grants array (maximum 100). Keep estateId and divisionId together. Use each Review permission separately. Refetch on 409 before editing. No self-grants. Do not infer access for Experts, Reporting Users or Workers from a role label. There is no v1 account search, pagination or filter contract.

Parse statusCode and message for ordinary errors. MFA errors may instead carry error.code, error.message and error.correlationId. A challenge 401 can mean an invalid code. A protected-resource 401 requires reauthentication. Stop on 403, restart expired proofs on 410, honor throttling on 429 and fail closed on 503. Never automatically replay uncertain writes.

### Local verification

Use the [disposable test guide](TESTING.md) first. For an approved development instance check GET /health/database, verify the exact allowed browser origin, sign in with a disposable identity, inspect /auth/me, revoke the session and expect 401 on reuse. Exercise denial with an unprivileged account. Never use an existing personal Administrator. Real browser and Mobile sign-off remain pending.

## Create User

`POST /api/v1/accounts` requires a current Web Administrator session with mandatory MFA completed and the explicit `identity.users.manage` permission. Use `Authorization: Bearer <accessToken>` and a JSON object containing only `fullName`, `email`, and `role`. All three are required. Names are trimmed and limited to 150 characters. Email is trimmed, lowercased, validated, and limited to 255 characters. A normalized email can belong to only one account, including pending and deactivated accounts.

| Frontend field or result | Live API mapping |
| --- | --- |
| `fullName`, `email`, `role` | Send as same-named request fields using the backend enum. |
| Phone, employee ID, preferred language, personal details, reporting lines and other role details | Unsupported in this request. |
| Status, estates, divisions and scope | Omit from the request. Creation sets status to `pending`; no assignments are created. Review grants are a separate authorized operation for Supervisors. |
| Saved user identifier | Display response `companyUserId`. The UUID in `id` is the identifier for management routes. |
| Activation and delivery | A 201 returns `{ id, companyUserId, status: "pending" }` after the delivery adapter accepts the invitation for sending. It does not confirm inbox receipt or return a delivery-status field. |

All five roles use the same three creation fields and permission check. An additional Administrator remains pending until activation and must subsequently complete the independent operator MFA authorization and enrollment procedure. The first Administrator remains operator-bootstrapped. Supervisors, Disease Experts and Reporting Users use Web login. Field Workers remain Mobile-only.

The transaction records an inactive account, a time-limited single-use activation proof stored as a digest, and a create audit event. Activation creates the user's usable Argon2id password through the existing activation endpoint. A delivery rejection follows the existing compensation policy: deactivate the account, consume outstanding proofs, record the deactivation and return an error. The conflicting email remains reserved. No generic reissue endpoint is available.

| HTTP status | Existing error behavior |
| --- | --- |
| 400 | Request validation failure, including unknown fields, invalid role or invalid email |
| 401 | Missing, invalid or expired session |
| 403 | Caller lacks Administrator role or account-management authorization |
| 409 | Normalized email already registered |
| 503 | Database or delivery dependency failure, with the existing generic response |

The Create User form submits three fields and displays the Company User ID. Restricted mode may return 400 ACTIVATION_RECIPIENT_DENIED before allocation. Delivery failure may return 503 ACTIVATION_DELIVERY_FAILED after creation and compensation. Treat uncertain delivery as requiring investigation before retry. Rate limiting returns 429. Apply the complete verified migration chain before using the service. See [delivery modes](REGISTRATION-DELIVERY.md).

To verify manually, use a disposable PostgreSQL test environment, a synthetic authorized Administrator, and an explicitly allowlisted synthetic recipient. Submit the three-field JSON, check the returned public ID and pending status, and verify that retrying with equivalent email casing returns 409. Complete the invitation through the existing activation endpoints. Run `npm run test:postgres` for coverage without sending email to a real recipient.
