# Identity v1 route and DTO registry

See [OpenAPI](../identity.openapi.json) for field constraints, authentication and path parameters. A dash means no JSON schema was declared. Readiness 503 returns status unhealthy and database disconnected.

| Method and path | JSON input | Documented status and response |
|---|---|---|
| GET / | - | 200 - |
| GET /api/v1/health | - | 200 - |
| GET /api/v1/health/database | - | 200 -, 503 inline |
| POST /api/v1/auth/login | MfaLoginDto | 200 LoginResponseDto / MfaChallengeResponse / MfaEnrollmentResponse, 400 -, 401 -, 403 MfaErrorResponse, 429 -, 503 - |
| GET /api/v1/auth/me | - | 200 PublicUserDto, 401 -, 503 - |
| POST /api/v1/auth/mfa/verify | MfaVerifyDto | 200 LoginResponseDto, 400 -, 401 MfaErrorResponse, 410 MfaErrorResponse, 429 MfaErrorResponse, 503 - |
| POST /api/v1/auth/mfa/enrollment/start | MfaEnrollmentDto | 200 MfaSetupResponse, 400 -, 401 MfaErrorResponse, 410 MfaErrorResponse, 429 MfaErrorResponse, 503 - |
| POST /api/v1/auth/mfa/enrollment/confirm | MfaConfirmDto | 200 MfaConfirmationResponse, 400 -, 401 MfaErrorResponse, 410 MfaErrorResponse, 429 MfaErrorResponse, 503 - |
| POST /api/v1/auth/mfa/recover | MfaRecoveryDto | 200 MfaEnrollmentResponse, 400 -, 401 MfaErrorResponse, 410 MfaErrorResponse, 429 MfaErrorResponse, 503 - |
| GET /api/v1/auth/sessions | - | 200 object[] |
| POST /api/v1/auth/logout | - | 204 - |
| POST /api/v1/auth/logout-all | - | 204 - |
| DELETE /api/v1/auth/sessions/{sessionId} | - | 204 - |
| POST /api/v1/auth/activation/verify | Invitation | 200 InvitationResult, 400 -, 401 -, 429 -, 503 - |
| POST /api/v1/auth/activation/complete | Complete | 200 object, 400 -, 401 -, 429 -, 503 - |
| POST /api/v1/auth/password/forgot | Forgot | 200 RecoveryResult, 400 -, 401 -, 429 -, 503 - |
| POST /api/v1/auth/password/recovery/verify | Verify | 200 ResetResult, 400 -, 401 -, 429 -, 503 - |
| POST /api/v1/auth/password/reset | Reset | 204 -, 400 -, 401 -, 429 -, 503 - |
| POST /api/v1/auth/password/change | Change | 204 -, 400 -, 401 -, 429 -, 503 - |
| GET /api/v1/auth/authorization-context | - | 200 ContextResult, 401 -, 403 -, 503 - |
| POST /api/v1/internal/authorization/evaluate | Evaluation | 200 Decision, 401 -, 403 -, 503 - |
| GET /api/v1/accounts/{id}/review-grants | - | 200 ManagedGrants, 401 -, 403 -, 409 -, 503 - |
| PUT /api/v1/accounts/{id}/review-grants | GrantSet | 200 ManagedGrants, 401 -, 403 -, 409 -, 503 - |
| GET /api/v1/auth/profile | - | 200 SelfProfile |
| GET /api/v1/accounts | Directory query | 200 DirectoryPage |
| GET /api/v1/accounts/statistics | - | 200 AccountStatistics |
| GET /api/v1/accounts/{id} | - | 200 DirectoryEntry, 404 - |
| POST /api/v1/accounts | CreateAccount | 201 CreationResult, 401 -, 403 -, 409 -, 503 - |
| POST /api/v1/accounts/{id}/status | Status | 204 -, 401 -, 403 -, 409 -, 503 - |
| DELETE /api/v1/accounts/{id}/sessions | - | 204 -, 401 -, 403 -, 409 -, 503 - |

## JSON fields

Question marks indicate optional fields in the snapshot.

- **PublicUserDto** — id (string), companyUserId (string), fullName (string), role (string)
- **LoginResponseDto** — accessToken (string), tokenType (string), expiresIn (number), user (PublicUserDto)
- **MfaChallengeResponse** — status (string), challenge (object)
- **MfaEnrollmentResponse** — status (string), enrollment (object)
- **MfaLoginDto** — companyUserId (string), password (string), application? (string), enrollmentAuthorization? (string)
- **MfaErrorResponse** — error (object)
- **MfaVerifyDto** — challengeId (string), code (string)
- **MfaEnrollmentDto** — enrollmentId (string)
- **MfaSetupResponse** — qrCodeImage (string), setupKey (string), accountLabel (string)
- **MfaConfirmDto** — enrollmentId (string), code (string)
- **MfaConfirmationResponse** — session (LoginResponseDto), recoveryCodes (string[])
- **MfaRecoveryDto** — companyUserId (string), password (string), recoveryCode (string)
- **Invitation** — activationToken (string)
- **InvitationResult** — userId (string), companyUserId (string), fullName (string), requiresMfaEnrollment (boolean)
- **Complete** — newPassword (string), activationToken (string)
- **Forgot** — companyUserId (string)
- **RecoveryResult** — recoveryId (string), codeExpiresAt (string), resendAvailableAt (string)
- **Verify** — recoveryId (string), code (string)
- **ResetResult** — resetToken (string), expiresAt (string)
- **Reset** — newPassword (string), resetToken (string)
- **Change** — newPassword (string), currentPassword (string)
- **ContextGrant** — permission (string), estateId (string), divisionId (string), expiresAt (string), revokedAt (string)
- **ContextResult** — userId (string), sessionId (string), role (string), authorizationVersion (number), expiresAt (string), authenticationMethods (string[]), grants (ContextGrant[]), permissions (string[])
- **Evaluation** — permission (string), estateId (string), divisionId (string), workspaceEstateId (string), workspaceDivisionId (string)
- **Decision** — userId (string), sessionId (string), role (string), authorizationVersion (number), expiresAt (string), authenticationMethods (string[]), allowed (boolean), permission (string), estateId (string), divisionId (string)
- **EffectiveGrant** — permission (string), estateId (string), divisionId (string), expiresAt (string)
- **ManagedGrants** — version (number), grants (EffectiveGrant[])
- **ReviewItem** — estateId (string), divisionId (string), permission (string), expiresAt? (string)
- **GrantSet** — version (number), grants (ReviewItem[])
- **CreateAccount** — fullName (string), email (string), role (string)
- **CreationResult** — id (string), companyUserId (string), status (string)
- **Status** — status (string)

[Read DTOs, query validation, filters and ordering](../docs/IDENTITY-READS.md) cover SelfProfile, DirectoryPage, DirectoryEntry and AccountStatistics.

## Access and interpretation

All paths include the version prefix except the starter root. The development Swagger UI is outside this registry. Protected routes include self profile, current user, session controls, password change, authorization context, internal evaluation and all account operations. Internal evaluation additionally requires X-Review-Service-Key and a delegated Web bearer. Its allowed boolean is Review-specific. Never call it from a frontend.

The table reports declared OpenAPI statuses. Guard and validation failures can also return 401, 403 or 400 even where an operation declares only success. Session list entries carry id, createdAt and expiresAt. The generic challenge and enrollment objects contain challengeId and enrollmentId respectively. See [client handling](../docs/FRONTEND.md). No versioned refresh, account list, filtering or pagination endpoint exists.

The live development document matched all snapshot paths and components. Removing just the documented readiness 503 reproduced the source package snapshot. No incompatible API change is proposed.
