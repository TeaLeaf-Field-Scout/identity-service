# Identity v1 operation registry

The 64 registered operations below supersede the historical 26-operation inventory. See [OpenAPI](../identity.openapi.json) for DTO types, validation, parameters and response details. Optional fields use ?. Status-only entries without a body schema indicate undocumented content or an empty response. Guard failures may also return 401 or 403, invalid input 400, conflicts 409 and unavailable dependencies 503. No refresh endpoint. Self requires a current owner bearer. Public flows still require operation-specific credentials or proofs. Login may return an MFA challenge or enrollment reference before session issuance.

M requires an active Administrator bearer with current MFA and identity.users.manage. S adds identity.staff.manage, R identity.roles.manage, O identity.organization.manage, A identity.audit.read and F identity.settings.manage. Directory geography filters also require O. Review evaluation needs its independent service credential and delegated user bearer. No other service is authorized by that credential. Registration in Swagger does not imply enabled downstream integration.

| Operation | Access | Parameters and body | Responses | Status |
|---|---|---|---|---|
| GET / | Public | - | 200  | Probe |
| GET /api/v1/health | Public | - | 200  | Probe |
| GET /api/v1/health/database | Public | - | 200 , 503 status, database | Probe |
| POST /api/v1/auth/login | Public flow | MfaLoginDto | 200 LoginResponseDto or MfaChallengeResponse or MfaEnrollmentResponse, 400 Invalid request data, 401 Invalid credentials, 403 MfaErrorResponse, 429 Too many login attempts, 503 Authentication unavailable | Registered |
| GET /api/v1/auth/me | Self | - | 200 PublicUserDto, 401 Invalid token or unavailable account, 503 Authentication unavailable | Registered |
| POST /api/v1/auth/mfa/verify | Public flow | MfaVerifyDto | 200 LoginResponseDto, 400 Invalid request data, 401 MfaErrorResponse, 410 MfaErrorResponse, 429 MfaErrorResponse, 503 Authentication unavailable | Registered |
| POST /api/v1/auth/mfa/enrollment/start | Public flow | MfaEnrollmentDto | 200 MfaSetupResponse, 400 Invalid request data, 401 MfaErrorResponse, 410 MfaErrorResponse, 429 MfaErrorResponse, 503 Authentication unavailable | Registered |
| POST /api/v1/auth/mfa/enrollment/confirm | Public flow | MfaConfirmDto | 200 MfaConfirmationResponse, 400 Invalid request data, 401 MfaErrorResponse, 410 MfaErrorResponse, 429 MfaErrorResponse, 503 Authentication unavailable | Registered |
| POST /api/v1/auth/mfa/recover | Public flow | MfaRecoveryDto | 200 MfaEnrollmentResponse, 400 Invalid request data, 401 MfaErrorResponse, 410 MfaErrorResponse, 429 MfaErrorResponse, 503 Authentication unavailable | Registered |
| GET /api/v1/auth/sessions | Self | - | 200 id, createdAt, expiresAt[] | Registered |
| POST /api/v1/auth/logout | Self | - | 204  | Registered |
| POST /api/v1/auth/logout-all | Self | - | 204  | Registered |
| DELETE /api/v1/auth/sessions/{sessionId} | Self | sessionId | 204  | Registered |
| POST /api/v1/auth/activation/verify | Public flow | Invitation | 200 InvitationResult, 400 Invalid request, 401 Invalid or expired authorization, 429 Attempt budget exceeded, 503 Dependency unavailable | Registered |
| POST /api/v1/auth/activation/complete | Public flow | Complete | 200 status, 400 Invalid request, 401 Invalid or expired authorization, 429 Attempt budget exceeded, 503 Dependency unavailable | Registered |
| POST /api/v1/auth/password/forgot | Public flow | Forgot | 200 RecoveryResult, 400 Invalid request, 401 Invalid or expired authorization, 429 Attempt budget exceeded, 503 Dependency unavailable | Registered |
| POST /api/v1/auth/password/recovery/verify | Public flow | Verify | 200 ResetResult, 400 Invalid request, 401 Invalid or expired authorization, 429 Attempt budget exceeded, 503 Dependency unavailable | Registered |
| POST /api/v1/auth/password/reset | Public flow | Reset | 204 , 400 Invalid request, 401 Invalid or expired authorization, 429 Attempt budget exceeded, 503 Dependency unavailable | Registered |
| POST /api/v1/auth/password/change | Self | Change | 204 , 400 Invalid request, 401 Invalid or expired authorization, 429 Attempt budget exceeded, 503 Dependency unavailable | Registered |
| GET /api/v1/auth/authorization-context | Self | - | 200 ContextResult, 401 Invalid session, 403 Insufficient authority, 503 Dependency unavailable | Registered |
| POST /api/v1/internal/authorization/evaluate | Review + bearer | X-Review-Service-Key, Evaluation | 200 Decision, 401 Invalid session, 403 Insufficient authority, 503 Dependency unavailable | Conditional service |
| GET /api/v1/accounts/{id}/permissions | M+R | id | 200 AssignedPermission[], 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/roles | M | - | 200 RoleInfo[], 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/roles/{role} | M | role | 200 RoleInfo, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/estates | M+O | page?, pageSize?, search?, status?, sort?, direction? | 200 EstateResultPage, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| POST /api/v1/estates | M+O | EstateInput | 201 EstateResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/estates/{id} | M+O | id | 200 EstateResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/estates/{id} | M+O | id, EstateEdit | 200 EstateResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/divisions | M+O | page?, pageSize?, search?, status?, sort?, direction?, estateId? | 200 DivisionResultPage, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| POST /api/v1/divisions | M+O | DivisionInput | 201 DivisionResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/divisions/{id} | M+O | id | 200 DivisionResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/divisions/{id} | M+O | id, DivisionEdit | 200 DivisionResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/accounts/{id}/assignments | M+O | id | 200 Assignments, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/accounts/{id}/assignments | M+O | id, AssignmentInput | 200 Assignments, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/accounts/{id}/assignments/history | M+O | id, page?, pageSize? | 200 MembershipHistoryPage, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/accounts/{id}/staff | M+S | id | 200 StaffResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/accounts/{id}/staff | M+S | id, StaffInput | 200 StaffResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/accounts/{id}/role | M+R | id | 200 RoleResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/accounts/{id}/role | M+R | id, RoleInput | 200 RoleResult, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/audit-events | M+A | page?, pageSize?, search?, event?, actor?, target?, since?, until? | 200 AuditLinePage, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/settings | M+F | - | 200 Settings, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/settings/history | M+F | page?, pageSize? | 200 RevisionPage, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/settings/draft | M+F | Draft | 200 Saved, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| POST /api/v1/settings/publish | M+F | Publish | 201 Saved, 400 Invalid request, 401 Invalid session, 403 MFA and explicit management grants required, 404 Missing resource, 409 Version, dependency or uniqueness conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/auth/profile/details | Self | - | 200 PersonalResult, 400 Invalid request, 401 Session unavailable, 403 Not permitted, 409 Version conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/auth/profile | Self | PersonalInput | 200 PersonalResult, 400 Invalid request, 401 Session unavailable, 403 Not permitted, 409 Version conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/auth/profile | Self | - | 200 SelfProfile | Registered |
| GET /api/v1/auth/notification-preferences | Self | - | 200 Preferences, 400 Invalid request, 401 Session unavailable, 403 Not permitted, 409 Version conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/auth/notification-preferences | Self | Preferences | 200 Preferences, 400 Invalid request, 401 Session unavailable, 403 Not permitted, 409 Version conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/auth/login-history | Self | page?, pageSize? | 200 LoginHistory, 400 Invalid request, 401 Session unavailable, 403 Not permitted, 409 Version conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/auth/security-alerts | Self | page?, pageSize?, unread? | 200 AlertPage, 400 Invalid request, 401 Session unavailable, 403 Not permitted, 409 Version conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/auth/security-alerts/{id}/read | Self | id | 200 Receipt, 400 Invalid request, 401 Session unavailable, 403 Not permitted, 404 Alert unavailable, 409 Version conflict, 503 Dependency unavailable | Registered |
| GET /api/v1/auth/security-history | Self | page?, pageSize? | 200 SecurityHistory, 400 Invalid request, 401 Session unavailable, 403 Not permitted, 409 Version conflict, 503 Dependency unavailable | Registered |
| POST /api/v1/auth/user-id/forgot | Public flow | Address | 202 Uniform response for any valid address, 400 Invalid input or proof, 503 Contact service unavailable | Registered |
| POST /api/v1/auth/email-change/request | Self | ContactRequest | 204 Proofs sent to both mailboxes, 400 Invalid input or proof, 401 Session unavailable, 403 Verification failed, 429 Request limit reached, 503 Contact service unavailable | Registered |
| POST /api/v1/auth/email-change/confirm | Self | ContactProofs | 204 Address verified and sessions revoked, 400 Invalid input or proof, 401 Session unavailable, 409 Conflicting change, 503 Contact service unavailable | Registered |
| GET /api/v1/accounts | M | estateId?, divisionId?, page?, pageSize?, search?, role?, status?, sort?, direction? | 200 DirectoryPage | Registered |
| POST /api/v1/accounts | M | CreateAccount | 201 CreationResult, 400 Invalid request or unsupported fields, 401 Invalid session, 403 MFA and identity.users.manage required, 409 Account email already registered, 503 Dependency unavailable | Registered |
| GET /api/v1/accounts/statistics | M | - | 200 AccountStatistics | Registered |
| GET /api/v1/accounts/{id} | M | id | 200 DirectoryEntry | Registered |
| GET /api/v1/accounts/{id}/review-grants | M | id | 200 ManagedGrants, 401 Invalid session, 403 MFA and identity.users.manage required, 409 State or version conflict, 503 Dependency unavailable | Registered |
| PUT /api/v1/accounts/{id}/review-grants | M | id, GrantSet | 200 ManagedGrants, 400 Invalid scope or unsupported permission, 401 Invalid session, 403 MFA and identity.users.manage required, 409 State or version conflict, 503 Dependency unavailable | Registered |
| POST /api/v1/accounts/{id}/status | M | id, Status | 204 , 401 Invalid session, 403 MFA and identity.users.manage required, 409 Invalid transition or unresolved activation delivery failure, 503 Dependency unavailable | Registered |
| DELETE /api/v1/accounts/{id}/sessions | M | id | 204 , 401 Invalid session, 403 MFA and identity.users.manage required, 409 State or version conflict, 503 Dependency unavailable | Registered |

## Scope and grant writes

Only the dedicated assignments operation can create memberships. Save exact active pairs with version and reason, maximum 100. Review grant PUT replaces up to 100 entries for a Supervisor at the current version. Every submitted pair must already be actively assigned. Missing, stale or ineligible assignments return 409. Reload before retrying. Empty replacement supports cleanup. No implicit permission or membership. These transactions are independent and may invalidate sessions. No grant reason field exists. Role eligibility is separate from assigned authority.

## Permission registry

Only active entries are operational in v1. Approved design entries await service approval for activation. Proposed replacements do not alias current names. Cases has no active key here.

| Key | Owner | Role | Scope | Registry | Disposition |
|---|---|---|---|---|---|
| review.queue.read_scoped | Review | SUPERVISOR | pair | active | Supported |
| review.details.read | Review | SUPERVISOR | pair | active | Supported |
| identity.users.manage | Identity | ADMINISTRATOR | account | active | Supported |
| identity.organization.manage | Identity | ADMINISTRATOR | account | active | Supported |
| identity.audit.read | Identity | ADMINISTRATOR | account | active | Supported |
| identity.settings.manage | Identity | ADMINISTRATOR | account | active | Supported |
| identity.staff.manage | Identity | ADMINISTRATOR | account | active | Supported |
| identity.roles.manage | Identity | ADMINISTRATOR | account | active | Supported |
| review.details.read_scoped | Review | Undecided | pair | proposed | Deferred, owner decision |
| review.history.read | Review | Undecided | pair | reserved | Reserved, no activation |
| review.history.read_scoped | Review | Undecided | pair | proposed | Deferred, owner decision |
| capture.observation.submit | Capture | FIELD_WORKER | pair | approved | Reserved for future integration |
| capture.observation.read_own | Capture | FIELD_WORKER | pair | proposed | Deferred, owner decision |
| capture.observation.read_scoped | Capture | Undecided | pair | proposed | Deferred, owner decision |
| capture.quarantine.inspect | Capture | ADMINISTRATOR | pending | reserved | Reserved, no activation |
| analytics.report.read_scoped | Analytics | Undecided | pair | approved | Reserved for future integration |
| analytics.estate.export_scoped | Analytics | Undecided | pending | approved | Reserved for future integration |

## DTO index

- **PublicUserDto** id string, companyUserId string, fullName string, role string
- **LoginResponseDto** accessToken string, tokenType string, expiresIn number, user PublicUserDto
- **MfaChallengeResponse** status string, challenge object
- **MfaEnrollmentResponse** status string, enrollment object
- **MfaLoginDto** companyUserId string, password string, application? string, enrollmentAuthorization? string
- **MfaErrorResponse** error object
- **MfaVerifyDto** challengeId string, code string
- **MfaEnrollmentDto** enrollmentId string
- **MfaSetupResponse** qrCodeImage string or null, setupKey string or null, accountLabel string or null
- **MfaConfirmDto** enrollmentId string, code string
- **MfaConfirmationResponse** session LoginResponseDto, recoveryCodes string[]
- **MfaRecoveryDto** companyUserId string, password string, recoveryCode string
- **Invitation** activationToken string
- **InvitationResult** userId string, companyUserId string, fullName string, requiresMfaEnrollment boolean
- **Complete** newPassword string, activationToken string
- **Forgot** companyUserId string
- **RecoveryResult** recoveryId string, codeExpiresAt string, resendAvailableAt string or null
- **Verify** recoveryId string, code string
- **ResetResult** resetToken string, expiresAt string
- **Reset** newPassword string, resetToken string
- **Change** newPassword string, currentPassword string
- **ContextGrant** permission string, estateId string, divisionId string, expiresAt string or null, revokedAt string or null
- **ContextResult** userId string, sessionId string, role string, authorizationVersion number, expiresAt string, authenticationMethods string[], grants ContextGrant[], permissions string[]
- **Evaluation** permission string, estateId string, divisionId string, workspaceEstateId string, workspaceDivisionId string
- **Decision** userId string, sessionId string, role string, authorizationVersion number, expiresAt string, authenticationMethods string[], allowed boolean, permission string, estateId string, divisionId string
- **AssignedPermission** permission string, estateCode string or null, divisionCode string or null, effective boolean
- **RoleInfo** role string, application string, mfaRequired boolean, eligiblePermissions string[]
- **EstateResult** version number, id string, code string, name string or null, status string, createdAt string, region string or null, divisionCount number
- **EstateResultPage** total number, items EstateResult[]
- **EstateInput** reason string, name string, status string, region string
- **EstateEdit** reason string, name string, status string, region string, version number
- **DivisionResult** version number, id string, code string, name string or null, status string, createdAt string, estateId string
- **DivisionResultPage** total number, items DivisionResult[]
- **DivisionInput** reason string, name string, status string, estateId string
- **DivisionEdit** reason string, name string, status string, version number
- **AssignmentResult** estateId string, divisionId string, estateCode string, divisionCode string
- **Assignments** version number, pairs AssignmentResult[]
- **ScopePair** estateId string, divisionId string
- **AssignmentInput** reason string, version number, pairs ScopePair[]
- **MembershipHistory** estateCode string, divisionCode string, assignedAt string, revokedAt string or null
- **MembershipHistoryPage** total number, items MembershipHistory[]
- **StaffResult** version number, employeeId string or null
- **StaffInput** reason string, version number, employeeId string
- **RoleResult** version number, role string
- **RoleInput** reason string, version number, role string
- **AuditLine** occurredAt string, event string, actor string or null, target string or null, source management/identity/operator, actorType account/operator/unknown, permission, ticket and reason each string or null. Operator records have no actor ID or recorded reason.
- **AuditLinePage** total number, items AuditLine[]
- **Revision** defaultLanguage string, timeZone string, dateFormat string, version number, id string, state string, createdAt string
- **Settings** version number, draft object or null, published object or null
- **RevisionPage** total number, items Revision[]
- **Display** defaultLanguage string, timeZone string, dateFormat string
- **Draft** reason string, version number, document Display
- **Saved** version number, id string, state string
- **Publish** reason string, version number, draftId string
- **PersonalResult** version number, fullName string, preferredLanguage string or null, phone string or null
- **PersonalInput** version number, fullName string, preferredLanguage string, phone? string or null
- **Preferences** version number, reviewEscalations boolean, weeklySummary boolean, deviceSessionAlerts boolean
- **LoginRecord** signedInAt string
- **LoginHistory** page number, pageSize number, total number, items LoginRecord[]
- **AlertItem** id string, read boolean, event string, occurredAt string
- **AlertPage** page number, pageSize number, total number, unreadCount number, items AlertItem[]
- **Receipt** id string, read boolean
- **SecurityRecord** occurredAt string, event string
- **SecurityHistory** page number, pageSize number, total number, items SecurityRecord[]
- **Address** email string
- **ContactRequest** email string, password string
- **ContactProofs** currentProof string, proposedProof string
- **Pair** estateCode string, divisionCode string, permissions string[]
- **SelfProfile** companyUserId string, fullName string, email string or null, role string, mfaEnrolled boolean, scopes Pair[], permissions string[]
- **DirectoryEntry** companyUserId string, fullName string, email string or null, role string, id string, status string, createdAt string
- **DirectoryPage** items DirectoryEntry[], total number
- **RoleCount** role string, count number
- **AccountStatistics** totalUsers number, activeUsers number, pendingUsers number, estateCount number, divisionCount number, activeSessions number, usersByRole RoleCount[]
- **EffectiveGrant** permission string, estateId string, divisionId string, expiresAt string or null
- **ManagedGrants** version number, grants EffectiveGrant[]
- **ReviewItem** estateId string, divisionId string, permission string, expiresAt? string
- **GrantSet** version number, grants ReviewItem[]
- **CreateAccount** fullName string, email string, role string
- **CreationResult** id string, companyUserId string, status string
- **Status** status string
