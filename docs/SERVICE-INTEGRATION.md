# Service owner decisions • handoff 1.1

Use [v1](IDENTITY-INTEGRATION.md) for live behavior. This handoff version does not change the API version. Reconciled Identity domain/permissions.ts and the closed Review DTO against Test--Backend/docs/integration approval register, service authentication contract, operation matrix, identity registry, service guides, worker and device proposals, Capture 7.3 closure and activation plan. A catalogue entry alone grants nothing. No other workload is admitted to v1.

## Decision A • internal evaluation proposal only

Retain the current v1 Review route and wire format. Promote the existing isolated v2 design incrementally, starting with Capture submit alone after the gates below. No new signing system. Identity alone verifies HS256 with its private signing key, exact issuer tealeaf-identity-dev, matching application audience tealeaf-client-dev or tealeaf-client-dev-mobile, expiry, UUID subject and session binding. Reject mismatched application, missing or expired session, revoked session, inactive account, stale role or authorization version and missing required MFA. A valid token or /me alone never authorizes an operation.

Propose POST /api/v2/internal/authorization/evaluate on a private mTLS listener with original delegated Bearer. Independent private key, leaf certificate and exact registered URI per service, dedicated CA, validated client usage, lifetime, pin, rotation and per-request revocation including reused connections. Proposed URIs urn:tealeaf:service:capture-service, urn:tealeaf:service:review-service, urn:tealeaf:service:cases-service and urn:tealeaf:service:analytics-service subject to registry sign-off. Reject spoofed caller headers, unknown or shared identities and caller/permission mismatches before user evaluation. No mobile service credential. Provision separately only for approved workloads.

Strict JSON request for the proposed first operation

    {"permission":"capture.observation.submit","scope":{"estateId":"EST-LAB-01","divisionId":"DIV-LAB-01"}}

Example identifiers are illustrative. Ratify unique canonical public code mapping to stored UUIDs and the authenticated workspace and device binding before enabling this operation. Derive user and device from authoritative session state. Never trust a client-supplied subject, device assertion or workspace. Only the isolated Review queue design supports scopes in place of scope with 1–16 distinct pairs. Reject extra fields, mixed forms and duplicate pairs. No partial batch success.

Proposed 200 fields are decision, permission, evaluatedAt, authorizationVersion, scopes and correlationId. ALLOW also requires subject (Company User ID), sessionExpiresAt and validUntil bounded by session and grant expiry. DENY has empty scopes and omits subject and internal cause. Consume only an exact, current ALLOW bound to this request and all requested pairs. No cached fallback. Error fields are code, message and correlationId. Use 400 INVALID_REQUEST, 401 INVALID_AUTHENTICATION, 403 CALLER_FORBIDDEN, 429 RATE_LIMITED and 503 UNAVAILABLE. Connection rejection may precede HTTP. Fail closed on invalid responses, timeout, lost evidence or outage. Retry transient failures only within the operation budget with fresh authorization and idempotency protection.

Resolve active assignment, division parent, live operation grant and workspace in one consistent snapshot. Require current registered device bound to the session for device-controlled operations. Missing device authority blocks rollout. Consumer verifies resource ownership and business state from storage and repeats authorization before sensitive commits. Record sanitized correlation, authenticated service, operation, decision, time, version and restricted reason (credential, session, status, device, workspace, grant, ownership or dependency) in protected audit storage at the deciding service. No request bodies, tokens or certificates. Approve audit persistence and failure policy before launch.

## Capture

Only capture.observation.submit has definition approval for mobile FIELD_WORKER. Under /api/v1 propose PUT pending-submissions/{clientId}, POST its /restart, PUT its /images/{clientImageId}, POST its /finalize and GET the pending submission. Bind immutable owner, pair and client ID. Check generation and version on restart, enforce streaming budgets before and after validation and recheck authorization before attach and finalize. Test duplicate, concurrent restart, stale generation, different owner, reassignment, device revocation and dependency loss mid-upload. No write on rejection.

GET observations needs proposed capture.observation.read_own. GET observations/{observationId} needs that same permission with ownership or separately proposed capture.observation.read_scoped with matching scope. Keep both off. capture.quarantine.inspect is reserved. B6 remains blocked on the caller, evaluator, device and grant contracts, denial/revocation specification draft 2, scenario 11 concurrency resolution, upload limits, signed-link exposure and Mobile v0.9 concurrence. Use revision 7.3, DTO draft 6 and state draft 4. The 66 acceptance scenarios are specifications only.

## Review

Use [credential setup](REVIEW-PROVISIONING.md). Active review.queue.read_scoped and review.details.read require independent SUPERVISOR grants. Test queue allow with detail denied, wrong workspace, expired grant, revoked session and unavailable key. Keep review.details.read_scoped and review.history.read_scoped proposed and review.history.read reserved. No aliasing or v2 cutover.

## Cases

No registered operation key. Request owner mapping for case list, detail and diagnosis separately, including resource state, assignment source, exact pair and version preconditions. Deny all until ratified. Require current Cases assignment in addition to Identity grant. A web DISEASE_EXPERT role is insufficient. Test reassignment between read and diagnosis, stale diagnosis version and missing grant.

## Analytics

analytics.report.read_scoped and analytics.estate.export_scoped are approved definitions only. Request explicit role bindings and a consistent whole-estate evaluation for export. Apply authorized pairs before aggregation and cache lookup. Require both permissions for every required pair in one snapshot for export. Do not combine sequential allows. Test filtered totals, cache isolation, incomplete coverage and revocation before download. No implicit estate manager role.

## Mobile

Use [the lab plan](MOBILE-CAPTURE-LAB.md). Mobile is a user client. Pass only its own bearer to an approved resource service. No direct evaluator, shared service secret or offline authorization. Reauthenticate after expiry and recheck scope before syncing queued work.

Identity alone uses active identity.users.manage for authorized Administrator management. Implementation order after approval is caller validation, strict DTO and scope resolver, current-session and device checks, operation policy, audit and isolated positive/negative tests, then paired owner testing. Keep unsupported operations closed at each step.
