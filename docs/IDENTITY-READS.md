# Identity read integration

All requests use the existing v1 Bearer token and existing session guards. No schema, database permissions, role policy or authentication changes are required for these reads. Successful responses are private and not cacheable by HTTP caches. The canonical DTOs are in identity.openapi.json.

| GET under /api/v1 | Authorization | Returned data |
| --- | --- | --- |
| /auth/profile | Current authenticated web or mobile user | fullName, companyUserId, nullable email, role, effective account permissions, scopes with estateCode, divisionCode and permissions limited to each pair |
| /accounts | Active Administrator with MFA and identity.users.manage | items and total matching before pagination |
| /accounts/statistics | Same management guard | totalUsers, activeUsers, pendingUsers, estateCount, divisionCount, activeSessions and usersByRole |
| /accounts/{id} | Same management guard | Single directory entry selected by internal UUID. Missing records return 404 |

The directory entry contains only id, companyUserId, fullName, nullable email, role, createdAt and status. The UI uses id for navigation and operations and companyUserId for display. Search is a case-insensitive literal substring across name, Company User ID and registered email, limited to 150 characters. Status inactive includes every non-active account. Narrower values pending, suspended and deactivated and active are also supported. Role uses the five existing Identity values. Sort by fullName (default), role, companyUserId, status or createdAt, direction asc (default) or desc with a UUID tiebreaker. Page defaults to 1 with maximum 1000000 and pageSize defaults to 25 with maximum 100. Unknown keys are rejected. Counts and rows use one repeatable-read snapshot per request.

Estate and division figures count registered records only. No active flags exist on these tables. Sessions count unexpired, unrevoked records for active users with current role and authorization version. This is not a count of distinct physical devices. Role totals include all account states. No individual session details are included. The global management permission does not grant access to observations, cases or reports.

## Frontend integration

The liveManagement HTTP adapter uses the existing authenticated Identity client. A query client is scoped to each signed-in API session. The original Administrator pages use the same account menu, dashboard KPIs, role chart, directory table and shared detail and profile layouts across accounts. The Create User form submits only fullName, email and role. The backend allocates the Company User ID. No credentials or invitations are returned. Management actions are bound to the selected directory record. Existing review grants require separately verified estate and division references. Personal session list, revocation, logout and password changes use existing endpoints.

## Contract gaps

- Retained login history needs separate approval for GET /api/v1/auth/login-history. Proposed query page >= 1 and pageSize 1 through 50, default 20. Response {items:[{signedInAt}],page,pageSize,total} for the current user only, newest session starts first with stable internal tie ordering. No selector, identifiers, IP, device fingerprint or security events. Retained sessions alone cannot establish failed attempts or a complete audit trail.
- Estate and division catalogs, lifecycle, estate filtering and assignment editing need approved scoped read/write contracts. Existing tables supply codes and aggregate totals only to these views.
- Staff fields, edit user, language, notifications, role catalog changes, audit search, activity feeds, exports, security alerts, recovery queues and versioned settings need owner contracts. The active session list cannot stand in for another person's device history.
- Review requires an authorized scoped workspace and Observation adapter. Cases requires integration of the owner's branch and its service. Analytics needs the approved live reporting authorization and data service. Mobile needs the owner dashboard wired to the mobile client. Never connect demo feeds to production sessions.

## Changed files for read integration

Backend paths are relative to identity-service.

- src/auth.module.ts
- src/presentation/controllers/directory.controller.ts
- tests/mfa-postgres.e2e-spec.ts
- identity.openapi.json
- docs/IDENTITY-READS.md

Frontend paths are relative to admin-identity-integration.local.

- src/app/routing/SessionShell.tsx
- src/app/routing/mfa.routes.test.tsx
- src/features/identity/index.ts
- src/features/identity/infrastructure/liveManagement.ts
- src/features/identity/presentation/services/queries.ts
- src/features/identity/presentation/pages/account/ProfilePage.tsx
- src/features/identity/presentation/pages/admin/AdminDashboardPage.tsx
- src/features/identity/presentation/pages/admin/UsersPage.tsx
- src/features/identity/presentation/pages/admin/UserDetailPage.tsx
- src/features/identity/presentation/pages/admin/LiveManagement.tsx
- src/features/identity/presentation/pages/admin/UserFormPage.tsx
- src/features/identity/presentation/pages/admin/LiveCreateUserPage.tsx (submission hook only)
- src/features/identity/presentation/pages/admin/dashboard/ActivationSummaryCard.tsx
- tests/e2e/identity-management-api.spec.ts

Earlier provisioning and permission work remains in ADMINISTRATOR-PROVISIONING.md and drizzle/0010_administrator_management.sql. No additional migrations are part of this integration.
