# Service architecture

NestJS 12 with Express loads AppModule, DatabaseModule, AuthModule and health endpoints. Controllers and guards handle input validation, authentication and HTTP errors. Application use cases depend on ports. Domain rules own role eligibility and exact pairs. Infrastructure binds PostgreSQL through Drizzle, Argon2id, JWT, TOTP and login protection. Configuration failures must stop startup.

## Authentication

Login verifies company ID and password against an active user. FIELD_WORKER requires Mobile. All other supported login roles use Web. HS256 uses an issuer and distinct audience per channel. The bearer binds the internal user and persisted session to authorization version, expiry and authentication methods. Verify current account, role and session on protected requests. Administrator sessions also require the current MFA factor version. Changes to role, active state, password or grants invalidate older versions. Logout revokes the current session. No refresh endpoint exists.

Administrator enrollment requires independent authorization. Keep TOTP enrollment and one-use recovery values private. No seed or original workstation operator is installed. Activation, reset and password changes use existing proof and password policies. The DELIVERY provider is null, so invitation creation and recovery initiation cannot send messages. Do not advertise complete email recovery.

## Authorization

| Principal | Current eligibility |
| --- | --- |
| ADMINISTRATOR | Current MFA plus explicit identity.users.manage for management operations |
| SUPERVISOR | review.queue.read_scoped and review.details.read independently granted for exact pairs |
| FIELD_WORKER | Mobile login only for the Capture scenario. No Capture permission |
| DISEASE_EXPERT | No observation, evidence, referral or case access |
| REPORTING_USER | No Analytics activation |

The existing role enum is preserved. A role alone cannot authorize a protected action. The assignment's composite foreign key binds estate and division. Grant changes may advance the user's version more than once in one transaction. Read the resulting version. No default grants. The v1 internal evaluator is restricted to Review with its own service secret and a delegated Web bearer. It fails closed when unconfigured.

Transactional triggers persist identity.account.created, identity.authorization.changed and identity.session.revoked. No publisher, consumer or device registry is enabled. Experimental evaluator code remains unmounted. Test signing and transport code is isolated outside src. See [approval status](APPROVAL-STATUS.md).
