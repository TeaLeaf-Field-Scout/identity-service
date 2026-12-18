# Local change inventory

Paths are relative to identity-service. Identical files match the source working tree by SHA-256. Review other files as adaptations or new material. After separate approval, use this PowerShell list for explicit staging. Check the list against current status first.

~~~powershell
$paths = @(
'.dockerignore' # new / identical to .dockerignore
'.env.example' # modified / review separately
'.github/workflows/verify.yml' # new / review separately
'.oxlintrc.json' # new / review separately
'.prettierrc' # new / review separately
'Dockerfile' # new / review separately
'README.md' # modified / review separately
'compose.yaml' # new / review separately
'contracts/README.md' # modified / review separately
'contracts/V1-REGISTRY.md' # new / review separately
'docs/APPROVAL-STATUS.md' # modified / review separately
'docs/ARCHITECTURE.md' # new / review separately
'docs/CHANGE-INVENTORY.md' # new / review separately
'docs/DATABASE.md' # new / review separately
'docs/ENVIRONMENT.md' # new / review separately
'docs/FRONTEND.md' # new / review separately
'docs/MIGRATION.md' # new / review separately
'docs/PR-DRAFT.md' # new / review separately
'docs/SECURITY.md' # new / review separately
'docs/TESTING.md' # new / review separately
'drizzle.config.ts' # new / identical to drizzle.config.ts
'drizzle/0000_workable_photon.sql' # new / identical to drizzle/0000_workable_photon.sql
'drizzle/0001_administrator_totp.sql' # new / identical to drizzle/0001_administrator_totp.sql
'drizzle/0002_identity_access.sql' # new / identical to drizzle/0002_identity_access.sql
'drizzle/0003_login_protection.sql' # new / identical to drizzle/0003_login_protection.sql
'drizzle/0004_password_lifecycle.sql' # new / identical to drizzle/0004_password_lifecycle.sql
'drizzle/0005_identity_events.sql' # new / identical to drizzle/0005_identity_events.sql
'drizzle/0006_review_management.sql' # new / identical to drizzle/0006_review_management.sql
'drizzle/meta/0000_snapshot.json' # new / identical to drizzle/meta/0000_snapshot.json
'drizzle/meta/0001_snapshot.json' # new / identical to drizzle/meta/0001_snapshot.json
'drizzle/meta/0002_snapshot.json' # new / identical to drizzle/meta/0002_snapshot.json
'drizzle/meta/0003_snapshot.json' # new / identical to drizzle/meta/0003_snapshot.json
'drizzle/meta/0004_snapshot.json' # new / identical to drizzle/meta/0004_snapshot.json
'drizzle/meta/0005_snapshot.json' # new / identical to drizzle/meta/0005_snapshot.json
'drizzle/meta/0006_snapshot.json' # new / identical to drizzle/meta/0006_snapshot.json
'drizzle/meta/_journal.json' # new / identical to drizzle/meta/_journal.json
'identity.migrations.json' # new / identical to identity.migrations.json
'identity.openapi.json' # new / review separately
'integration/mtls.ts' # new / identical to integration/mtls.ts
'integration/rs256.ts' # new / identical to integration/rs256.ts
'jest.config.ts' # new / review separately
'nest-cli.json' # new / review separately
'package-lock.json' # modified / review separately
'package.json' # modified / review separately
'scripts/check-migrations.cjs' # new / review separately
'scripts/phase10a-proposed-permissions.sql' # new / review separately
'scripts/provision-database.sql' # new / identical to scripts/provision-database.sql
'scripts/provision-mfa-permissions.sql' # new / identical to scripts/provision-mfa-permissions.sql
'src/app.controller.spec.ts' # new / review separately
'src/app.module.ts' # modified / identical to src/app.module.ts
'src/application/ports/access.port.ts' # new / identical to src/application/ports/access.port.ts
'src/application/ports/accounts.port.ts' # new / identical to src/application/ports/accounts.port.ts
'src/application/ports/delivery.port.ts' # new / identical to src/application/ports/delivery.port.ts
'src/application/ports/login-protection.port.ts' # new / identical to src/application/ports/login-protection.port.ts
'src/application/ports/mfa.port.ts' # new / identical to src/application/ports/mfa.port.ts
'src/application/ports/password-hasher.port.ts' # new / identical to src/application/ports/password-hasher.port.ts
'src/application/ports/password-store.port.ts' # new / identical to src/application/ports/password-store.port.ts
'src/application/ports/session.port.ts' # new / identical to src/application/ports/session.port.ts
'src/application/ports/token-service.port.ts' # new / identical to src/application/ports/token-service.port.ts
'src/application/use-cases/accounts.ts' # new / identical to src/application/use-cases/accounts.ts
'src/application/use-cases/administrator-mfa.use-case.ts' # new / identical to src/application/use-cases/administrator-mfa.use-case.ts
'src/application/use-cases/authorization.spec.ts' # new / identical to src/application/use-cases/authorization.spec.ts
'src/application/use-cases/authorization.ts' # new / identical to src/application/use-cases/authorization.ts
'src/application/use-cases/common-authorization.ts' # new / identical to src/application/use-cases/common-authorization.ts
'src/application/use-cases/get-current-user.use-case.ts' # new / identical to src/application/use-cases/get-current-user.use-case.ts
'src/application/use-cases/login.use-case.spec.ts' # new / identical to src/application/use-cases/login.use-case.spec.ts
'src/application/use-cases/login.use-case.ts' # new / identical to src/application/use-cases/login.use-case.ts
'src/application/use-cases/passwords.spec.ts' # new / identical to src/application/use-cases/passwords.spec.ts
'src/application/use-cases/passwords.ts' # new / identical to src/application/use-cases/passwords.ts
'src/application/use-cases/public-identifiers.spec.ts' # new / identical to src/application/use-cases/public-identifiers.spec.ts
'src/application/use-cases/public-identifiers.ts' # new / identical to src/application/use-cases/public-identifiers.ts
'src/auth.module.ts' # new / identical to src/auth.module.ts
'src/domain/accounts.spec.ts' # new / identical to src/domain/accounts.spec.ts
'src/domain/accounts.ts' # new / identical to src/domain/accounts.ts
'src/domain/analytics-permissions.spec.ts' # new / identical to src/domain/analytics-permissions.spec.ts
'src/domain/entities/user.entity.ts' # new / identical to src/domain/entities/user.entity.ts
'src/domain/evaluation.ts' # new / identical to src/domain/evaluation.ts
'src/domain/permissions.spec.ts' # new / identical to src/domain/permissions.spec.ts
'src/domain/permissions.ts' # new / identical to src/domain/permissions.ts
'src/domain/repositories/user.repository.ts' # new / identical to src/domain/repositories/user.repository.ts
'src/domain/scoped-access.spec.ts' # new / identical to src/domain/scoped-access.spec.ts
'src/domain/scoped-access.ts' # new / identical to src/domain/scoped-access.ts
'src/health/health.controller.ts' # new / review separately
'src/health/health.module.ts' # new / identical to src/health/health.module.ts
'src/health/health.service.ts' # new / identical to src/health/health.service.ts
'src/infrastructure/database/database-url.ts' # new / identical to src/infrastructure/database/database-url.ts
'src/infrastructure/database/database.module.ts' # new / identical to src/infrastructure/database/database.module.ts
'src/infrastructure/database/database.provider.ts' # new / identical to src/infrastructure/database/database.provider.ts
'src/infrastructure/database/schema/access.schema.ts' # new / identical to src/infrastructure/database/schema/access.schema.ts
'src/infrastructure/database/schema/index.ts' # new / identical to src/infrastructure/database/schema/index.ts
'src/infrastructure/database/schema/mfa.schema.ts' # new / identical to src/infrastructure/database/schema/mfa.schema.ts
'src/infrastructure/database/schema/users.schema.ts' # new / identical to src/infrastructure/database/schema/users.schema.ts
'src/infrastructure/repositories/common-authorization.repository.ts' # new / identical to src/infrastructure/repositories/common-authorization.repository.ts
'src/infrastructure/repositories/drizzle-access.repository.ts' # new / identical to src/infrastructure/repositories/drizzle-access.repository.ts
'src/infrastructure/repositories/drizzle-accounts.repository.ts' # new / identical to src/infrastructure/repositories/drizzle-accounts.repository.ts
'src/infrastructure/repositories/drizzle-identifiers.repository.ts' # new / identical to src/infrastructure/repositories/drizzle-identifiers.repository.ts
'src/infrastructure/repositories/drizzle-login-protection.ts' # new / identical to src/infrastructure/repositories/drizzle-login-protection.ts
'src/infrastructure/repositories/drizzle-mfa.repository.ts' # new / identical to src/infrastructure/repositories/drizzle-mfa.repository.ts
'src/infrastructure/repositories/drizzle-password.repository.ts' # new / identical to src/infrastructure/repositories/drizzle-password.repository.ts
'src/infrastructure/repositories/drizzle-session.repository.ts' # new / identical to src/infrastructure/repositories/drizzle-session.repository.ts
'src/infrastructure/repositories/drizzle-user.repository.spec.ts' # new / identical to src/infrastructure/repositories/drizzle-user.repository.spec.ts
'src/infrastructure/repositories/drizzle-user.repository.ts' # new / identical to src/infrastructure/repositories/drizzle-user.repository.ts
'src/infrastructure/security/argon2-password.service.spec.ts' # new / identical to src/infrastructure/security/argon2-password.service.spec.ts
'src/infrastructure/security/argon2-password.service.ts' # new / identical to src/infrastructure/security/argon2-password.service.ts
'src/infrastructure/security/auth-config.ts' # new / identical to src/infrastructure/security/auth-config.ts
'src/infrastructure/security/jwt-token.service.ts' # new / identical to src/infrastructure/security/jwt-token.service.ts
'src/infrastructure/security/mfa-crypto.service.spec.ts' # new / identical to src/infrastructure/security/mfa-crypto.service.spec.ts
'src/infrastructure/security/mfa-crypto.service.ts' # new / identical to src/infrastructure/security/mfa-crypto.service.ts
'src/main.ts' # modified / identical to src/main.ts
'src/presentation/controllers/access.controller.ts' # new / identical to src/presentation/controllers/access.controller.ts
'src/presentation/controllers/accounts.controller.ts' # new / identical to src/presentation/controllers/accounts.controller.ts
'src/presentation/controllers/auth.controller.ts' # new / identical to src/presentation/controllers/auth.controller.ts
'src/presentation/controllers/common-authorization.ts' # new / identical to src/presentation/controllers/common-authorization.ts
'src/presentation/controllers/mfa-errors.ts' # new / identical to src/presentation/controllers/mfa-errors.ts
'src/presentation/controllers/mfa.controller.ts' # new / identical to src/presentation/controllers/mfa.controller.ts
'src/presentation/controllers/password.controller.ts' # new / identical to src/presentation/controllers/password.controller.ts
'src/presentation/controllers/session.controller.ts' # new / identical to src/presentation/controllers/session.controller.ts
'src/presentation/dto/identity-responses.ts' # new / identical to src/presentation/dto/identity-responses.ts
'src/presentation/dto/login-response.dto.ts' # new / review separately
'src/presentation/dto/login.dto.ts' # new / review separately
'src/presentation/dto/mfa.dto.ts' # new / identical to src/presentation/dto/mfa.dto.ts
'src/presentation/guards/jwt-auth.guard.ts' # new / identical to src/presentation/guards/jwt-auth.guard.ts
'tests/app.e2e-spec.ts' # new / identical to test/app.e2e-spec.ts
'tests/auth.e2e-spec.ts' # new / review separately
'tests/common-authorization.e2e-spec.ts' # new / identical to test/common-authorization.e2e-spec.ts
'tests/common-postgres.e2e-spec.ts' # new / review separately
'tests/disposable-pki.ts' # new / identical to test/disposable-pki.ts
'tests/identifiers-postgres.e2e-spec.ts' # new / review separately
'tests/jest-e2e.json' # new / identical to test/jest-e2e.json
'tests/mfa-postgres.e2e-spec.ts' # new / review separately
'tests/mtls-postgres.e2e-spec.ts' # new / review separately
'tests/rs256.e2e-spec.ts' # new / identical to test/rs256.e2e-spec.ts
'tests/run-mfa-postgres.cjs' # new / review separately
'tests/setup-auth-env.ts' # new / review separately
'tests/starter.test.cjs' # modified / review separately
'tsconfig.build.json' # modified / review separately
'tsconfig.json' # modified / review separately
)
git status --short -uall
git diff --check
git add -- $paths
git diff --cached --check
git diff --cached --stat
git diff --cached
~~~
