# feat(identity): integrate reviewed Identity Service foundation

Request review of feature/identity-service-foundation against main at 3417b81. Publication is pending approval.

## Scope

Migrate the existing NestJS 12 v1 service, PostgreSQL roles and seven checksum-preserved Drizzle migrations. Include session revocation, Administrator MFA, password lifecycle, explicit account management, exact Supervisor grants, Review-only evaluation and transactional outbox persistence. Document readiness 503 and add isolated verification infrastructure. See the [change inventory](CHANGE-INVENTORY.md) and [migration record](MIGRATION.md).

## Evidence

- [174 unique local passes](TESTING.md), zero failures or unresolved skips. Full image build, container readiness and disposable host API smoke checks passed.
- [26 operations and 32 schemas](../contracts/V1-REGISTRY.md) matched live Swagger. The only source snapshot delta is the documented readiness 503.
- [Production audit clean](SECURITY.md). One low tooling issue resolved. Review 22 residual moderate development findings and record acceptance or require remediation before merge.
- Hosted CI remains pending. Require the PostgreSQL step as well as the HTTP suite.

## Limits and rollback

Review the [Web and Mobile gaps](FRONTEND.md), disabled delivery and [approval boundaries](APPROVAL-STATUS.md). No Capture, Expert observation access, Phase 11G, experimental transport, public keys or event dispatch activation. No personal database changes. Review provisioning SQL independently before any future migration. Retain the baseline for code rollback and preserve any future database state under a separate recovery plan. No release or database rollout requested.
