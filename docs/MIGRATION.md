# Foundation migration record

The official main baseline is 3417b81b52837e7e3a085bf87211b6f3d0167148. Source was the Test--Backend working tree at a46739c9018c9146a6d16dd46469286b7b53a1c2 including local edits and untracked implementation. The local recovery set contains a verified main bundle and a hashed 216-file source snapshot excluding ignored files. Preserve the original workspace separately. A checkout of its HEAD alone cannot reproduce this migration.

See the [file inventory](CHANGE-INVENTORY.md). The selection reused Nest modules, application ports, domain policies, adapters, guards, DTOs, persisted sessions, MFA, password lifecycle, account administration, Review evaluation, transactional outbox and seven checksum-protected migrations. Test paths moved from test to tests. Local administrator seed, personal MFA operator, workstation HTTP probe, draft identifier migration, private environment and Git history were excluded.

Adaptations include official npm metadata, test discovery and isolation, the starter test, synthetic Swagger examples, explicit readiness 200 and 503 documentation, migration checks, development Compose isolation and CI. The sanitized v1.5.0 snapshot matched after excluding the added readiness 503 response. No shared contract was edited.

Review [security](SECURITY.md), [database boundaries](DATABASE.md) and [test evidence](TESTING.md) before publication. For rollback before release, use a separate checkout of the baseline and retain this branch's working files. No live database rollback is required.

## Final audit scope

The [137-path inventory](CHANGE-INVENTORY.md) covers 11 modified and 126 new files. Of these, 97 match the corresponding source paths byte for byte. Reviewed differences include tooling and infrastructure, synthetic API examples, readiness annotations, isolation checks, baseline-only PostgreSQL fixtures, documentation and the scoped CLI dependency fix. All source production TypeScript files match after line-ending normalization except the health annotations and two login DTO example changes among the migrated source files.

Directory comparison found only three intentionally omitted files under source src, test, integration and drizzle combined. These were operate-local-mfa.ts, seed-development-admin.ts and check-identity-http.cjs. Both integration helpers and all migration metadata are accounted for. The only installed package version deltas against the source lock were minimatch and its nonrecursive glob helper. The initial working tree remains the recovery reference. No new route, role grant, service, migration or business logic was added during final audit.
