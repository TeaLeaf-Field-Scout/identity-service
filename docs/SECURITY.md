# Security review

Keep real configuration outside version control. Use separate database roles, signing, MFA, Review and operator secrets. Redact bearer headers, challenges, recovery codes, OTPs, activation proofs, MFA grants and setup links from telemetry. Require Administrator MFA and explicit management authority. Maintain active account, session, audience and authorization-version checks. No password-only enrollment or automatic grants. Delivery remains disabled until explicitly configured. Production SMTP requires TLS and a deliberate approval setting; development recipients are exact-allowlisted and local only. Automated tests cannot enable SMTP.

The operator role has no direct table privileges. Its approved functions serialize first-Administrator creation, retain only proof digests, bind grants to an active Administrator and registered address, expire grants after five minutes, and audit issuance/revocation. The operator CLI never prints grant values and sends them only to the registered address after out-of-band recipient verification. If delivery fails, the CLI attempts immediate revocation and reports when that revocation cannot be confirmed.

The v1 HS256 key stays inside Identity. No JWKS publication, RS256 issuance, mTLS service rollout or device authority is approved. The common evaluator compiles but has no operational route. Test-only cryptographic fixtures cannot establish production trust. Follow [approval limits](APPROVAL-STATUS.md).

## Dependency assessment on 18 December 2026

npm audit --omit=dev reported zero findings. Full npm audit reported 23 development findings, 22 moderate and one low, none high or critical. Counts include transitive dependents. Review Jest and Nest CLI glob/minimatch chains and drizzle-kit/esbuild before tool upgrades. Avoid untrusted patterns and exposed development servers. The suggested forced drizzle-kit downgrade to 0.18.1 needs a separate compatibility review. No forced fixes applied. Repeat both audits when the lockfile or advisory data changes.

## Final reconciliation

After the initial scan, a scoped @nestjs/cli override updated minimatch 11.0.9 to 11.0.18 and pulled @isaacs/nonrecursive-glob-match 1.1.9. This deliberately overrides the CLI's exact patch pin within major 11. Recheck when upgrading CLI 12.0.15. The clean install, Nest build, Linux image and regressions passed. No runtime dependency changed.

Final npm audit reported **22 moderate development findings**, zero low, high or critical. The production-only audit remained clean. These counts include inherited findings.

| Path | Exposure and disposition |
| --- | --- |
| Jest 30.5.2 through reporters, config and runtime to glob 13.0.7 and minimatch 10.2.6 | File enumeration and pattern processing during tests. Patched glob above 14.0.5 and minimatch above 11.0.9 exceed these ranges |
| ts-jest through Jest transform, babel-plugin-istanbul and test-exclude 7.0.2 to glob 10.5.0 and minimatch 9.0.9 or 10.2.6 | Coverage file selection shares pattern risks. Avoid untrusted CLI arguments, patterns and uncontrolled file trees |
| drizzle-kit 0.31.11 through @esbuild-kit/esm-loader and core-utils to esbuild 0.18.20 | Affected development server functionality through 0.24.2. No esbuild server is required. Keep it off and restrict migration tools to controlled machines |

An npm audit fix dry run still reported 22 findings. No broad rewrite, major override or tool downgrade applied. Keep CI ephemeral and unprivileged, with no real service credentials. Review upstream patched chains at each tooling update. Obtain explicit maintainer risk acceptance before merge if findings persist. This audit covers npm dependencies and candidate files. A base-image OS vulnerability scan and production security sign-off remain separate.
