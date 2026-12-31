# Environment and Docker

Create the three ignored files from the corresponding sections of .env.example. Create `.env.operator` only for an explicitly approved operator action. Use new private development values and never copy a personal environment. Replace URL password placeholders and percent-encode URL credentials. Shell variables override dotenv. Check the intended host and database before running any operator command.

| File | Purpose |
| --- | --- |
| .env | NODE_ENV, PORT, WEB_APP_ORIGIN, runtime DATABASE_URL, JWT settings, login limits, activation TTL, optional Review and MFA settings |
| .env.postgres | Database bootstrap role identity_user, private bootstrap password and identity_db for Compose only |
| .env.migration | MIGRATION_DATABASE_URL as identity_migrator for Drizzle Kit only |
| .env.operator | Individual identity_bootstrap login URL, explicit action confirmation, and optional SMTP delivery settings; never use runtime/migration credentials |

The 19 December local integration instance retained its pre-existing identity_admin bootstrap owner. The identity_user value is a template. Verify actual database ownership before provisioning. Do not rename roles, recreate volumes or reuse another instance's credentials. The seven historical migrations and least-privilege grants are already applied on the verified integration volume; the new operator audit migration is additive and must be applied only through the normal reviewed migration procedure. Do not apply operator provisioning scripts to the existing integration database without explicit approval. Use docker compose --env-file .env.postgres start postgres for that existing container and npx --no-install drizzle-kit studio --host 127.0.0.1 for local inspection only. Keep migration and operator credentials out of the runtime environment.

The example uses PORT 3001. Source fallback remains 3000. Use a single exact origin such as http://localhost:5173. No CORS when absent. Production requires HTTPS and secure requests. NODE_ENV accepts development, test or production.

Use identity_runtime in DATABASE_URL and identity_migrator only in the migration URL. Both templates point to the separate loopback port 25432. Never use the original development port 15432. Use distinct secrets. JWT_SECRET requires at least 32 random bytes encoded as unpadded base64url. Keep issuer and base audience environment-specific. The Mobile audience appends -mobile. JWT_ACCESS_TOKEN_TTL accepts integer seconds from 1 through 3600. Restart the backend after a change. New tokens and sessions use the configured duration. Existing sessions retain their stored expiry, but lowering the maximum can immediately invalidate tokens issued with longer lifetimes. Defaults are 900 seconds, five login attempts per 60 seconds and activation lifetime 1440 minutes.

MFA requires issuer, active key ID, a comma-separated id=base64url keyring and an independent digest key. Provision all four together through an approved private channel. Production requires the full configuration. Blank development MFA settings cannot complete Administrator MFA. Keep REVIEW_SERVICE_KEY blank until separately provisioned. It requires a distinct random 32-byte base64url key.

Identity email delivery defaults to `IDENTITY_DELIVERY_PROVIDER=disabled`. SMTP requires an explicit provider selection, sender, host, and (if used) paired username/password. Local development defaults to restricted loopback delivery. Mailpit requires an exact list of synthetic addresses. For authorized registration through the private TLS relay, see [delivery modes](REGISTRATION-DELIVERY.md). Automated test mode rejects SMTP. Production additionally requires explicit provider approval, TLS and an HTTPS Web origin. Never place secrets in `VITE_*` settings, command arguments, or version control.

## Docker

compose.yaml defines a separate tealeaf-identity-dev project and local PostgreSQL volume. Verify no COMPOSE_PROJECT_NAME override points to another project. Use `docker compose --env-file .env.postgres config --quiet` before an approved local startup. No application container is started by Compose.

The optional Dockerfile builds with Node 26 and runs compiled code as a non-root user. The build context allows only required manifests, configuration and TypeScript sources. Inject runtime settings at execution. Nest binds to loopback inside the container. Ordinary bridge port publication cannot reach it. Run Nest on the host for development. Container networking, proxy trust and TLS termination need separate deployment review.
