# TeaLeaf Field Scout Identity Service

Identity v1 implements company login, persisted sessions, Administrator MFA, password lifecycle, account controls, Supervisor Review grants and database readiness. Email delivery and event publishing are disabled by default; operator bootstrap and email delivery are available only after explicit provisioning and configuration. No live service credentials or database are bundled.

## Verify a checkout

Use Node.js 26 and npm 11. Run from this directory. No application environment file is needed for tests.

```powershell
npm ci --ignore-scripts
npm run check:migrations
npm run typecheck
npm run lint
npm run build
npm run test:starter
npm test -- --runInBand
npm run test:e2e -- --runInBand
```

With Docker available and the postgres:17 image present, run `npm run test:postgres` for the suites skipped by the ordinary HTTP run. See [test evidence](docs/TESTING.md) for isolation requirements.

## Local development

Follow [environment setup](docs/ENVIRONMENT.md) and [database provisioning](docs/DATABASE.md) for a separate development instance. Run `npm run start:dev` for watch mode or `npm run build` followed by `npm run start:prod` for compiled code. The latter command does not select the environment. The example uses loopback port 3001.

- GET / returns the original starter greeting.
- GET /api/v1/health checks process liveness.
- GET /api/v1/health/database executes a readiness query. See the [v1 registry](contracts/V1-REGISTRY.md).
- Development Swagger is available at /api/docs when NODE_ENV is development.

## Repository guide

| Location | Purpose |
| --- | --- |
| src | [Nest architecture and boundaries](docs/ARCHITECTURE.md) |
| drizzle, scripts | Nineteen migrations (0000-0018), metadata, provisioning and integrity checks |
| tests, integration | Regression tests and isolated transport/signing fixtures |
| contracts | [API contracts](contracts/README.md) and [frontend integration](docs/FRONTEND.md) |
| docs | [Security](docs/SECURITY.md), [approval status](docs/APPROVAL-STATUS.md), [migration traceability](docs/MIGRATION.md) and [review description](docs/PR-DRAFT.md) |

The reserved migrations directory is a starter marker. Drizzle reads only drizzle/. No seed, deployment, real enrollment or event dispatch runs during installation or startup.

## Integration readiness

Use [the v1 contract](identity.openapi.json), [current integration guide](docs/IDENTITY-INTEGRATION.md), [registration and mail modes](docs/REGISTRATION-DELIVERY.md) and [release review](docs/RELEASE-STATUS.md). Run node scripts/verify-handoff.cjs to check the protected wire surface. The private SMTP host and operator secrets are separately provisioned. Cloud deployment is deferred.

See [Central Identity](docs/CENTRAL.md) for optional RS256, JWKS and private service authorization.
