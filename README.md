# TeaLeaf Field Scout Identity Service

This initial baseline is a NestJS 12 application using TypeScript, Express and npm.
Its only route is the Nest starter greeting at `GET /`. It has no database,
authentication, authorization, signing, event publishing or downstream integrations.

## Run locally

Use Node.js 24 or 26 and npm 11. Run these commands in the repository root.

```powershell
npm ci
npm run build
npm start
```

The application listens on `127.0.0.1:3000` by default. If the separate
development backend already uses that port, set `$env:PORT = '3100'` before
starting. In another terminal, check the selected port.

```powershell
Invoke-RestMethod http://127.0.0.1:3000/
```

The expected response is `Hello World!`. No credentials or external services
are needed. The optional local environment file is documented in
[.env.example](.env.example). Stop the application with Ctrl+C.

## Validate

```powershell
npm run typecheck
npm test
```

The test command builds the project and checks the starter route on an
ephemeral loopback port using Node's test runner. For development, run
`npm run build -- --watch` in one terminal and `npm run start:dev` in another
after the first build completes.

## Layout

| Directory | Purpose |
| --- | --- |
| `src/` | Bootstrap, starter module, controller and service |
| `tests/` | Starter HTTP smoke test |
| `dist/` | Generated JavaScript, ignored by Git |
| `contracts/` | [Contract references](contracts/README.md) |
| `docs/` | [Approval status and unresolved decisions](docs/APPROVAL-STATUS.md) |
| `migrations/`, `scripts/`, `.github/workflows/` | Reserved directories with no executable content |

The full Identity development workspace and its history are separate.
The starter test does not exercise the proposed Capture or Identity contracts.
