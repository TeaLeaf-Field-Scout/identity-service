# Identity operator operations

These are explicit human-operated procedures. They are not run at startup, by migrations, or by CI. Use only a newly provisioned, isolated Identity database. The bootstrap CLI refuses runtime/migration credentials, requires the `identity_bootstrap` membership and an interactive confirmation, and does not print passwords, activation proofs, MFA grants, or authenticator material. Do not execute it against an existing development database without separate approval.

## Provision the operator database role

Apply the additive migration first, using the normal [database procedure](DATABASE.md). Then, as the approved database owner/DBA, provision the restricted `NOLOGIN` group. In a private PowerShell session, configure the target database connection using a password prompt rather than putting passwords in commands:

```powershell
$env:PGHOST = '127.0.0.1'
$env:PGPORT = '25432'
$env:PGUSER = 'identity_user'
$env:PGDATABASE = 'identity_db'
psql -X -W --set=ON_ERROR_STOP=1 --file=scripts/provision-identity-bootstrap-role.sql
```

Install the security-definer routines as `identity_migrator`, which owns the Identity tables and schema:

```powershell
$env:PGUSER = 'identity_migrator'
psql -X -W --set=ON_ERROR_STOP=1 --file=scripts/provision-identity-operator-functions.sql
```

Create one individual operator login for each approved operator. The script prompts for the role name and uses psql's private password prompt. Do not grant the group to a shared human login, `identity_runtime`, or `identity_migrator`.

```powershell
$env:PGUSER = 'identity_user'
psql -X -W --set=ON_ERROR_STOP=1 --file=scripts/provision-identity-operator-login.sql
```

The individual login inherits only `identity_bootstrap`, which has `CONNECT`, schema `USAGE`, and `EXECUTE` on the listed `identity_operator` functions; it receives no direct table, sequence, or general write privileges. Review and retain operator database audit logs under the organization's approved access-control policy. Revoke access by running `REVOKE identity_bootstrap FROM <individual-role>;` as the DBA and disable the individual login. Existing, unexpired MFA grants should additionally be revoked with the CLI.

Remove temporary PowerShell role variables when the provisioning session ends:

```powershell
Remove-Item Env:PGHOST, Env:PGPORT, Env:PGUSER, Env:PGDATABASE
```

## Configure a local Mailpit sink

Mail delivery is disabled unless `IDENTITY_DELIVERY_PROVIDER=smtp` is explicitly set. The Compose Mailpit SMTP and web UI ports bind to loopback only. Start only the sink for local testing:

```powershell
docker compose --env-file .env.postgres up -d --wait mailpit
```

Set these values in an ignored `.env.operator` file. Never copy real credentials into it or commit it. The address allowlist must contain every synthetic recipient that the test will use; the adapter rejects other recipients.

```dotenv
IDENTITY_OPERATOR_DATABASE_URL=postgresql://identity_operator_name:<URL-ENCODED-PASSWORD>@127.0.0.1:25432/identity_db
IDENTITY_OPERATOR_CONFIRM=I_APPROVE_IDENTITY_OPERATOR_ACTIONS
NODE_ENV=development
IDENTITY_DELIVERY_PROVIDER=smtp
IDENTITY_SMTP_HOST=localhost
IDENTITY_SMTP_PORT=1025
IDENTITY_SMTP_SECURE=false
IDENTITY_SMTP_USER=
IDENTITY_SMTP_PASSWORD=
IDENTITY_EMAIL_FROM=identity@example.invalid
IDENTITY_DELIVERY_ALLOWED_RECIPIENTS=admin-test@example.invalid,supervisor-test@example.invalid,disease-test@example.invalid,reporting-test@example.invalid,worker-test@example.invalid
WEB_APP_ORIGIN=http://localhost:5173
ACTIVATION_TTL_MINUTES=1440
```

Open the isolated mail sink at `http://127.0.0.1:8025`. Do not expose it on a network interface. Never use real employee addresses or existing developer accounts in this test environment.

## First Administrator and MFA

After confirming the database is newly provisioned, the eighth migration is applied, the operator functions are installed, and a specifically approved individual operator login is configured, run the following command from the Identity repository:

```powershell
node -r ts-node/register scripts/identity-operator.ts bootstrap-admin
```

The command prompts for the initial Administrator's name and registered address, then requires typing `BOOTSTRAP`. It checks that there is no Administrator (including inactive Administrators), obtains the next unused Company User ID from `company_user_numbers`, hashes a random temporary secret with the existing Argon2id service, stores only an activation-proof digest, creates the initial `identity.users.manage` permission, and records the operator audit event. It sends a one-time activation invitation; it does not activate the account or create an authenticated session. If delivery fails, the activation proof is revoked and the pending account remains auditable.

1. Follow the received activation link in the approved Web application and set a new password. Activation proofs are one-time, account-bound, and expire according to `ACTIVATION_TTL_MINUTES` (maximum 24 hours).
2. Verify the Administrator identity and registered email out of band. Then issue the independent, initial grant:

   ```powershell
   node -r ts-node/register scripts/identity-operator.ts issue-mfa-grant
   ```

   Enter the Administrator's internal UUID and `initial`; confirm that the displayed Company User ID, name and registered address match the independently verified person. The grant is account- and purpose-bound, digest-only in PostgreSQL, valid for five minutes and consumed once. The CLI delivers it only to the registered address and never prints it. It is not put in a command, URL, log, local storage, or session storage.
3. Sign in through the Web login page. Only after valid credentials produce the backend's authorization-required response does the page show a masked, transient grant field. Submit the grant with the same credentials, then complete the existing TOTP enrollment and securely retain the recovery codes once. Only the successful enrollment confirmation returns the authenticated Administrator session.

To reissue an invitation to the same eligible pending Administrator after delivery issues are resolved:

```powershell
node -r ts-node/register scripts/identity-operator.ts reissue-admin-activation
```

For an authorized MFA reset, use `issue-mfa-grant` with purpose `reset` only after independently verifying the Administrator. It does not issue a session or change the password. To revoke outstanding enrollment grants and close pending enrollment attempts:

```powershell
node -r ts-node/register scripts/identity-operator.ts revoke-mfa-grants
```

Reissuance invalidates prior unconsumed activation proofs. A failed MFA-grant delivery triggers revocation; if the CLI cannot confirm revocation, stop and revoke the grants immediately with another authorized operator session. Five-minute expiration remains a final backstop, not a substitute for confirmed revocation.

## Activation, password recovery, and synthetic role accounts

After the first Administrator has activated and completed mandatory MFA, create the remaining accounts through the existing authenticated `POST /api/v1/accounts` endpoint in the isolated environment. Use generated synthetic names and the `.invalid` addresses in the local allowlist. No test accounts are created by the CLI and no existing database rows are changed.

| Backend role | Create / activate | Login expected |
|---|---|---|
| `ADMINISTRATOR` | Operator bootstrap only for the first account; subsequent accounts via authorized management API; activate and independently issue `initial` grant | Web only; mandatory MFA before an authenticated session |
| `SUPERVISOR` | Authorized account-management API and local activation email | Web password-only |
| `DISEASE_EXPERT` | Authorized account-management API and local activation email | Web password-only |
| `REPORTING_USER` | Authorized account-management API and local activation email | Web password-only |
| `FIELD_WORKER` | Authorized account-management API and local activation email | Mobile password-only; Web is rejected |

Use the existing activation page for invitation verification and password setup; activation itself creates no session. Then test login. Password recovery delivers its short-lived verification code only to the database-registered address. The recovery route is enumeration-neutral, consumes proofs once, revokes prior sessions on password replacement, and does not remove or bypass Administrator MFA. There is no resend endpoint. Never email a real recipient from tests.

For each role verify: correct password and activation state, wrong password, inactive account denial, correct application, opposite-application denial, `/auth/me`, logout and reuse of a revoked session. On Administrator, also verify initial enrollment, a fresh-code later login, expired/consumed/wrong-account grants, and that no token/session exists before TOTP confirmation. Automated coverage uses a disposable PostgreSQL container. A live Mobile application/device smoke test additionally requires an approved reachable HTTPS endpoint and a separately approved test device.

## Production email requirements

Production delivery is not selected automatically. An operator must deliberately set `IDENTITY_DELIVERY_PROVIDER=smtp`, provide the approved provider endpoint and credentials through the secret manager, use `IDENTITY_SMTP_SECURE=true`, and set `IDENTITY_DELIVERY_PRODUCTION_APPROVED=true` after provider approval. Supply `IDENTITY_EMAIL_FROM` and the exact HTTPS `WEB_APP_ORIGIN`. Store credentials outside source control and process arguments. Production identity mail must have a monitored delivery path, restricted SMTP credentials, bounce/abuse handling and the organization's approved retention policy. No real provider credentials, production sends, or recipient approvals are included in this implementation.
