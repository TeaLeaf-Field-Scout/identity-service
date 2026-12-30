import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { config as loadDotEnv } from 'dotenv';
import { isEmail } from 'class-validator';
import { Client } from 'pg';
import { ConfigService } from '@nestjs/config';
import { businessId } from '../src/domain/accounts';
import { administrationKeys, eligibleV1, isActive, registry, type Definition } from '../src/domain/permissions';
import { proof, digest } from '../src/application/use-cases/passwords';
import { Argon2PasswordService } from '../src/infrastructure/security/argon2-password.service';
import { readIdentityDeliveryConfig } from '../src/infrastructure/delivery/delivery-config';
import { SmtpIdentityDelivery } from '../src/infrastructure/delivery/smtp-identity-delivery';

type OperatorIdentity = {
  user_id: string;
  company_user_id: string;
  full_name: string;
  email: string;
  role: string;
  is_active: boolean;
  factor_version: number;
  factor_secret_present: boolean;
};

function activationMinutes() {
  const raw = process.env.ACTIVATION_TTL_MINUTES ?? '1440';
  const value = Number(raw);
  if (!/^\d+$/.test(raw) || value < 1 || value > 1440)
    throw new Error('Invalid activation lifetime configuration');
  return value;
}

function delivery() {
  const configuration = readIdentityDeliveryConfig(
    new ConfigService(process.env),
  );
  if (!configuration)
    throw new Error('Explicit identity email delivery is required');
  return new SmtpIdentityDelivery(configuration);
}

async function prompt(question: string) {
  const terminal = createInterface({ input: stdin, output: stdout });
  try {
    return (await terminal.question(question)).trim();
  } finally {
    terminal.close();
  }
}

async function operatorClient() {
  if (stdin.isTTY !== true || stdout.isTTY !== true)
    throw new Error('Operator commands require an interactive terminal');
  if (
    process.env.IDENTITY_OPERATOR_CONFIRM !==
    'I_APPROVE_IDENTITY_OPERATOR_ACTIONS'
  )
    throw new Error('Set the explicit operator confirmation in the private environment');
  const raw = process.env.IDENTITY_OPERATOR_DATABASE_URL;
  if (!raw) throw new Error('IDENTITY_OPERATOR_DATABASE_URL is required');
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('Operator database URL is invalid');
  }
  if (
    url.protocol !== 'postgres:' &&
    url.protocol !== 'postgresql:'
  ) {
    throw new Error('Operator database URL must use PostgreSQL');
  }
  if (
    decodeURIComponent(url.pathname.slice(1)) !== 'identity_db' ||
    decodeURIComponent(url.username) === 'identity_runtime' ||
    decodeURIComponent(url.username) === 'identity_migrator'
  ) {
    throw new Error('Operator database URL targets an unauthorized role or database');
  }

  const sslmode = url.searchParams.get('sslmode');
  if (
    !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) &&
    !['require', 'verify-ca', 'verify-full'].includes(sslmode ?? '')
  ) {
    throw new Error('Remote operator database connections must require TLS');
  }
  const client = new Client({
    connectionString: raw,
    application_name: 'identity-operator',
    connectionTimeoutMillis: 5000,
    statement_timeout: 5000,
    query_timeout: 7000,
    keepAlive: false,
  });
  await client.connect();
  try {
    const result = await client.query<{
      database: string;
      role: string;
      is_superuser: boolean;
      is_bootstrap_member: boolean;
    }>(`
      SELECT current_database() AS database,
             session_user AS role,
             current_setting('is_superuser') = 'on' AS is_superuser,
             pg_has_role(current_user, 'identity_bootstrap', 'MEMBER') AS is_bootstrap_member
    `);
    const identity = result.rows[0];
    if (
      identity.database !== 'identity_db' ||
      identity.is_superuser ||
      !identity.is_bootstrap_member ||
      identity.role === 'identity_runtime' ||
      identity.role === 'identity_migrator'
    ) {
      throw new Error('Connected database role is not authorized for operator actions');
    }
    return client;
  } catch (error) {
    await client.end();
    throw error;
  }
}

function requireDeliveryApproval() {
  const configured = delivery();
  return configured;
}

async function bootstrap() {
  const fullName = await prompt('Initial Administrator full name: ');
  const email = (await prompt('Verified Administrator email: ')).toLowerCase();
  if (!fullName || fullName.length > 150 || !isEmail(email))
    throw new Error('Valid full name and email are required');
  if (
    (await prompt('Type BOOTSTRAP to create the first Administrator: ')) !==
    'BOOTSTRAP'
  ) {
    throw new Error('Operator cancelled bootstrap');
  }

  const mail = requireDeliveryApproval();
  const client = await operatorClient();
  try {
    const number = await client.query<{ n: string }>(
      'SELECT identity_operator.reserve_first_admin_number()::text AS n',
    );
    const companyUserId = businessId('USR', number.rows[0].n);
    const activation = proof(activationMinutes());
    const passwordHash = await new Argon2PasswordService().hash(
      randomBytes(32).toString('base64url'),
    );
    const created = await client.query<{
      user_id: string;
      company_user_id: string;
    }>(
      `SELECT * FROM identity_operator.create_first_admin(
        $1, $2, $3, $4, $5, $6
      )`,
      [
        companyUserId,
        fullName,
        email,
        passwordHash,
        activation.record.digest,
        activation.record.expiresAt,
      ],
    );
    const account = created.rows[0];
    try {
      await mail.sendActivation(
        account.user_id,
        email,
        activation.token,
        activation.record.expiresAt,
        account.company_user_id,
      );
    } catch {
      try {
        const revoked = await client.query(
          'SELECT identity_operator.revoke_admin_activation($1, $2, $3) AS revoked',
          [account.user_id, email, activation.record.digest],
        );
        if (!revoked.rows[0].revoked)
          throw new Error('Activation proof revocation was not confirmed');
      } catch {
        console.error(
          'Invitation delivery failed and activation proof revocation could not be confirmed. Stop and have an authorized database operator inspect the pending account.',
        );
        process.exitCode = 2;
        return;
      }
      console.error(
        'The pending Administrator was created, the activation proof was revoked, and invitation delivery failed. Reissue it with the documented operator command.',
      );
      process.exitCode = 2;
      return;
    }
    console.log(
      `Pending Administrator created (${account.company_user_id}); an activation invitation was sent to the verified address.`,
    );
  } finally {
    await client.end();
  }
}

async function loadTarget(
  client: Client,
  userId: string,
): Promise<OperatorIdentity> {
  const result = await client.query<OperatorIdentity>(
    'SELECT * FROM identity_operator.inspect_admin_for_mfa_grant($1)',
    [userId],
  );
  const account = result.rows[0];
  if (!account || account.role !== 'ADMINISTRATOR')
    throw new Error('Target is not an eligible Administrator');
  return account;
}

async function grantCapabilities(args: string[]) {
  const [id, company, version, ticket, ...keys] = args;
  const supported: Readonly<Record<string, Definition>> = registry;
  const expected = Number(version);
  if (!/^[A-Za-z0-9_-]{4,64}$/.test(ticket ?? '') ||
      !Number.isSafeInteger(expected) || expected < 1 ||
      !keys.length || new Set(keys).size !== keys.length ||
      !keys.every(key => administrationKeys.some(k =>
        k === key && isActive(supported[k].status) &&
        eligibleV1('Identity', 'ADMINISTRATOR', k))))
    throw new Error('Invalid approval parameters');

  const url = new URL(process.env.IDENTITY_OPERATOR_DATABASE_URL ?? '');
  if (url.host !== '127.0.0.1:25432' || url.search)
    throw new Error('Local operator connection required');
  const client = await operatorClient();
  try {
    const inspect = async () => {
      const target = await loadTarget(client, id);
      if (target.company_user_id !== company || !target.is_active ||
          !target.factor_secret_present || target.factor_version < 1 ||
          !target.full_name || !target.email)
        throw new Error('Ineligible target');
      return target;
    };
    const target = await inspect();
    console.log('Verify registered Administrator:', company, target.full_name, target.email);
    console.log('Ticket:', ticket, 'Expected authorization version:', expected);
    console.log('Grant and revoke prior sessions:', keys.join(', '));
    const answer = await prompt('Type GRANT ' + company + ' to confirm: ');
    if (answer !== 'GRANT ' + company) throw new Error('Cancelled');

    await client.query('BEGIN ISOLATION LEVEL SERIALIZABLE');
    const audits: string[] = [];
    try {
      const current = await inspect();
      if (current.email !== target.email || current.full_name !== target.full_name ||
          current.factor_version !== target.factor_version)
        throw new Error('Target changed');
      for (const key of keys) {
        const result = await client.query<{ audit_id: string }>(
          'SELECT public.set_management_capability($1::uuid,$2::text,$3::text,$4::integer,$5::text,true,$6::text) AS audit_id',
          [id, company, target.email, expected + audits.length, key, ticket],
        );
        const audit = result.rows[0]?.audit_id;
        if (!audit || audits.includes(audit)) throw new Error('Missing audit');
        audits.push(audit);
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    }
    console.log('Committed. Audit IDs:', audits.join(', '));
  } finally {
    await client.end();
  }
}

async function grantManagement() {
  const userId = await prompt('Administrator internal user UUID: ');
  const company = await prompt('Approved Company User ID: ');
  const expectedVersion = Number(await prompt('Verified authorization version: '));
  if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1)
    throw new Error('Invalid version');
  const client = await operatorClient();
  try {
    const target = await loadTarget(client, userId);
    if (target.company_user_id !== company || !target.is_active ||
        !target.factor_secret_present || !target.email)
      throw new Error('Ineligible target');
    console.log(`Target: ${company} | ${target.full_name} | ${target.email}`);
    const confirm = await prompt(
      'Verify independent management approval and all target details. Type GRANT to assign identity.users.manage and revoke sessions: ',
    );
    if (confirm !== 'GRANT') throw new Error('Cancelled');
    const result = await client.query<{ audit_id: string }>(
      'SELECT public.grant_administrator_management($1,$2,$3,$4) AS audit_id',
      [userId, company, target.email, expectedVersion],
    );
    console.log('Management granted. Audit ID:', result.rows[0].audit_id);
  } finally {
    await client.end();
  }
}

async function issueGrant() {
  const userId = await prompt('Administrator internal user UUID: ');
  const purpose = await prompt('Grant purpose (initial/reset): ');
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(userId))
    throw new Error('Enter a valid Administrator UUID');
  if (purpose !== 'initial' && purpose !== 'reset')
    throw new Error('Grant purpose must be initial or reset');

  const mail = requireDeliveryApproval();
  const client = await operatorClient();
  try {
    const account = await loadTarget(client, userId);
    if (!account.is_active || account.factor_secret_present)
      throw new Error('Target is not eligible for an enrollment grant');
    console.log(
      `Target: ${account.company_user_id} | ${account.full_name} | ${account.email}`,
    );
    if (
      (await prompt('Verify the person and registered address out of band. Type ISSUE to continue: ')) !==
      'ISSUE'
    ) {
      throw new Error('Operator cancelled grant issuance');
    }
    const grant = randomBytes(32).toString('base64url');
    const issued = await client.query<{ expires_at: Date }>(
      `SELECT * FROM identity_operator.issue_admin_mfa_grant(
        $1, $2, $3, $4
      )`,
      [userId, account.email, purpose, digest(grant)],
    );
    try {
      await mail.sendMfaEnrollmentGrant(
        userId,
        account.email,
        grant,
        new Date(issued.rows[0].expires_at),
      );
    } catch {
      try {
        const revoked = await client.query(
          'SELECT identity_operator.revoke_admin_mfa_grants($1, $2) AS revoked',
          [userId, account.email],
        );
        if (revoked.rows[0].revoked < 1)
          throw new Error('Grant revocation was not confirmed');
      } catch {
        console.error(
          'Grant delivery failed and revocation could not be confirmed. Treat the short-lived grant as outstanding and have an authorized operator revoke it immediately.',
        );
        process.exitCode = 2;
        return;
      }
      console.error(
        'Grant delivery failed; outstanding Administrator enrollment grants were revoked.',
      );
      process.exitCode = 2;
      return;
    }
    console.log(
      'Administrator enrollment grant issued and delivered to the verified registered address. The grant value was not displayed.',
    );
  } finally {
    await client.end();
  }
}

async function revokeGrants() {
  const userId = await prompt('Administrator internal user UUID: ');
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(userId))
    throw new Error('Enter a valid Administrator UUID');
  const client = await operatorClient();
  try {
    const account = await loadTarget(client, userId);
    console.log(
      `Target: ${account.company_user_id} | ${account.full_name} | ${account.email}`,
    );
    if (
      (await prompt('Type REVOKE to invalidate outstanding grants and enrollment attempts: ')) !==
      'REVOKE'
    ) {
      throw new Error('Operator cancelled grant revocation');
    }
    const result = await client.query<{ revoke_admin_mfa_grants: number }>(
      'SELECT identity_operator.revoke_admin_mfa_grants($1, $2)',
      [userId, account.email],
    );
    console.log(
      `Revocation completed; ${result.rows[0].revoke_admin_mfa_grants} outstanding grant(s) were invalidated.`,
    );
  } finally {
    await client.end();
  }
}

async function reissueActivation() {
  const userId = await prompt('Pending Administrator internal user UUID: ');
  const expectedEmail = (await prompt('Verified registered email: ')).toLowerCase();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(userId) || !isEmail(expectedEmail))
    throw new Error('Valid Administrator UUID and registered email are required');
  const mail = requireDeliveryApproval();
  const client = await operatorClient();
  try {
    const activation = proof(activationMinutes());
    const issued = await client.query<{
      company_user_id: string;
      full_name: string;
      email: string;
    }>(
      `SELECT * FROM identity_operator.issue_admin_activation($1, $2, $3, $4)`,
      [
        userId,
        expectedEmail,
        activation.record.digest,
        activation.record.expiresAt,
      ],
    );
    const account = issued.rows[0];
    try {
      await mail.sendActivation(
        userId,
        account.email,
        activation.token,
        activation.record.expiresAt,
        account.company_user_id,
      );
    } catch {
      try {
        const revoked = await client.query(
          'SELECT identity_operator.revoke_admin_activation($1, $2, $3) AS revoked',
          [userId, account.email, activation.record.digest],
        );
        if (!revoked.rows[0].revoked)
          throw new Error('Activation proof revocation was not confirmed');
      } catch {
        console.error(
          'Activation delivery failed and proof revocation could not be confirmed. Stop and have an authorized database operator inspect the pending account.',
        );
        process.exitCode = 2;
        return;
      }
      console.error(
        'The activation proof was revoked after delivery failed. Retry only after resolving delivery.',
      );
      process.exitCode = 2;
      return;
    }
    console.log(
      `Activation invitation reissued for ${account.company_user_id}; no proof value was displayed.`,
    );
  } finally {
    await client.end();
  }
}

async function main() {
  if (stdin.isTTY !== true || stdout.isTTY !== true)
    throw new Error('Operator commands require an interactive terminal');
  loadDotEnv({ path: '.env.operator', quiet: true });
  const command = process.argv[2];
  if (command === 'recover-failed-activation') {
    const id = await prompt('Verified Administrator UUID: ');
    const company = await prompt('Verified Company User ID: ');
    const email = (await prompt('Verified registered email: ')).toLowerCase();
    if (!requireDeliveryApproval().acceptsRecipient(email))
      throw new Error('Recipient not approved');
    const client = await operatorClient();
    try {
      await client.query('SELECT public.recover_failed_activation($1,$2,$3)', [
        id, company, email,
      ]);
      console.log('Recovered to pending activation. No invitation sent.');
    } finally {
      await client.end();
    }
    return;
  }
  if (command === 'grant-management') return grantManagement();
  if (command === 'grant-capabilities') return grantCapabilities(process.argv.slice(3));
  if (command === 'bootstrap-admin') return bootstrap();
  if (command === 'issue-mfa-grant') return issueGrant();
  if (command === 'revoke-mfa-grants') return revokeGrants();
  if (command === 'reissue-admin-activation') return reissueActivation();
  throw new Error(
    'Use grant-capabilities, grant-management, bootstrap-admin, issue-mfa-grant, revoke-mfa-grants, or reissue-admin-activation',
  );
}

void main().catch(() => {
  console.error(
    'Identity operator command failed safely. Inspect configuration and eligibility without sharing secrets or proof values.',
  );
  process.exitCode = 1;
});
