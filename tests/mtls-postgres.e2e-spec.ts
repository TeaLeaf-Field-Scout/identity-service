import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import { JwtTokenService } from '../src/infrastructure/security/jwt-token.service';
import { readAuthConfig } from '../src/infrastructure/security/auth-config';
import { DrizzleSessionRepository } from '../src/infrastructure/repositories/drizzle-session.repository';
import { drizzle } from 'drizzle-orm/node-postgres';
import * as schema from '../src/infrastructure/database/schema';
import express from 'express';
import { evaluationRouter } from '../src/presentation/controllers/common-authorization';
import { CommonAuthorizationRepository } from '../src/infrastructure/repositories/common-authorization.repository';
import { Pool } from 'pg';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { Agent, createServer, request, type Server } from 'node:https';
import type { TLSSocket } from 'node:tls';
import { existsSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { disposablePki } from './disposable-pki';
import {
  PeerTrust,
  readMtls,
  RestrictedEvaluation,
  serverOptions,
  verifyServer,
  type Policy,
} from '../integration/mtls';
import { reviewKeys } from '../src/domain/permissions';

const runtime = process.env.MFA_INTEGRATION_RUNTIME_URL;
const operator = process.env.MFA_INTEGRATION_OPERATOR_URL;
function pool(value: string | undefined, role: string) {
  const url = new URL(value ?? '');
  if (
    url.hostname !== '127.0.0.1' ||
    url.pathname !== '/identity_mfa_test' ||
    url.username !== role ||
    !url.port ||
    ['15432', '25432'].includes(url.port) ||
    url.protocol !== 'postgresql:' ||
    !!url.search || !!url.hash
  )
    throw Error('Isolated database required');
  return new Pool({
    connectionString: value,
    max: 4,
    statement_timeout: 1500,
    connectionTimeoutMillis: 1500,
  });
}
const suite = runtime && operator ? describe : describe.skip;
suite('Isolated mutual TLS evaluation', () => {
  let pki: ReturnType<typeof disposablePki>,
    trust: PeerTrust,
    settings: NonNullable<ReturnType<typeof readMtls>>;
  let readerClosed = false;
  let db: Pool,
    reader: Pool,
    server: Server,
    port: number,
    jwt: JwtTokenService,
    token: string;
  const id = randomUUID(),
    assignment = randomUUID();
  const scope = { estateId: 'EST-TLS', divisionId: 'DIV-TLS' };
  const serviceConfig = (): Policy => ({
    validUntil: Date.now() + 300000,
    revoked: [],
    clients: [
      {
        caller: 'Review',
        enabled: true,
        pins: [pki.pin('Review'), pki.pin('next')],
        operations: [...reviewKeys],
      },
      {
        caller: 'Capture',
        enabled: true,
        pins: [pki.pin('Capture')],
        operations: [],
      },
      {
        caller: 'Cases',
        enabled: true,
        pins: [pki.pin('Cases')],
        operations: [],
      },
      {
        caller: 'Analytics',
        enabled: true,
        pins: [pki.pin('Analytics')],
        operations: [],
      },
    ],
  });
  function publish(policy: Policy) {
    writeFileSync(settings.policy, JSON.stringify(policy));
    trust.reload();
  }
  const agents = new Set<Agent>();
  function client(name = 'Review', limit = 1, ca = 'ca.pem') {
    const agent = new Agent({
      keepAlive: true,
      maxSockets: limit,
      maxCachedSessions: 0,
      minVersion: 'TLSv1.2',
      ca: pki.read(ca),
      rejectUnauthorized: true,
      checkServerIdentity: verifyServer,
      ...(name === 'none'
        ? {}
        : { cert: pki.read(name + '.pem'), key: pki.read(name + '.key') }),
    });
    agents.add(agent);
    return agent;
  }
  type Result = {
    status: number;
    decision?: string;
    reused: boolean;
    version?: string | null;
  };
  function post(
    agent: Agent,
    options: {
      permission?: string;
      auth?: string;
      scope?: typeof scope;
      host?: string;
      spoof?: boolean;
      secretPort?: number;
    } = {},
  ): Promise<Result> {
    const auth = options.auth ?? token;
    return new Promise((resolve, reject) => {
      const req = request(
        {
          host: '127.0.0.1',
          servername: options.host ?? 'localhost',
          port: options.secretPort ?? port,
          method: 'POST',
          path: '/api/v2/internal/authorization/evaluate',
          agent,
          headers: {
            'Content-Type': 'application/json',
            ...(auth ? { Authorization: 'Bearer ' + auth } : {}),
            ...(options.spoof
              ? {
                  'X-Forwarded-Client-Cert': 'Review',
                  'X-Service-Identity': 'Review',
                }
              : {}),
          },
          signal: AbortSignal.timeout(2000),
        },
        (res) => {
          const version = (res.socket as TLSSocket).getProtocol();
          let result = '';
          res.setEncoding('utf8');
          res.on('data', (chunk: string) => {
            result += chunk;
          });
          res.on('end', () => {
            try {
              const parsed = JSON.parse(result) as {
                decision?: string;
                correlationId?: string;
                error?: { correlationId?: string };
              };
              if (
                !(parsed.correlationId ?? parsed.error?.correlationId) ||
                result.includes(id)
              )
                throw Error();
              resolve({
                status: res.statusCode ?? 0,
                decision: parsed.decision,
                reused: req.reusedSocket,
                version,
              });
            } catch {
              reject(Error('Invalid HTTP envelope'));
            }
          });
        },
      );
      req.on('error', (err: NodeJS.ErrnoException) =>
        reject(new Error(err.code ?? 'transport')),
      );
      req.end(
        JSON.stringify({
          permission: options.permission ?? reviewKeys[0],
          scope: options.scope ?? scope,
        }),
      );
    });
  }
  async function issue() {
    const version = (
      await db.query<{ v: number }>(
        'select authorization_version as v from users where id=$1',
        [id],
      )
    ).rows[0].v;
    return (await jwt.issue(id, 'SUPERVISOR', version)).accessToken;
  }
  beforeAll(async () => {
    db = pool(operator, 'identity_user');
    reader = pool(runtime, 'identity_runtime');
    pki = disposablePki();
    settings = readMtls(
      new ConfigService({
        IDENTITY_MTLS_ENABLED: 'true',
        IDENTITY_MTLS_CA_FILE: pki.file('ca.pem'),
        IDENTITY_MTLS_CERT_FILE: pki.file('server.pem'),
        IDENTITY_MTLS_KEY_FILE: pki.file('server.key'),
        IDENTITY_MTLS_POLICY_FILE: pki.file('policy.json'),
        IDENTITY_MTLS_HANDSHAKE_MS: '2000',
        IDENTITY_MTLS_REQUEST_MS: '2000',
      }),
    )!;
    writeFileSync(settings.policy, JSON.stringify(serviceConfig()));
    trust = new PeerTrust(settings);
    await db.query(
      "insert into users(id,company_user_id,full_name,password_hash,role) values($1,'USR-MTLS','Synthetic','fixture','SUPERVISOR')",
      [id],
    );
    for (const [estate, division] of [
      ['EST-TLS', 'DIV-TLS'],
      ['EST-OtherTLS', 'DIV-OtherTLS'],
      ['EST-OtherTLS', 'DIV-TLS'],
    ]) {
      await db.query(
        'insert into estates(code) values ($1) on conflict do nothing',
        [estate],
      );
      await db.query(
        'insert into divisions(estate_id,code) select id,$2 from estates where code=$1',
        [estate, division],
      );
      if (estate !== scope.estateId && division === scope.divisionId) continue;
      const ref = estate === scope.estateId ? assignment : randomUUID();
      await db.query(
        'insert into organizational_assignments(id,user_id,estate_id,division_id) select $1,$2,e.id,d.id from estates e join divisions d on d.estate_id=e.id where e.code=$3 and d.code=$4',
        [ref, id, estate, division],
      );
      await db.query(
        'insert into scoped_grants(assignment_id,permission) values($1,$2)',
        [ref, reviewKeys[0]],
      );
    }
    jwt = new JwtTokenService(
      new JwtService(),
      readAuthConfig(new ConfigService()),
      new DrizzleSessionRepository(drizzle(reader, { schema })),
    );
    const evaluator = new RestrictedEvaluation(
      new CommonAuthorizationRepository(reader),
      { selected: async (_user, q) => q.pairs },
      trust,
    );
    const app = express();
    app.use(
      evaluationRouter({
        services: trust,
        delegated: jwt,
        evaluator,
        reserve: async () => true,
      }),
    );
    server = createServer(serverOptions(settings), app);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string')
      throw Error('Missing test listener');
    port = address.port;
  }, 30000);
  beforeEach(async () => {
    publish(serviceConfig());
    token = await issue();
  });
  afterEach(() => {
    for (const agent of agents) agent.destroy();
    agents.clear();
  });
  afterAll(async () => {
    try {
      server?.closeAllConnections();
      if (server?.listening)
        await new Promise<void>((resolve) => server.close(() => resolve()));
      await Promise.all([readerClosed ? undefined : reader?.end(), db?.end()]);
    } finally {
      if (pki) {
        pki.cleanup();
        expect(existsSync(pki.dir)).toBe(false);
      }
    }
  });
  it('authenticates both peers and delegates current authority', async () => {
    const r = await post(client());
    expect(r).toMatchObject({ status: 200, decision: 'ALLOW' });
    expect(['TLSv1.2', 'TLSv1.3']).toContain(r.version);
  });
  it.each(['none', 'foreignClient', 'expired', 'future', 'wrongUsage'])(
    'rejects %s during TLS even with forged proxy headers',
    async (name) => {
      await expect(post(client(name), { spoof: true })).rejects.toThrow(
        /ECONNRESET|ERR_SSL|EPROTO/,
      );
    },
  );
  it('rejects an untrusted server chain', async () => {
    await expect(post(client('Review', 1, 'foreign.pem'))).rejects.toThrow(
      /SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT_LOCALLY|CERT_SIGNATURE_FAILURE/,
    );
  });
  it('rejects ambiguous policies and unexpected fields', () => {
    const policy = serviceConfig();
    policy.clients[1].pins.push(policy.clients[0].pins[0]);
    expect(() => publish(policy)).toThrow();
    expect(() =>
      publish(Object.assign(serviceConfig(), { fallback: true })),
    ).toThrow();
  });
  it('denies after an authority change on a previously authorized connection', async () => {
    const agent = client();
    expect((await post(agent)).decision).toBe('ALLOW');
    await db.query(
      'update scoped_grants set revoked_at=now() where assignment_id=$1 and revoked_at is null',
      [assignment],
    );
    try {
      expect(await post(agent)).toMatchObject({ status: 401, reused: true });
      expect((await post(agent, { auth: await issue() })).decision).toBe(
        'DENY',
      );
    } finally {
      await db.query(
        'insert into scoped_grants(assignment_id,permission) values($1,$2)',
        [assignment, reviewKeys[0]],
      );
    }
  });
  it('rejects wrong server hostname', async () => {
    await expect(post(client(), { host: 'wrong.invalid' })).rejects.toThrow(
      'ERR_TLS_CERT_ALTNAME_INVALID',
    );
  });
  it('rejects client-only usage on a server at startup and at handshake', async () => {
    expect(() =>
      serverOptions({
        ...settings,
        cert: pki.file('badServer.pem'),
        key: pki.file('badServer.key'),
      }),
    ).toThrow();
    const bad = createServer({
      ...serverOptions(settings),
      cert: pki.read('badServer.pem'),
      key: pki.read('badServer.key'),
    });
    bad.listen(0, '127.0.0.1');
    try {
      await once(bad, 'listening');
      const address = bad.address();
      if (!address || typeof address === 'string') throw Error();
      await expect(
        post(client(), { secretPort: address.port }),
      ).rejects.toThrow(
        /INVALID_PURPOSE|UNSUITABLE_CERTIFICATE_PURPOSE|ERR_SSL/,
      );
    } finally {
      bad.closeAllConnections();
      bad.close();
    }
  });
  it.each(['unknown', 'ambiguous'])(
    'rejects %s service SAN despite valid chain and forwarded identity',
    async (name) => {
      const policy = serviceConfig();
      policy.clients[0].pins.push(pki.pin(name));
      publish(policy);
      expect((await post(client(name), { spoof: true })).status).toBe(403);
    },
  );
  it.each([
    ['Review', 'capture.observation.submit'],
    ['Review', 'analytics.report.read_scoped'],
    ['Capture', 'identity.users.manage'],
    ['Analytics', 'analytics.estate.export_scoped'],
    ['Cases', 'review.queue.read_scoped'],
    ['Review', 'review.history.read_scoped'],
    ['Review', 'review.history.read'],
    ['Review', 'review.details.read_scoped'],
    ['Review', 'review.unknown.read'],
  ])('denies %s requesting %s', async (name, permission) => {
    expect((await post(client(name), { permission, spoof: true })).status).toBe(
      403,
    );
  });
  it('narrows service operation scope without expanding registry eligibility', async () => {
    const policy = serviceConfig();
    policy.clients[0].operations = [reviewKeys[1]];
    publish(policy);
    expect((await post(client())).status).toBe(403);
    policy.clients[1].operations = [reviewKeys[0]];
    expect(() => publish(policy)).toThrow();
  });
  it('requires delegated authentication even with a valid peer', async () => {
    const agent = client();
    const signed = new JwtService();
    const claims = signed.decode<Record<string, unknown>>(token);
    const expired = signed.sign(
      {
        ...claims,
        iat: Math.floor(Date.now() / 1000) - 50,
        exp: Math.floor(Date.now() / 1000) - 1,
      },
      {
        algorithm: 'HS256',
        secret: readAuthConfig(new ConfigService()).secret,
      },
    );
    for (const auth of ['', 'invalid.bad.token', expired])
      expect((await post(agent, { auth })).status).toBe(401);
  });
  it('rejects revoked delegated sessions on existing connections', async () => {
    const agent = client();
    const claims = await jwt.verify(token);
    expect((await post(agent)).decision).toBe('ALLOW');
    await db.query(
      'update identity_sessions set revoked_at=now() where id=$1',
      [claims?.sessionId],
    );
    expect(await post(agent)).toMatchObject({ status: 401, reused: true });
  });
  it('rejects account deactivation and stale authority after reactivation', async () => {
    const agent = client();
    await db.query('update users set is_active=false where id=$1', [id]);
    try {
      expect((await post(agent)).status).toBe(401);
    } finally {
      await db.query('update users set is_active=true where id=$1', [id]);
    }
    expect((await post(agent)).status).toBe(401);
  });
  it('denies missing permission and wrong or crossed locations', async () => {
    const agent = client();
    expect(await post(agent, { permission: reviewKeys[1] })).toMatchObject({
      status: 200,
      decision: 'DENY',
    });
    for (const pair of [
      { ...scope, estateId: 'EST-OtherTLS' },
      { ...scope, divisionId: 'DIV-OtherTLS' },
      { ...scope, estateId: 'EST-missing' },
    ]) {
      expect(await post(agent, { scope: pair })).toMatchObject({
        status: 200,
        decision: 'DENY',
      });
    }
  });
  it('fails closed when trust configuration is invalid or unavailable', async () => {
    expect(() =>
      serverOptions({ ...settings, ca: pki.file('missing') }),
    ).toThrow();
    expect(() =>
      readMtls(
        new ConfigService({
          IDENTITY_MTLS_ENABLED: 'true',
          IDENTITY_MTLS_CA_FILE: 'relative',
        }),
      ),
    ).toThrow();
    const agent = client();
    expect((await post(agent)).decision).toBe('ALLOW');
    const config = serviceConfig();
    config.validUntil = Date.now() - 1;
    publish(config);
    expect((await post(agent)).status).toBe(503);
    writeFileSync(settings.policy, '{}');
    expect(() => trust.reload()).toThrow();
    expect((await post(agent)).status).toBe(503);
  });
  it('disables the service on the next pooled request', async () => {
    const agent = client();
    expect((await post(agent)).decision).toBe('ALLOW');
    const policy = serviceConfig();
    policy.clients[0].enabled = false;
    publish(policy);
    expect(await post(agent)).toMatchObject({ status: 403, reused: true });
  });
  it('supports concurrent rotation overlap and retires a leaf on old and new connections', async () => {
    const old = client(),
      next = client('next');
    const results = await Promise.all([post(old), post(next)]);
    expect(results.map((x) => x.decision)).toEqual(['ALLOW', 'ALLOW']);
    const policy = serviceConfig();
    policy.clients[0].pins[0].until = Date.now() - 1;
    publish(policy);
    expect(await post(old)).toMatchObject({ status: 403, reused: true });
    expect((await post(client())).status).toBe(403);
    expect((await post(next)).decision).toBe('ALLOW');
  });
  it('measures full cold, pooled and four-way bounded TLS decisions', async () => {
    for (const mode of ['cold', 'pooled', 'four']) {
      const c = mode === 'four' ? 4 : 1;
      const poolAgent = client('Review', c);
      const samples: number[] = [];
      for (let n = 0; n < 104; n += c) {
        await Promise.all(
          Array.from({ length: c }, async () => {
            const agent = mode === 'cold' ? client() : poolAgent;
            const start = performance.now();
            const result = await post(agent);
            const ms = performance.now() - start;
            expect(result.decision).toBe('ALLOW');
            if (n >= 4) {
              expect(result.reused).toBe(mode !== 'cold');
              samples.push(ms);
            }
            if (mode === 'cold') agent.destroy();
          }),
        );
      }
      samples.sort((a, b) => a - b);
      process.stdout.write(
        [
          'MTLS_SAMPLE',
          mode,
          samples.length,
          ...[49, 94, 98].map((i) => samples[i].toFixed(2)),
        ].join(' ') + '\n',
      );
    }
  }, 30000);
  it('permanently revokes a pinned leaf in this process including a pooled connection', async () => {
    const agent = client('next');
    expect((await post(agent)).decision).toBe('ALLOW');
    const policy = serviceConfig();
    policy.revoked = [pki.pin('next').sha256];
    publish(policy);
    expect(await post(agent)).toMatchObject({ status: 403, reused: true });
    publish(serviceConfig());
    expect((await post(client('next'))).status).toBe(403);
  });
  it('returns unavailable instead of a stale positive when the database fails', async () => {
    const agent = client();
    expect((await post(agent)).decision).toBe('ALLOW');
    await reader.end();
    readerClosed = true;
    expect((await post(agent)).status).toBe(503);
  });
});
