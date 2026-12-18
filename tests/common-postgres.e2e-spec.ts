import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import { JwtTokenService } from '../src/infrastructure/security/jwt-token.service';
import { readAuthConfig } from '../src/infrastructure/security/auth-config';
import { DrizzleSessionRepository } from '../src/infrastructure/repositories/drizzle-session.repository';
import { drizzle } from 'drizzle-orm/node-postgres';
import * as schema from '../src/infrastructure/database/schema';
import express from 'express';
import request from 'supertest';
import { evaluationRouter } from '../src/presentation/controllers/common-authorization';
import { Client } from 'pg';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import {
  CommonAuthorizationRepository,
  evaluationSql,
  evaluationParams,
} from '../src/infrastructure/repositories/common-authorization.repository';
import { CommonAuthorization } from '../src/application/use-cases/common-authorization';
import type { Evaluation } from '../src/domain/evaluation';

const runtime = process.env.MFA_INTEGRATION_RUNTIME_URL;
const operator = process.env.MFA_INTEGRATION_OPERATOR_URL;
const suite = runtime && operator ? describe : describe.skip;
function connect(value: string | undefined, role: string) {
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
    throw Error('Expected isolated database');
  return new Client({ connectionString: value });
}
suite('Common authorization on isolated PostgreSQL', () => {
  let db: Client, reader: Client, auth: CommonAuthorization;
  const session = {
    id: randomUUID(),
    sessionId: randomUUID(),
    version: 0,
    exp: Math.floor(Date.now() / 1000) + 900,
    mobile: false,
  };
  const permission = 'review.queue.read_scoped';
  const a = { estateId: 'EST-DA', divisionId: 'DIV-D1' };
  const b = { estateId: 'EST-DB', divisionId: 'DIV-D2' };
  const crossed = { ...b, divisionId: a.divisionId };
  const query: Evaluation = { permission, mode: 'exact', pairs: [a] };
  const evaluate = (q = query) => auth.evaluate('Review', session, q);
  const first = randomUUID();
  beforeAll(async () => {
    db = connect(operator, 'identity_user');
    reader = connect(runtime, 'identity_runtime');
    await db.connect();
    await reader.connect();
    await db.query(
      "INSERT INTO users(id,company_user_id,full_name,password_hash,role) VALUES ($1,'USR-Eval','Synthetic evaluator','fixture','SUPERVISOR')",
      [session.id],
    );
    for (const pair of [a, b, crossed]) {
      await db.query(
        'INSERT INTO estates(code) VALUES ($1) ON CONFLICT DO NOTHING',
        [pair.estateId],
      );
      await db.query(
        'INSERT INTO divisions(estate_id,code) SELECT id,$2 FROM estates WHERE code=$1',
        [pair.estateId, pair.divisionId],
      );
      if (pair === crossed) continue;
      const assignment = pair === a ? first : randomUUID();
      await db.query(
        'INSERT INTO organizational_assignments(id,user_id,estate_id,division_id) SELECT $1,$2,e.id,d.id FROM estates e JOIN divisions d ON d.estate_id=e.id WHERE e.code=$3 AND d.code=$4',
        [assignment, session.id, pair.estateId, pair.divisionId],
      );
      await db.query(
        'INSERT INTO scoped_grants(assignment_id,permission) VALUES ($1,$2)',
        [assignment, permission],
      );
    }
    auth = new CommonAuthorization(new CommonAuthorizationRepository(reader), {
      selected: async (_u, q) => q.pairs,
    });
  });
  beforeEach(async () => {
    session.sessionId = randomUUID();
    const row = await db.query<{ authorization_version: number }>(
      "INSERT INTO identity_sessions(id,user_id,role,authorization_version,expires_at) SELECT $1,id,role,authorization_version,now()+interval '15 minutes' FROM users WHERE id=$2 RETURNING authorization_version",
      [session.sessionId, session.id],
    );
    session.version = row.rows[0].authorization_version;
  });
  afterAll(async () => {
    await reader?.end();
    await db?.end();
  });
  it('enforces parent-qualified public pairs with no Cartesian products', async () => {
    for (const pair of [
      crossed,
      { ...a, divisionId: b.divisionId },
      { ...a, estateId: 'EST-Missing' },
    ]) {
      await expect(
        evaluate({ ...query, pairs: [pair] }),
      ).resolves.toMatchObject({ decision: 'DENY', scopes: [] });
    }
    const result = await evaluate({
      ...query,
      mode: 'collection',
      pairs: [a, crossed, b],
    });
    expect(result.scopes).toHaveLength(2);
    expect(result.scopes).toEqual(expect.arrayContaining([a, b]));
    expect(JSON.stringify(result)).not.toContain(session.id);
    await expect(
      evaluate({ ...query, permission: 'review.details.read' }),
    ).resolves.toMatchObject({ decision: 'DENY' });
  });
  it('checks a signed delegated JWT against the current database session on every request', async () => {
    const sessions = new DrizzleSessionRepository(drizzle(reader, { schema }));
    const jwt = new JwtTokenService(
      new JwtService(),
      readAuthConfig(new ConfigService()),
      sessions,
    );
    const issued = await jwt.issue(session.id, 'SUPERVISOR', session.version);
    const claims = await jwt.verify(issued.accessToken);
    if (!claims) throw new Error('Fixture authentication failed');
    const app = express();
    app.use(
      evaluationRouter({
        services: { authenticate: async () => 'Review' },
        delegated: jwt,
        reserve: async () => true,
        evaluator: auth,
      }),
    );
    const call = () =>
      request(app)
        .post('/api/v2/internal/authorization/evaluate')
        .set('Authorization', 'Bearer ' + issued.accessToken)
        .send({ permission, scope: a });
    expect((await call().expect(200)).body).toMatchObject({
      decision: 'ALLOW',
      subject: 'USR-Eval',
    });
    await sessions.revoke(session.id, claims.sessionId);
    await call().expect(401);
  });
  it('samples warm decisions and inspects the actual query plan', async () => {
    const plan = await reader.query<Record<string, string>>(
      'EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) ' + evaluationSql,
      evaluationParams(session, query),
    );
    const nodes = plan.rows.map((r) => r['QUERY PLAN']);
    const indexes = nodes.flatMap(
      (line) => line.match(/(?:using|Index Scan on) ([a-z_]+)/)?.[1] ?? [],
    );
    expect(nodes.some((l) => l.includes('Limit'))).toBe(true);
    const times: number[] = [];
    for (let i = 0; i < 105; i++) {
      const start = performance.now();
      const result = await evaluate();
      if (i >= 5) times.push(performance.now() - start);
      expect(result.decision).toBe('ALLOW');
    }
    times.sort((x, y) => x - y);
    process.stdout.write(
      [
        'EVALUATOR_SAMPLE',
        'Synthetic exact pair, n=100, ms p50/p95/p99',
        ...[49, 94, 98].map((i) => times[i].toFixed(2)),
        'indexes',
        indexes.join(','),
      ].join(' ') + '\n',
    );
  });
  it('observes explicit session revocation', async () => {
    await db.query(
      'UPDATE identity_sessions SET revoked_at=now() WHERE id=$1',
      [session.sessionId],
    );
    await expect(evaluate()).rejects.toMatchObject({ status: 401 });
  });
  it('blocks deactivated accounts even with an earlier delegated token', async () => {
    await db.query('UPDATE users SET is_active=false WHERE id=$1', [
      session.id,
    ]);
    try {
      await expect(evaluate()).rejects.toMatchObject({ status: 401 });
    } finally {
      await db.query('UPDATE users SET is_active=true WHERE id=$1', [
        session.id,
      ]);
    }
  });
  it('reads one committed snapshot during concurrent revocation and rejects stale sessions after commit', async () => {
    await db.query('BEGIN');
    try {
      await db.query(
        'UPDATE scoped_grants SET revoked_at=now() WHERE assignment_id=$1',
        [first],
      );
      await expect(evaluate()).resolves.toMatchObject({
        decision: 'ALLOW',
        authorizationVersion: session.version,
      });
      await db.query('COMMIT');
    } catch (e) {
      await db.query('ROLLBACK');
      throw e;
    }
    await expect(evaluate()).rejects.toMatchObject({ status: 401 });
  });
  it('denies the revoked pair after a fresh login without revoking a different pair', async () => {
    await expect(evaluate()).resolves.toMatchObject({ decision: 'DENY' });
    await expect(evaluate({ ...query, pairs: [b] })).resolves.toMatchObject({
      decision: 'ALLOW',
    });
  });
});
