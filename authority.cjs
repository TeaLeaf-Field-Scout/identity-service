const fs = require('fs'),
  https = require('https'),
  crypto = require('crypto'),
  express = require('express');
const load = (x) => require('./dist/' + x);
const { CommonAuthorization, EvaluationFailure } = load(
  'application/use-cases/common-authorization',
);
const { CommonAuthorizationRepository } = load(
  'infrastructure/repositories/common-authorization.repository',
);
const { evaluationBody } = load(
  'presentation/controllers/common-authorization',
);
const pem = (x) => fs.readFileSync('/run/' + x);
exports.install = async (app) => {
  const db = app.get(
    load('infrastructure/database/database.provider').DATABASE_POOL,
  );
  const tokens = app.get(
    load('application/ports/token-service.port').TOKEN_SERVICE,
  );
  const jwk = {
    ...crypto.createPublicKey(pem('verify.pem')).export({ format: 'jwk' }),
    kid: process.env.CENTRAL_KID,
    use: 'sig',
    alg: 'RS256',
  };
  const privateApi = express();
  const jwks = (_, res) => res.json({ keys: [jwk] });
  app.getHttpAdapter().get('/.well-known/jwks.json', jwks);
  app.getHttpAdapter().get('/central/health', async (_, res) => {
    try {
      await db.query('select 1 from public.identity_sessions limit 0');
      res.sendStatus(200);
    } catch {
      res.sendStatus(503);
    }
  });
  const memberships = async (user) => {
    const { rows } = await db.query(
      'select e.code as "estateId",d.code as "divisionId" from organizational_assignments a join estates e on e.id=a.estate_id and e.status=\'active\' join divisions d on d.id=a.division_id and d.estate_id=e.id and d.status=\'active\' where a.user_id=$1 and a.revoked_at is null limit 101',
      [user.id],
    );
    if (rows.length > 100) throw new EvaluationFailure(503);
    return rows;
  };
  const store = new CommonAuthorizationRepository(db);
  const evaluator = new CommonAuthorization(store, {
    async selected(user, q) {
      const active = await memberships(user);
      return active.filter((a) =>
        q.pairs.some(
          (p) => p.estateId === a.estateId && p.divisionId === a.divisionId,
        ),
      );
    },
  });
  const limits = new Map();
  privateApi.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    const cn = req.socket.getPeerCertificate().subject?.CN;
    if (
      !req.socket.authorized ||
      !['review', 'capture', 'cases', 'analytics'].includes(cn)
    )
      return res.sendStatus(403);
    res.locals.caller = cn[0].toUpperCase() + cn.slice(1);
    const t = Math.floor(Date.now() / 1000);
    const n = limits.get(cn)?.t === t ? limits.get(cn).n + 1 : 1;
    limits.set(cn, { t, n });
    if (n > 60) return res.sendStatus(429);
    next();
  });
  privateApi.get('/.well-known/jwks.json', jwks);
  privateApi.use(express.json({ limit: 8192, inflate: false }));
  privateApi.use(async (req, res, next) => {
    try {
      const token = /^Bearer ([\w-]+\.[\w-]+\.[\w-]+)$/.exec(
        req.headers.authorization || '',
      )?.[1];
      const u = token && (await tokens.verify(token));
      if (!u) return res.sendStatus(401);
      const current = await store.current(u, {
        pairs: [],
        permission: 'review.queue.read_scoped',
      });
      if (
        !current ||
        current.authorizationVersion !== u.version ||
        current.expiresAt <= new Date() ||
        (current.role === 'FIELD_WORKER') !== u.mobile ||
        (current.role === 'ADMINISTRATOR' &&
          (!u.mfaVersion || u.mfaVersion !== current.factorVersion))
      )
        return res.sendStatus(401);
      res.locals.user = u;
      res.locals.role = current.role;
      next();
    } catch (e) {
      next(e);
    }
  });
  privateApi.post(
    '/api/v2/internal/authorization/evaluate',
    async (req, res, next) => {
      try {
        res.json(
          await evaluator.evaluate(
            res.locals.caller,
            res.locals.user,
            evaluationBody(req.body),
          ),
        );
      } catch (e) {
        next(e);
      }
    },
  );
  privateApi.get('/session', async (req, res, next) => {
    try {
      const { user, role, caller } = res.locals;
      const data = { id: user.id, role };
      if (caller === 'Review' && role === 'SUPERVISOR')
        data.pairs = await memberships(user);
      res.json(data);
    } catch (e) {
      next(e);
    }
  });
  privateApi.use((e, req, res, next) =>
    res.sendStatus(
      e instanceof EvaluationFailure
        ? e.status
        : e.type === 'entity.parse.failed'
          ? 400
          : 503,
    ),
  );
  const server = https.createServer(
    {
      key: pem('identity.key'),
      cert: pem('identity.pem'),
      ca: pem('ca.pem'),
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
    },
    privateApi,
  );
  await new Promise((resolve, reject) =>
    server.once('error', reject).listen(3443, '0.0.0.0', resolve),
  );
};
