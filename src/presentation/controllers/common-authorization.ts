import { randomUUID } from 'node:crypto';
import type { Socket } from 'node:net';
import { Router, json, type Request, type Response } from 'express';
import {
  CommonAuthorization,
  EvaluationFailure,
  type Delegation,
} from '../../application/use-cases/common-authorization';
import {
  pairV2,
  type PublicPairV2,
} from '../../application/use-cases/public-identifiers';
import {
  maxPairs,
  sameLocation,
  type Caller,
  type Evaluation,
} from '../../domain/evaluation';

export interface ServiceAuthentication {
  // Future adapter verifies the peer certificate directly on this connection.
  authenticate(connection: Socket): Promise<Caller | undefined>;
}
export interface Boundary {
  services: ServiceAuthentication;
  delegated: { verify(token: string): Promise<Delegation | undefined> };
  reserve(caller: Caller): Promise<boolean>;
  evaluator: CommonAuthorization;
}
function invalid(): never {
  throw new EvaluationFailure(400);
}
function fields(value: unknown, keys: string[]): Record<string, unknown> {
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.keys(value).length !== keys.length ||
    !keys.every((k) => Object.hasOwn(value, k))
  )
    invalid();
  return value as Record<string, unknown>;
}
export function evaluationBody(value: unknown): Evaluation {
  const exact =
    !!value && typeof value === 'object' && Object.hasOwn(value, 'scope');
  const body = fields(value, ['permission', exact ? 'scope' : 'scopes']);
  if (
    typeof body.permission !== 'string' ||
    !/^[a-z]+\.[a-z_]+\.[a-z_]+$/.test(body.permission)
  )
    invalid();
  const raw = exact ? [body.scope] : body.scopes;
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > maxPairs) invalid();
  const pairs: PublicPairV2[] = [];
  for (const candidate of raw as unknown[]) {
    const { estateId, divisionId } = fields(candidate, [
      'estateId',
      'divisionId',
    ]);
    if (typeof estateId !== 'string' || typeof divisionId !== 'string')
      invalid();
    try {
      const pair = pairV2({ estateCode: estateId, divisionCode: divisionId });
      if (pairs.some((p) => sameLocation(pair, p))) invalid();
      pairs.push(pair);
    } catch {
      invalid();
    }
  }
  return {
    permission: body.permission,
    mode: exact ? 'exact' : 'collection',
    pairs,
  };
}
const codes = {
  400: 'INVALID_REQUEST',
  401: 'INVALID_AUTHENTICATION',
  403: 'CALLER_FORBIDDEN',
  429: 'RATE_LIMITED',
  503: 'UNAVAILABLE',
} as const;
async function evaluate(req: Request, b: Boundary) {
  const caller = await b.services.authenticate(req.socket);
  if (!caller || !['Review', 'Analytics', 'Capture', 'Cases'].includes(caller))
    throw new EvaluationFailure(403);
  if ((await b.reserve(caller)) !== true) throw new EvaluationFailure(429);
  const bearer =
    /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(
      req.headers.authorization ?? '',
    );
  if (!bearer) throw new EvaluationFailure(401);
  const user = await b.delegated.verify(bearer[1]);
  if (!user) throw new EvaluationFailure(401);
  return b.evaluator.evaluate(caller, user, evaluationBody(req.body));
}

// Deliberately absent from AppModule and bootstrap. No default providers.
export function evaluationRouter(boundary: Boundary) {
  if (process.env.NODE_ENV !== 'test')
    throw new Error('Isolated contract only');
  const router = Router();
  const parse = json({ limit: 8192, inflate: false });
  router.post(
    '/api/v2/internal/authorization/evaluate',
    (req: Request, res: Response) => {
      const correlationId = randomUUID();
      res.set('Cache-Control', 'no-store');
      const fail = (error: unknown) => {
        const status = error instanceof EvaluationFailure ? error.status : 503;
        if (status === 429) res.set('Retry-After', '5');
        res.status(status).json({
          error: {
            code: codes[status],
            message: 'Authorization request failed',
            correlationId,
          },
        });
      };
      parse(req, res, (error?: unknown) => {
        if (
          error ||
          !req.is('application/json') ||
          Object.keys(req.query).length
        )
          return fail(new EvaluationFailure(400));
        const timer = setTimeout(() => fail(new EvaluationFailure(503)), 1500);
        void evaluate(req, boundary)
          .then(
            (result) => {
              if (!res.headersSent)
                res.status(200).json({ ...result, correlationId });
            },
            (e) => {
              if (!res.headersSent) fail(e);
            },
          )
          .finally(() => clearTimeout(timer));
      });
    },
  );
  return router;
}
