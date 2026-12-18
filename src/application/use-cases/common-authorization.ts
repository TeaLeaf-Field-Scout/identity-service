import {
  type Caller,
  type Evaluation,
  sameLocation,
  supported,
  maxPairs,
} from '../../domain/evaluation';
import { USER_ROLES, type PublicUser } from '../../domain/entities/user.entity';
import { eligibleV1, registry } from '../../domain/permissions';
import { validReviewGrant, type Grant } from '../../domain/scoped-access';
import { subjectV2, pairV2, type PublicPairV2 } from './public-identifiers';
import type { TokenService } from '../ports/token-service.port';

export type Delegation = NonNullable<
  Awaited<ReturnType<TokenService['verify']>>
> & { version: number; exp: number };
export type EffectiveGrant = Grant & {
  estateCode: string;
  divisionCode: string;
};
export type Snapshot = {
  userId: string;
  sessionId: string;
  role: PublicUser['role'];
  companyUserId: string;
  authorizationVersion: number;
  expiresAt: Date;
  factorVersion: number | null;
  grants: EffectiveGrant[];
};
export interface DecisionStore {
  current(user: Delegation, query: Evaluation): Promise<Snapshot | null>;
}
// A missing, stale or ambiguous workspace proof must fail closed.
export interface WorkspaceAuthority {
  selected(
    user: Delegation,
    query: Evaluation,
  ): Promise<readonly PublicPairV2[]>;
}
export class EvaluationFailure extends Error {
  constructor(readonly status: 400 | 401 | 403 | 429 | 503) {
    super('Evaluation failed');
  }
}
const unavailable = (): never => {
  throw new EvaluationFailure(503);
};
const validTime = (value: Date) =>
  value instanceof Date && Number.isFinite(value.getTime());
export class CommonAuthorization {
  constructor(
    private readonly store: DecisionStore,
    private readonly workspace: WorkspaceAuthority,
  ) {}
  async evaluate(caller: Caller, user: Delegation, query: Evaluation) {
    if (!supported(caller, query)) throw new EvaluationFailure(403);
    if (
      !query.pairs.length ||
      query.pairs.length > maxPairs ||
      (query.mode === 'exact' && query.pairs.length !== 1)
    )
      throw new EvaluationFailure(400);
    const key = query.permission;
    for (const [i, p] of query.pairs.entries()) {
      if (query.pairs.slice(0, i).some((prev) => sameLocation(prev, p)))
        throw new EvaluationFailure(400);
      pairV2({ estateCode: p.estateId, divisionCode: p.divisionId });
    }
    const selected = await this.workspace.selected(user, query);
    if (!Array.isArray(selected) || selected.length > maxPairs) unavailable();
    const allowedWorkspace = selected.map((p: PublicPairV2) =>
      pairV2({ estateCode: p.estateId, divisionCode: p.divisionId }),
    );
    const state = await this.store.current(user, query);
    if (state === null) throw new EvaluationFailure(401);
    const now = new Date();
    if (
      !state ||
      state.userId !== user.id ||
      state.sessionId !== user.sessionId ||
      !USER_ROLES.includes(state.role) ||
      !validTime(state.expiresAt) ||
      !Number.isSafeInteger(state.authorizationVersion) ||
      state.authorizationVersion < 1 ||
      !Array.isArray(state.grants) ||
      state.grants.length > maxPairs
    )
      unavailable();
    if (
      !Number.isSafeInteger(user.exp) ||
      user.exp * 1000 <= now.getTime() ||
      user.version !== state.authorizationVersion ||
      state.expiresAt <= now ||
      (state.role === 'FIELD_WORKER') !== user.mobile ||
      (state.role === 'ADMINISTRATOR' &&
        (!user.mfaVersion || user.mfaVersion !== state.factorVersion))
    )
      throw new EvaluationFailure(401);
    const principal = subjectV2(state);
    const meta = {
      permission: key,
      evaluatedAt: now.toISOString(),
      authorizationVersion: state.authorizationVersion,
    };
    const deny = { decision: 'DENY' as const, ...meta, scopes: [] };
    if (!eligibleV1(caller, state.role, key)) return deny;
    const definition = registry[key];
    if (
      definition.mfa &&
      (!user.mfaVersion || user.mfaVersion !== state.factorVersion)
    )
      throw new EvaluationFailure(401);
    const scopes: PublicPairV2[] = [];
    const seen: PublicPairV2[] = [];
    let deadline = Math.min(user.exp * 1000, state.expiresAt.getTime());
    for (const grant of state.grants) {
      const publicPair = pairV2(grant);
      if (
        grant.permission !== key ||
        grant.revokedAt !== null ||
        !validReviewGrant(grant) ||
        !query.pairs.some((p) => sameLocation(publicPair, p)) ||
        seen.some((p) => sameLocation(publicPair, p))
      )
        unavailable();
      seen.push(publicPair);
      if (grant.expiresAt && grant.expiresAt <= now) continue;

      if (!allowedWorkspace.some((p) => sameLocation(publicPair, p))) continue;
      scopes.push(publicPair);
      if (grant.expiresAt)
        deadline = Math.min(deadline, grant.expiresAt.getTime());
    }
    if (!scopes.length) return deny;
    return {
      decision: 'ALLOW' as const,
      ...meta,
      ...principal,
      scopes,
      sessionExpiresAt: state.expiresAt.toISOString(),
      validUntil: new Date(deadline).toISOString(),
    };
  }
}
