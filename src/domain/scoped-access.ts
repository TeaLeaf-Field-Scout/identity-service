import { isReviewKey } from './permissions';
export type Pair = { estateId: string; divisionId: string };
export type Grant = Pair & {
  permission: string;
  expiresAt: Date | null;
  revokedAt: Date | null;
};
const uuid = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i;
const pair = (p: Pair) =>
  !!p &&
  typeof p.estateId === 'string' &&
  typeof p.divisionId === 'string' &&
  uuid.test(p.estateId) &&
  uuid.test(p.divisionId);
const same = (a: Pair, b: Pair) =>
  a.estateId === b.estateId && a.divisionId === b.divisionId;
// Inputs must come from a current server-side assignment join, never a client DTO.
export function permits(
  grants: readonly Grant[],
  permission: string,
  resource: Pair,
  workspace: readonly Pair[],
  now: Date,
) {
  if (
    !permission ||
    !isReviewKey(permission) ||
    !pair(resource) ||
    !Array.isArray(workspace) ||
    !workspace.every(pair) ||
    !workspace.some((p) => same(p, resource)) ||
    !Array.isArray(grants) ||
    !Number.isFinite(now.getTime())
  )
    return false;
  for (const grant of grants as readonly Grant[])
    if (!validReviewGrant(grant)) return false;
  return grants.some(
    (g: Grant) =>
      same(g, resource) &&
      g.permission === permission &&
      g.revokedAt === null &&
      (g.expiresAt === null || g.expiresAt > now),
  );
}

export function validReviewGrant(grant: Grant) {
  return (
    pair(grant) &&
    isReviewKey(grant.permission) &&
    (grant.revokedAt === null || grant.revokedAt instanceof Date) &&
    (grant.expiresAt === null ||
      (grant.expiresAt instanceof Date &&
        Number.isFinite(grant.expiresAt.getTime())))
  );
}
