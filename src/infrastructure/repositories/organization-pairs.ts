import { and, eq, inArray, isNull } from 'drizzle-orm';
import { Conflict } from '../../application/ports/accounts.port';
import type { Pair } from '../../domain/scoped-access';
import type { Database } from '../database/database.provider';
import { assignments, divisions, estates } from '../database/schema';

type Tx = Parameters<Parameters<Database['transaction']>[0]>[0];
export const pairKey = (pair: Pair) =>
  pair.estateId.toLowerCase() + ':' + pair.divisionId.toLowerCase();

// Caller must lock and authorize the subject first. This only resolves membership.
// Multiple independent permissions may refer to one exact pair.
export async function resolveAssignments(
  tx: Tx,
  userId: string,
  pairs: readonly Pair[],
) {
  const requested = new Map(pairs.map((pair) => [pairKey(pair), pair]));
  const resolved = new Map<string, string>();
  if (!requested.size) return resolved;
  const rows = await tx
    .select({
      estateId: estates.id,
      divisionId: divisions.id,
      assignmentId: assignments.id,
    })
    .from(divisions)
    .innerJoin(estates, eq(estates.id, divisions.estateId))
    .innerJoin(
      assignments,
      and(
        eq(assignments.divisionId, divisions.id),
        eq(assignments.estateId, estates.id),
        eq(assignments.userId, userId),
        isNull(assignments.revokedAt),
      ),
    )
    .where(
      and(
        eq(estates.status, 'active'),
        eq(divisions.status, 'active'),
        inArray(
          divisions.id,
          pairs.map((p) => p.divisionId),
        ),
      ),
    )
    .orderBy(estates.id, divisions.id);
  // Any mismatch, missing parent or ambiguous existing membership fails the entire request.
  for (const row of rows) {
    const key = pairKey(row);
    if (!requested.delete(key)) throw new Conflict();
    resolved.set(key, row.assignmentId);
  }
  // Only the separately authorized assignment operation may establish membership.
  if (requested.size) throw new Conflict();
  return resolved;
}
