import {
  isReviewKey,
  registry,
  type Owner,
  type ReviewKey,
} from './permissions';
type PublicPairV2 = Readonly<{ estateId: string; divisionId: string }>;

export type Caller = Exclude<Owner, 'Identity'>;
export type Evaluation = {
  permission: string;
  mode: 'exact' | 'collection';
  pairs: readonly PublicPairV2[];
};
export const maxPairs = 16;
export const sameLocation = (a: PublicPairV2, b: PublicPairV2) =>
  a.estateId === b.estateId && a.divisionId === b.divisionId;

// Deliberately closed even if more registry entries become active.
export function supported(
  caller: Caller,
  query: Evaluation,
): query is Evaluation & { permission: ReviewKey } {
  const key = query.permission;
  return (
    caller === 'Review' &&
    isReviewKey(key) &&
    registry[key].owner === caller &&
    registry[key].scope === 'pair' &&
    (query.mode === 'exact' ||
      (query.mode === 'collection' && key === 'review.queue.read_scoped'))
  );
}
