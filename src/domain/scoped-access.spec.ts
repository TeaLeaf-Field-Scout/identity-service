import { permits, type Pair, type Grant } from './scoped-access';
import { randomUUID } from 'node:crypto';
const a = { estateId: randomUUID(), divisionId: randomUUID() };
const b = { estateId: randomUUID(), divisionId: randomUUID() };
const grant = {
  ...a,
  permission: 'review.queue.read_scoped',
  expiresAt: null,
  revokedAt: null,
};
const check = (
  resource: Pair,
  grants: Grant[] = [grant],
  workspace: Pair[] = [a, b],
) => permits(grants, grant.permission, resource, workspace, new Date());
it('requires an exact active pair within the workspace', () => {
  expect(check(a)).toBe(true);
  expect(check(a, [])).toBe(false);
  expect(check(a, [grant], [b])).toBe(false);
  expect(
    check(
      { ...a, divisionId: b.divisionId },
      [grant, { ...grant, ...b }],
      [{ ...a, divisionId: b.divisionId }],
    ),
  ).toBe(false);
});
it('denies revoked, expired, malformed or unknown authority', () => {
  for (const change of [
    { revokedAt: new Date() },
    { expiresAt: new Date(0) },
    { permission: 'unknown' },
  ])
    expect(check(a, [{ ...grant, ...change }])).toBe(false);
  expect(check(a, [grant, { ...grant, divisionId: '' }])).toBe(false);
});
