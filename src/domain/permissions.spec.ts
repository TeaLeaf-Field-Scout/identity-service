import {
  administrationKeys,
  buildRegistry,
  eligibleV1,
  isActive,
  isReviewKey,
  manageUsers,
  proposedV2Replacement,
  registry,
  reviewKeys,
  type Owner,
  type Lifecycle,
} from './permissions';
import { Authorization } from '../application/use-cases/authorization';
import { randomUUID } from 'node:crypto';

it('preserves the closed v1 capabilities and freezes the catalogue', () => {
  expect(reviewKeys).toEqual([
    'review.queue.read_scoped',
    'review.details.read',
  ]);
  expect(manageUsers).toBe('identity.users.manage');
  expect(
    Object.values(registry)
      .filter((d) => isActive(d.status))
      .map((d) => d.key),
  ).toEqual([...reviewKeys, manageUsers, ...administrationKeys]);
  expect(Object.isFrozen(registry)).toBe(true);
  expect(Object.values(registry).every(Object.isFrozen)).toBe(true);
  expect(registry[manageUsers]).toMatchObject({ mfa: true, scope: 'account' });
});
it('rejects duplicates and mismatched service namespaces while assembling definitions', () => {
  const entry = registry[reviewKeys[0]];
  expect(() => buildRegistry([entry, entry])).toThrow();
  // @ts-expect-error A cross-namespace entry must also fail at runtime.
  expect(() => buildRegistry([{ ...entry, owner: 'Cases' }])).toThrow();
});
it.each<Lifecycle>([
  'approved',
  'disabled',
  'reserved',
  'proposed',
  'deprecated',
  'retired',
])('denies %s definitions', (status) => {
  expect(isActive(status)).toBe(false);
});
it('requires an exact active operation in the trusted caller namespace and role', () => {
  for (const caller of [
    'Identity',
    'Review',
    'Capture',
    'Cases',
    'Analytics',
  ] as Owner[]) {
    for (const key of reviewKeys) {
      expect(eligibleV1(caller, 'SUPERVISOR', key)).toBe(caller === 'Review');
      expect(eligibleV1(caller, 'ADMINISTRATOR', key)).toBe(false);
    }
    expect(eligibleV1(caller, 'ADMINISTRATOR', manageUsers)).toBe(
      caller === 'Identity',
    );
    for (const key of administrationKeys) {
      expect(eligibleV1(caller, 'ADMINISTRATOR', key)).toBe(
        caller === 'Identity',
      );
      expect(eligibleV1(caller, 'SUPERVISOR', key)).toBe(false);
    }
    expect(eligibleV1(caller, 'SUPERVISOR', manageUsers)).toBe(false);
  }
});
it('never interprets unknown strings or inherited object names as permissions', () => {
  for (const key of [
    'constructor',
    'toString',
    '__proto__',
    'review.*',
    'review.queue.read',
    'review.details.read ',
    'REVIEW.DETAILS.READ',
    null,
    {},
    ['review.details.read'],
  ]) {
    expect(isReviewKey(key)).toBe(false);
    expect(eligibleV1('Review', 'SUPERVISOR', key)).toBe(false);
  }
});
it('keeps all Capture entries inactive even for intended roles', () => {
  const entries = Object.values(registry).filter((x) => x.owner === 'Capture');
  expect(entries).toHaveLength(4);
  for (const entry of entries) {
    expect(eligibleV1('Capture', entry.role ?? 'SUPERVISOR', entry.key)).toBe(
      false,
    );
  }
  expect(registry['capture.observation.submit'].status).toBe('approved');
  expect(registry['capture.quarantine.inspect'].mfa).toBe(true);
});
const principal = { userId: randomUUID(), sessionId: randomUUID() };
const pair = { estateId: randomUUID(), divisionId: randomUUID() };
const details = reviewKeys[1];
it('keeps inactive and foreign rows out of the effective context', async () => {
  const auth = new Authorization({
    context: async () => ({
      ...principal,
      role: 'SUPERVISOR',
      authorizationVersion: 1,
      expiresAt: new Date(Date.now() + 60000),
      permissions: [manageUsers],
      grants: [
        'review.history.read',
        'capture.observation.submit',
        'review.details.read_scoped',
      ].map((permission) => ({
        ...pair,
        permission,
        expiresAt: null,
        revokedAt: null,
      })),
    }),
  });
  await expect(auth.context(principal)).resolves.toMatchObject({
    permissions: [],
    grants: [],
  });
});
function evaluate(action: string, granted?: string, resource = pair) {
  return new Authorization({
    context: async () => ({
      ...principal,
      role: 'SUPERVISOR',
      authorizationVersion: 1,
      expiresAt: new Date(Date.now() + 60000),
      permissions: [],
      grants: granted
        ? [{ ...pair, permission: granted, expiresAt: null, revokedAt: null }]
        : [],
    }),
  }).evaluate(principal, action, resource, resource);
}
it('requires a grant and the actual pair even for an eligible Supervisor', async () => {
  await expect(evaluate(details)).resolves.toBeUndefined();
  await expect(
    evaluate(details, details, { ...pair, estateId: randomUUID() }),
  ).resolves.toBeUndefined();
  await expect(evaluate(details, details)).resolves.toMatchObject({
    allowed: true,
  });
});
it('does not alias Details, History or Queue in either direction', async () => {
  for (const other of [
    reviewKeys[0],
    proposedV2Replacement[details],
    'review.history.read',
    'review.history.read_scoped',
  ]) {
    await expect(evaluate(details, other)).resolves.toBeUndefined();
    await expect(evaluate(other, details)).resolves.toBeUndefined();
    if (other !== reviewKeys[0])
      await expect(evaluate(other, other)).resolves.toBeUndefined();
  }
});
