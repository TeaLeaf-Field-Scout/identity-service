import { Authorization } from './authorization';
import { randomUUID } from 'node:crypto';
import { InvalidCredentialsError } from './login.use-case';
import type { Context } from '../ports/access.port';
const principal = { userId: randomUUID(), sessionId: randomUUID() };
const pair = { estateId: randomUUID(), divisionId: randomUUID() };
const permission = 'review.details.read';
const context: Context = {
  ...principal,
  authorizationVersion: 2,
  role: 'SUPERVISOR',
  expiresAt: new Date(Date.now() + 60000),
  permissions: [],
  grants: [{ ...pair, permission, revokedAt: null, expiresAt: null }],
};
const check = (c: Context) =>
  new Authorization({ context: async () => c }).evaluate(
    principal,
    permission,
    pair,
    pair,
  );
it('binds decisions to the current session and positive version', async () => {
  await expect(check(context)).resolves.toMatchObject({
    ...principal,
    allowed: true,
  });
  for (const change of [
    { sessionId: randomUUID() },
    { userId: randomUUID() },
    { authorizationVersion: 0 },
    { expiresAt: new Date(0) },
    { expiresAt: new Date(NaN) },
  ])
    await expect(check({ ...context, ...change })).rejects.toThrow(
      InvalidCredentialsError,
    );
});
it('does not elevate administrators or substitute a grant after failure', async () => {
  await expect(
    check({ ...context, role: 'ADMINISTRATOR' }),
  ).resolves.toBeUndefined();
  const unavailable = new Authorization({
    context: async () => {
      throw new Error('unavailable');
    },
  });
  await expect(
    unavailable.evaluate(principal, permission, pair, pair),
  ).rejects.toThrow('unavailable');
});
