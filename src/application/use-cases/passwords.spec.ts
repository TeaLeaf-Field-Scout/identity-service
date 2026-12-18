import { proof, digest } from './passwords';
it('keeps the 256-bit proof outside the stored record and honors its lifetime', () => {
  const start = Date.now();
  const { token, record } = proof(5);
  expect(token).toMatch(/^[\w-]{43}$/);
  expect(record.digest).toBe(digest(token));
  expect(JSON.stringify(record)).not.toContain(token);
  expect(record.expiresAt.getTime()).toBeGreaterThanOrEqual(start + 300000);
  expect(record.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + 300000);
  expect(proof(5).token).not.toBe(token);
});
