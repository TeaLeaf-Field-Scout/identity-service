import { queued, transition, type Invitation } from './invitation-delivery';
const start = () => queued(0, 600000);
const send = (s: Invitation, now = 0) => {
  const c = transition(s, s, now, { kind: 'claim' });
  return transition(c, c, now, { kind: 'dispatch' });
};
describe('proposed worker policy (isolated simulation)', () => {
  it('fences competing claims and duplicate resends by revision and generation', async () => {
    const original = start();
    let saved = original;
    const claim = async () => {
      await Promise.resolve();
      const current = saved;
      saved = transition(saved, original, 0, { kind: 'claim' });
      return saved !== current;
    };
    expect(await Promise.all([claim(), claim()])).toEqual([true, false]);
    const retry = { kind: 'reissue', expires: 700000 } as const;
    expect(transition(saved, saved, 59999, retry)).toBe(saved);
    const next = transition(saved, saved, 60000, retry);
    expect(next.generation).toBe(2);
    expect(transition(next, saved, 60001, retry)).toBe(next);
    expect(transition(next, saved, 60001, { kind: 'dispatch' })).toBe(next);
  });
  it('reclaims pre-send work after restart but quarantines interrupted sends', () => {
    const claimed = transition(start(), start(), 0, { kind: 'claim' });
    const restart = (s: Invitation) =>
      transition(structuredClone(s), s, 61000, { kind: 'sweep' });
    expect(restart(claimed).phase).toBe('queued');
    expect(restart(send(start())).phase).toBe('uncertain');
  });
  it('backs off only definitive transient failures and stops at four submissions', () => {
    let s = start();
    for (const delay of [30000, 60000, 120000, 240000]) {
      const now = s.due;
      s = send(s, now);
      s = transition(s, s, now, { kind: 'result', outcome: 'temporary' });
      expect(s.due - now).toBe(delay);
      expect(transition(s, s, s.due - 1, { kind: 'claim' })).toBe(s);
    }
    expect(s.phase).toBe('exhausted');
    expect(transition(s, s, s.due, { kind: 'claim' })).toBe(s);
  });
  it.each([
    'permanent',
    'uncertain',
    'provider_accepted',
    'relay_accepted',
  ] as const)('never automatically retries %s', (outcome) => {
    const s = send(start());
    const result = transition(s, s, 1, { kind: 'result', outcome });
    expect(result.feedback).toBe('none');
    expect(transition(result, result, 90000, { kind: 'claim' })).toBe(result);
  });
  it('preserves bounce and complaint evidence against duplicate and out-of-order feedback', () => {
    let s = send(start());
    for (const evidence of [
      'delayed',
      'delivered_to_server',
      'bounced',
      'complained',
    ] as const) {
      s = transition(s, s, 5, { kind: 'feedback', evidence });
      expect(s.feedback).toBe(evidence);
      expect(transition(s, s, 6, { kind: 'feedback', evidence })).toBe(s);
      expect(
        transition(s, s, 7, { kind: 'feedback', evidence: 'delayed' }),
      ).toBe(s);
    }
    expect(transition(s, s, 90000, { kind: 'reissue', expires: 900000 })).toBe(
      s,
    );
  });
  it('closes expired, revoked and consumed invitations', () => {
    const s = start();
    expect(transition(s, s, s.expires, { kind: 'claim' }).proof).toBe(
      'expired',
    );
    for (const kind of ['cancel', 'consume'] as const) {
      const closed = transition(s, s, 1, { kind });
      expect(transition(closed, closed, 2, { kind: 'claim' })).toBe(closed);
    }
  });
});
