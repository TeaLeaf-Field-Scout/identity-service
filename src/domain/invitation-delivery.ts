// Pure policy for the proposed worker. Persist each transition by revision
// compare-and-swap. No scheduler or provider is attached to this module.
import type { DeliveryFailure } from '../application/ports/delivery.port';

type Phase =
  | 'queued'
  | 'claimed'
  | 'dispatching'
  | 'temporary'
  | 'exhausted'
  | 'uncertain'
  | 'permanent'
  | 'relay_accepted'
  | 'provider_accepted';
type Feedback =
  'none' | 'delayed' | 'delivered_to_server' | 'bounced' | 'complained';
export type Invitation = Readonly<{
  generation: number;
  revision: number;
  proof: 'outstanding' | 'consumed' | 'cancelled' | 'expired';
  phase: Phase;
  feedback: Feedback;
  attempts: number;
  due: number;
  expires: number;
  leaseUntil: number;
  issued: number;
}>;
export function queued(
  issued: number,
  expires: number,
  generation = 1,
): Invitation {
  if (!(expires > issued)) throw new Error('Invalid expiry');
  return {
    issued,
    expires,
    generation,
    revision: 0,
    proof: 'outstanding',
    phase: 'queued',
    feedback: 'none',
    attempts: 0,
    due: issued,
    leaseUntil: 0,
  };
}

type Command =
  | { kind: 'claim' | 'dispatch' | 'cancel' | 'consume' | 'sweep' }
  | {
      kind: 'result';
      outcome: DeliveryFailure | 'relay_accepted' | 'provider_accepted';
      jitterMs?: number;
    }
  | { kind: 'feedback'; evidence: Exclude<Feedback, 'none'> }
  | { kind: 'reissue'; expires: number };

// Feedback must have been verified, deduplicated and matched to this generation
// by the provider ingress transaction. Never pass an HTTP payload directly.
export function transition(
  s: Invitation,
  expected: Pick<Invitation, 'generation' | 'revision'>,
  now: number,
  command: Command,
): Invitation {
  if (s.revision !== expected.revision || s.generation !== expected.generation)
    return s;
  const change = (patch: Partial<Invitation>): Invitation => ({
    ...s,
    ...patch,
    revision: s.revision + 1,
  });
  if (command.kind === 'feedback') {
    const order: Feedback[] = [
      'none',
      'delayed',
      'delivered_to_server',
      'bounced',
      'complained',
    ];
    if (
      !s.attempts ||
      order.indexOf(command.evidence) <= order.indexOf(s.feedback)
    )
      return s;
    return change({ feedback: command.evidence, phase: 'provider_accepted' });
  }
  if (command.kind === 'reissue') {
    if (
      s.proof === 'consumed' ||
      s.proof === 'cancelled' ||
      s.phase === 'dispatching' ||
      s.phase === 'uncertain' ||
      s.feedback === 'bounced' ||
      s.feedback === 'complained' ||
      now < s.issued + 60000
    )
      return s;
    // The repository must cancel the old proof, check quotas and insert this
    // generation atomically. The old row remains available for late feedback.
    return queued(now, command.expires, s.generation + 1);
  }
  if (s.proof !== 'outstanding') return s;
  if (now >= s.expires) return change({ proof: 'expired' });
  if (command.kind === 'consume' || command.kind === 'cancel')
    return change({
      proof: command.kind === 'consume' ? 'consumed' : 'cancelled',
    });
  if (command.kind === 'sweep' && now >= s.leaseUntil) {
    if (s.phase === 'claimed') return change({ phase: 'queued' });
    if (s.phase === 'dispatching') return change({ phase: 'uncertain' });
  }
  if (
    command.kind === 'claim' &&
    (s.phase === 'queued' || s.phase === 'temporary') &&
    now >= s.due
  )
    return change({ phase: 'claimed', leaseUntil: now + 60000 });
  if (
    command.kind === 'dispatch' &&
    s.phase === 'claimed' &&
    now < s.leaseUntil
  )
    return change({ phase: 'dispatching', attempts: s.attempts + 1 });
  if (command.kind === 'result' && s.phase === 'dispatching') {
    if (command.outcome === 'temporary') {
      const due =
        now +
        30000 * 2 ** (s.attempts - 1) +
        Math.min(5000, Math.max(0, command.jitterMs ?? 0));
      return change({
        phase: s.attempts >= 4 || due >= s.expires ? 'exhausted' : 'temporary',
        due,
      });
    }
    return change({
      phase: command.outcome === 'policy' ? 'permanent' : command.outcome,
    });
  }
  return s;
}
