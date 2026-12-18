import type { PublicUser } from './entities/user.entity';
export type NewAccount = {
  role: PublicUser['role'];
  fullName: string;
  email: string;
};
export const targets = ['suspended', 'deactivated', 'active'] as const;
export type Target = (typeof targets)[number];
export function transitionAllowed(
  active: boolean,
  reason: string | null,
  next: Target,
) {
  if (active)
    return reason === null && (next === 'suspended' || next === 'deactivated');
  if (reason === 'suspended')
    return next === 'active' || next === 'deactivated';
  return reason === 'deactivated' && next === 'active';
}
export function businessId(prefix: 'USR' | 'EST', value: string) {
  if (!/^[1-9]\d*$/.test(value)) throw new Error('Invalid sequence value');
  return prefix + '-' + value.padStart(3, '0');
}
