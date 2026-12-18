export const USER_ROLES = [
  'ADMINISTRATOR',
  'SUPERVISOR',
  'DISEASE_EXPERT',
  'REPORTING_USER',
  'FIELD_WORKER',
] as const;

export type PublicUser = {
  id: string;
  companyUserId: string;
  fullName: string;
  role: (typeof USER_ROLES)[number];
};

export type User = PublicUser & {
  authorizationVersion: number;
  passwordHash: string;
  isActive: boolean;
};

export function toPublicUser(user: User): PublicUser {
  const { id, companyUserId, fullName, role } = user;
  return { id, companyUserId, fullName, role };
}
