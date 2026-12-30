import type { PublicUser } from './entities/user.entity';

export type Lifecycle =
  | 'proposed'
  | 'reserved'
  | 'approved'
  | 'active'
  | 'disabled'
  | 'deprecated'
  | 'retired';
type Role = PublicUser['role'];
export type Owner = 'Identity' | 'Review' | 'Capture' | 'Cases' | 'Analytics';
type Namespaced = {
  [O in Owner]: { owner: O; key: `${Lowercase<O>}.${string}.${string}` };
}[Owner];
export type Definition = Readonly<
  Namespaced & {
    description: string;
    scope: 'pair' | 'account' | 'pending';
    status: Lifecycle;
    role: Role | null;
    mfa: boolean;
    workspace: boolean;
    restrictions: string;
  }
>;

// A separate, closed wire allowlist prevents additions to the catalogue from
// changing the v1 DTOs, queries or effective authority implicitly.
export const reviewKeys = Object.freeze([
  'review.queue.read_scoped',
  'review.details.read',
] as const);
export type ReviewKey = (typeof reviewKeys)[number];
export const administrationKeys = Object.freeze([
  'identity.organization.manage',
  'identity.audit.read',
  'identity.settings.manage',
  'identity.staff.manage',
  'identity.roles.manage',
] as const);
export const manageUsers = 'identity.users.manage' as const;

// New accounts only. Organizational and resource scopes always require a separate grant.
export const creationPermissions: Readonly<
  Record<Role, readonly (typeof manageUsers)[]>
> = Object.freeze({
  ADMINISTRATOR: Object.freeze([manageUsers]),
  SUPERVISOR: Object.freeze([]),
  DISEASE_EXPERT: Object.freeze([]),
  REPORTING_USER: Object.freeze([]),
  FIELD_WORKER: Object.freeze([]),
});

const review = {
  owner: 'Review',
  scope: 'pair',
  workspace: true,
  mfa: false,
} as const;
const capture = {
  owner: 'Capture',
  scope: 'pair',
  workspace: false,
  mfa: false,
} as const;
const definitions = [
  {
    ...review,
    key: reviewKeys[0],
    role: 'SUPERVISOR',
    status: 'active',
    description: 'Read queue in assigned division',
    restrictions: 'Queue only',
  },
  {
    ...review,
    key: reviewKeys[1],
    role: 'SUPERVISOR',
    status: 'active',
    description: 'Read details in assigned division',
    restrictions: 'Exclude History',
  },
  {
    owner: 'Identity',
    key: manageUsers,
    scope: 'account',
    workspace: false,
    mfa: true,
    role: 'ADMINISTRATOR',
    status: 'active',
    description: 'Manage accounts with explicit authority',
    restrictions: 'No self-grants',
  },
  ...administrationKeys.map(
    (key) =>
      ({
        owner: 'Identity',
        key,
        scope: 'account',
        workspace: false,
        mfa: true,
        role: 'ADMINISTRATOR',
        status: 'active',
        description: 'Restricted administrative operation',
        restrictions: 'Explicit grant plus identity.users.manage and MFA',
      }) as const,
  ),
  {
    ...review,
    key: 'review.details.read_scoped',
    role: null,
    status: 'proposed',
    description: 'Candidate v2 Details spelling',
    restrictions: 'No alias or separate grant',
  },
  {
    ...review,
    key: 'review.history.read',
    role: null,
    status: 'reserved',
    description: 'History name awaiting reconciliation',
    restrictions: 'Disclosure and role pending',
  },
  {
    ...review,
    key: 'review.history.read_scoped',
    role: null,
    status: 'proposed',
    description: 'Alternative History name',
    restrictions: 'Disclosure and role pending',
  },
  {
    ...capture,
    key: 'capture.observation.submit',
    role: 'FIELD_WORKER',
    status: 'approved',
    description:
      'Create pending submission, replace permitted pending metadata, upload declared image, finalize or retrieve authorized receipt',
    restrictions:
      'Mobile, device policy once approved, pending ownership, immutable original pair and current authority',
  },
  {
    ...capture,
    key: 'capture.observation.read_own',
    role: 'FIELD_WORKER',
    status: 'proposed',
    description: 'Read own observation',
    restrictions: 'Owner and current access to recorded pair',
  },
  {
    ...capture,
    key: 'capture.observation.read_scoped',
    role: null,
    status: 'proposed',
    description: 'Read observation in authorized pair',
    restrictions:
      'Role confirmation and expert referral or case policy pending',
  },
  {
    ...capture,
    key: 'capture.quarantine.inspect',
    role: 'ADMINISTRATOR',
    scope: 'pending',
    status: 'reserved',
    mfa: true,
    description: 'Inspect quarantined evidence',
    restrictions: 'MFA, audited access and approved disclosure policy required',
  },
  {
    owner: 'Analytics',
    key: 'analytics.report.read_scoped',
    role: null,
    scope: 'pair',
    workspace: false,
    mfa: false,
    status: 'approved',
    description: 'Read scoped reports',
    restrictions: 'Role, historical attribution and freshness policy pending',
  },
  {
    owner: 'Analytics',
    key: 'analytics.estate.export_scoped',
    role: null,
    scope: 'pending',
    workspace: false,
    mfa: false,
    status: 'approved',
    description: 'Export estate PDF or XLSX',
    restrictions:
      'Also requires report read, full estate proof and audit policy',
  },
] as const satisfies readonly Definition[];
// A necessary condition only. The registry and estate policy still block export.
export const estateExportRequirements = Object.freeze([
  'analytics.report.read_scoped',
  'analytics.estate.export_scoped',
] as const satisfies readonly PermissionKey[]);
export function hasExportPrerequisites(snapshot: ReadonlySet<string>) {
  return estateExportRequirements.every((key) => snapshot.has(key));
}

export type PermissionKey = (typeof definitions)[number]['key'];

export function buildRegistry<const T extends readonly Definition[]>(
  entries: T,
) {
  const result: Record<string, Definition> = Object.create(null) as Record<
    string,
    Definition
  >;
  for (const entry of entries) {
    if (
      !entry.key.startsWith(entry.owner.toLowerCase() + '.') ||
      Object.hasOwn(result, entry.key)
    )
      throw new Error('Duplicate or mismatched permission definition');
    result[entry.key] = Object.freeze({ ...entry });
  }
  return Object.freeze(result) as Readonly<{
    [K in T[number]['key']]: Extract<T[number], { key: K }>;
  }>;
}
export const registry = buildRegistry(definitions);

// Metadata for planning only. Never translate incoming actions or stored grants.
export const proposedV2Replacement = Object.freeze({
  [reviewKeys[1]]: 'review.details.read_scoped',
} as const satisfies Partial<Record<ReviewKey, PermissionKey>>);

export function isReviewKey(value: unknown): value is ReviewKey {
  return reviewKeys.some(
    (key) => key === value && isActive(registry[key].status),
  );
}

export function isActive(status: Lifecycle) {
  return status === 'active';
}

// Eligibility is only the first gate. The trusted caller is fixed by the
// authenticated adapter. Session, assurance, explicit grant and scope follow.
export function eligibleV1(owner: Owner, role: Role, value: unknown): boolean {
  if (administrationKeys.some((k) => k === value))
    return owner === 'Identity' && role === 'ADMINISTRATOR';
  if (value !== manageUsers && !isReviewKey(value)) return false;
  const definition = registry[value];
  return (
    isActive(definition.status) &&
    definition.owner === owner &&
    definition.role === role
  );
}
