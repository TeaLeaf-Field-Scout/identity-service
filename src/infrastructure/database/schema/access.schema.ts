import { sql } from 'drizzle-orm';
import {
  pgTable,
  uuid,
  text,
  timestamp,
  integer,
  check,
  unique,
  uniqueIndex,
  foreignKey,
  index,
} from 'drizzle-orm/pg-core';
import { operatorAuditEvents } from './operator.schema';
import { users, userRoleEnum } from './users.schema';

const id = () => uuid('id').defaultRandom().primaryKey();
const created = () =>
  timestamp('created_at', { withTimezone: true }).defaultNow().notNull();
const user = () =>
  uuid('user_id')
    .notNull()
    .references(() => users.id);
const revoked = () => timestamp('revoked_at', { withTimezone: true });
export const sessions = pgTable(
  'identity_sessions',
  {
    id: id(),
    userId: user(),
    role: userRoleEnum('role').notNull(),
    version: integer('authorization_version').notNull(),
    createdAt: created(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revokedAt: revoked(),
  },
  (t) => [
    index('sessions_owner').on(t.userId, t.expiresAt),
    check(
      'session_dates',
      sql`${t.expiresAt} > ${t.createdAt} and ${t.version}>0`,
    ),
  ],
);
export const estates = pgTable(
  'estates',
  {
    id: id(),
    code: text('code').unique().notNull(),
    createdAt: created(),
    name: text('name'),
    region: text('region'),
    status: text('status').notNull().default('active'),
    version: integer('version').notNull().default(1),
  },
  (t) => [
    check(
      'estate_status',
      sql`${t.status} in ('active','inactive') and ${t.version}>0`,
    ),
    uniqueIndex('estate_name_unique').on(sql`lower(btrim(${t.name}))`),
    check('estate_code', sql`length(trim(${t.code}))>0`),
  ],
);
export const divisions = pgTable(
  'divisions',
  {
    id: id(),
    name: text('name'),
    status: text('status').notNull().default('active'),
    version: integer('version').notNull().default(1),
    estateId: uuid('estate_id')
      .notNull()
      .references(() => estates.id),
    code: text('code').notNull(),
    createdAt: created(),
  },
  (t) => [
    check(
      'division_status',
      sql`${t.status} in ('active','inactive') and ${t.version}>0`,
    ),
    uniqueIndex('division_name_unique').on(
      t.estateId,
      sql`lower(btrim(${t.name}))`,
    ),
    unique().on(t.estateId, t.id),
    unique().on(t.estateId, t.code),
    check('division_code', sql`length(trim(${t.code}))>0`),
  ],
);
export const assignments = pgTable(
  'organizational_assignments',
  {
    id: id(),
    userId: user(),
    estateId: uuid('estate_id').notNull(),
    divisionId: uuid('division_id').notNull(),
    createdAt: created(),
    revokedAt: revoked(),
  },
  (t) => [
    foreignKey({
      columns: [t.estateId, t.divisionId],
      foreignColumns: [divisions.estateId, divisions.id],
    }),
    uniqueIndex('active_pair_unique')
      .on(t.userId, t.estateId, t.divisionId)
      .where(sql`${t.revokedAt} is null`),
    index('assignment_owner').on(t.userId),
    check(
      'assignment_dates',
      sql`${t.revokedAt} is null or ${t.revokedAt}>=${t.createdAt}`,
    ),
  ],
);
export const scopedGrants = pgTable(
  'scoped_grants',
  {
    id: id(),
    assignmentId: uuid('assignment_id')
      .notNull()
      .references(() => assignments.id),
    permission: text('permission').notNull(),
    createdAt: created(),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    revokedAt: revoked(),
  },
  (t) => [
    index('grant_assignment').on(t.assignmentId),
    check(
      'grant_validity',
      sql`length(trim(${t.permission}))>0 and (${t.expiresAt} is null or ${t.expiresAt}>${t.createdAt})`,
    ),
  ],
);

export const loginWindows = pgTable(
  'login_windows',
  {
    digest: text('digest').primaryKey(),
    startedAt: timestamp('started_at', { withTimezone: true }).notNull(),
    attempts: integer('attempts').notNull(),
  },
  (t) => [
    check('positive_attempts', sql`${t.attempts}>0`),
    index('login_window_age').on(t.startedAt),
  ],
);
export const securityEvents = pgTable(
  'security_events',
  {
    id: id(),
    userId: uuid('user_id').references(() => users.id),
    event: text('event').notNull(),
    createdAt: created(),
  },
  (t) => [
    check(
      'security_event_kind',
      sql`${t.event} in ('password_verified','password_rejected','login_limited','session_created','session_revoked','password_changed')`,
    ),
    index('security_events_owner').on(t.userId, t.createdAt),
  ],
);

export const passwordProofs = pgTable(
  'password_proofs',
  {
    digest: text('digest').primaryKey(),
    userId: user(),
    version: integer('version').notNull(),
    purpose: text('purpose', {
      enum: ['activation', 'otp', 'reset'],
    }).notNull(),
    codeDigest: text('code_digest'),
    attempts: integer('attempts').default(0).notNull(),
    createdAt: created(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    consumedAt: timestamp('consumed_at', { withTimezone: true }),
  },
  (t) => [
    index('proof_owner').on(t.userId, t.purpose),
    index('proof_expiry').on(t.expiresAt),
    check(
      'proof_state',
      sql`${t.attempts} between 0 and 5 and ${t.version}>0 and ${t.expiresAt}>${t.createdAt} and ${t.purpose} in ('activation','otp','reset') and ((${t.purpose}='otp')=(${t.codeDigest} is not null))`,
    ),
  ],
);
export const accountPermissions = pgTable(
  'account_permissions',
  {
    id: id(),
    userId: user(),
    permission: text('permission').notNull(),
    createdAt: created(),
    revokedAt: revoked(),
  },
  (t) => [
    index('account_permission_owner').on(t.userId),
    check('explicit_permission', sql`length(trim(${t.permission}))>0`),
  ],
);

import { pgSequence } from 'drizzle-orm/pg-core';
export const companyIds = pgSequence('company_user_numbers');
export const estateIds = pgSequence('estate_numbers');
export const outbox = pgTable(
  'identity_outbox',
  {
    id: id(),
    userId: user(),
    event: text('event').notNull(),
    version: integer('version').notNull(),
    sessionId: uuid('session_id').references(() => sessions.id),
    createdAt: created(),
    publishedAt: timestamp('published_at', { withTimezone: true }),
  },
  (t) => [
    index('pending_events').on(t.publishedAt, t.createdAt),
    check(
      'outbox_kind',
      sql`${t.version}>0 and ${t.event} in ('identity.authorization.changed','identity.session.revoked','identity.account.created')`,
    ),
  ],
);

export const managementEvents = pgTable(
  'management_events',
  {
    id: id(),
    actorId: uuid('actor_id').references(() => users.id),
    operatorAuditId: uuid('operator_audit_id').references(
      () => operatorAuditEvents.id,
    ),
    userId: user(),
    event: text('event').notNull(),
    createdAt: created(),
  },
  (t) => [
    check(
      'management_actor',
      sql`(${t.event} in ('activation_recovered','administrator_management_granted')) = (${t.actorId} is null) and (${t.actorId} is null) = (${t.operatorAuditId} is not null)`,
    ),
    index('managed_user').on(t.userId, t.createdAt),
    check(
      'management_action',
      sql`${t.event} in ('create','suspended','deactivated','active','revoke','review_grants','activation_delivery_failed','activation_recovered','administrator_management_granted','administrator_management_provisioned')`,
    ),
  ],
);

export const alertReceipts = pgTable('security_alert_receipts', {
  eventId: uuid('event_id')
    .primaryKey()
    .references(() => securityEvents.id),
  readAt: timestamp('read_at', { withTimezone: true }).defaultNow().notNull(),
});
