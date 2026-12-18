import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  integer,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';
import { users } from './users.schema';

const time = (name: string) => timestamp(name, { withTimezone: true });
const user = () =>
  uuid('user_id')
    .notNull()
    .references(() => users.id);

export const userMfaTotp = pgTable(
  'user_mfa_totp',
  {
    userId: user().primaryKey(),
    secret: text('encrypted_secret'),
    version: integer('version').notNull().default(0),
    lastStep: bigint('last_step', { mode: 'number' }),
    updatedAt: time('updated_at').notNull().defaultNow(),
  },
  (t) => [
    check('mfa_factor_version_nonnegative', sql`${t.version} >= 0`),
    check('mfa_step_nonnegative', sql`${t.lastStep} >= 0`),
  ],
);

export const mfaEnrollmentGrants = pgTable(
  'mfa_enrollment_grants',
  {
    digest: text('digest').primaryKey(),
    userId: user(),
    purpose: text('purpose').notNull(),
    issuedAt: time('issued_at').notNull().defaultNow(),
    expiresAt: time('expires_at').notNull(),
    consumedAt: time('consumed_at'),
  },
  (t) => [
    index('mfa_grants_user_idx').on(t.userId),
    check('mfa_grant_purpose', sql`${t.purpose} in ('initial', 'reset')`),
    check('mfa_grant_expiry', sql`${t.expiresAt} > ${t.issuedAt}`),
  ],
);

export const mfaAttempts = pgTable(
  'mfa_attempts',
  {
    digest: text('digest').primaryKey(),
    userId: user(),
    purpose: text('purpose').notNull(),
    version: integer('version').notNull(),
    secret: text('encrypted_secret'),
    failures: integer('failures').notNull().default(0),
    expiresAt: time('expires_at').notNull(),
    closedAt: time('closed_at'),
  },
  (t) => [
    index('mfa_attempt_user_idx').on(t.userId, t.purpose),
    index('mfa_attempt_expiry_idx').on(t.expiresAt),
    check('mfa_attempt_purpose', sql`${t.purpose} in ('login', 'enrollment')`),
    check(
      'mfa_attempt_counters',
      sql`${t.failures} between 0 and 5 and ${t.version} >= 0`,
    ),
  ],
);

export const mfaRecoveryCodes = pgTable(
  'mfa_recovery_codes',
  {
    digest: text('digest').primaryKey(),
    userId: user(),
    version: integer('version').notNull(),
    issuedAt: time('issued_at').notNull().defaultNow(),
    consumedAt: time('consumed_at'),
  },
  (t) => [
    index('mfa_recovery_user_version_idx').on(t.userId, t.version),
    check('mfa_recovery_version_positive', sql`${t.version} > 0`),
  ],
);

export const mfaRateLimits = pgTable(
  'mfa_rate_limits',
  {
    userId: user(),
    purpose: text('purpose').notNull(),
    windowStart: time('window_start').notNull(),
    failures: integer('failures').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.userId, t.purpose] }),
    check('mfa_rate_purpose', sql`${t.purpose} in ('totp', 'recovery')`),
    check('mfa_rate_failures_positive', sql`${t.failures} between 1 and 10`),
  ],
);

export const mfaAuditEvents = pgTable(
  'mfa_audit_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: user(),
    event: text('event').notNull(),
    occurredAt: time('occurred_at').notNull().defaultNow(),
  },
  (t) => [
    index('mfa_audit_user_time_idx').on(t.userId, t.occurredAt),
    check(
      'mfa_audit_event',
      sql`${t.event} in ('grant', 'reset', 'recovery', 'enrolled', 'verified', 'locked')`,
    ),
  ],
);
