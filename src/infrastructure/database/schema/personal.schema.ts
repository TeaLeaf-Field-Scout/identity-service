import {
  boolean,
  check,
  integer,
  pgTable,
  text,
  timestamp,
  uuid,
  index,
} from 'drizzle-orm/pg-core';
import { sql } from 'drizzle-orm';
import { users } from './users.schema';

export const personal = pgTable(
  'identity_personal',
  {
    userId: uuid('user_id')
      .primaryKey()
      .references(() => users.id),
    employeeId: text('employee_id').unique(),
    staffVersion: integer('staff_version').notNull().default(1),
    phone: text('phone'),
    language: text('language'),
    profileVersion: integer('profile_version').notNull().default(1),
    preferenceVersion: integer('preference_version').notNull().default(1),
    reviewEscalations: boolean('review_escalations').notNull().default(false),
    deviceSessionAlerts: boolean('device_session_alerts')
      .notNull()
      .default(false),
    weeklySummary: boolean('weekly_summary').notNull().default(false),
  },
  (t) => [
    check(
      'personal_versions',
      sql`${t.profileVersion}>0 and ${t.preferenceVersion}>0`,
    ),
    check('personal_language', sql`${t.language} in ('en','si','ta')`),
    check('personal_phone', sql`${t.phone} ~ '^([+]94|0)[0-9]{9}$'`),
  ],
);
export const changeLog = pgTable(
  'identity_changes',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    actor: uuid('actor')
      .notNull()
      .references(() => users.id),
    target: uuid('target').notNull(),
    action: text('action').notNull(),
    reason: text('reason'),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index('change_time').on(t.createdAt, t.id),
    check('change_reason', sql`length(btrim(${t.reason})) between 1 and 500`),
  ],
);

export const displaySettings = pgTable(
  'identity_display_settings',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    version: integer('version').notNull().unique(),
    state: text('state').notNull(),
    language: text('language').notNull(),
    timezone: text('timezone').notNull(),
    dateFormat: text('date_format').notNull(),
    actor: uuid('actor')
      .notNull()
      .references(() => users.id),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    check(
      'display_values',
      sql`${t.state} in ('draft','published') and ${t.version}>0 and ${t.language} in ('en','si','ta') and ${t.timezone} in ('UTC','Asia/Colombo') and ${t.dateFormat} in ('DD MMM YYYY','YYYY-MM-DD','DD/MM/YYYY')`,
    ),
  ],
);

export const emailChanges = pgTable(
  'identity_email_changes',
  {
    userId: uuid('user_id')
      .primaryKey()
      .references(() => users.id),
    sessionId: uuid('session_id').notNull(),
    version: integer('version').notNull(),
    previous: text('previous').notNull(),
    proposed: text('proposed').notNull(),
    oldDigest: text('old_digest').notNull(),
    newDigest: text('new_digest').notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  },
  (t) => [
    check(
      'independent_digests',
      sql`${t.oldDigest} ~ '^[0-9a-f]{64}$' and ${t.newDigest} ~ '^[0-9a-f]{64}$' and ${t.oldDigest}<>${t.newDigest} and ${t.previous}<>${t.proposed}`,
    ),
  ],
);
