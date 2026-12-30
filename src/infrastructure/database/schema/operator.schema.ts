import { sql } from 'drizzle-orm';
import {
  check,
  index,
  pgTable,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';
import { users } from './users.schema';

export const operatorAuditEvents = pgTable(
  'identity_operator_audit',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    operatorLogin: text('operator_login').notNull(),
    action: text('action').notNull(),
    targetUserId: uuid('target_user_id')
      .notNull()
      .references(() => users.id),
    evidence: text('evidence'),
    purpose: text('purpose'),
    createdAt: timestamp('created_at', { withTimezone: true })
      .defaultNow()
      .notNull(),
  },
  (table) => [
    index('identity_operator_audit_target_time').on(
      table.targetUserId,
      table.createdAt,
    ),
    check(
      'identity_operator_audit_operator',
      sql`length(trim(${table.operatorLogin})) > 0`,
    ),
    check(
      'identity_operator_audit_action',
      sql`${table.action} in ('administrator_bootstrapped','administrator_activation_reissued','administrator_activation_revoked','mfa_enrollment_grant_issued','mfa_enrollment_grants_revoked','historical_exception_approved','activation_recovered','administrator_management_granted','capability_granted','capability_revoked')`,
    ),
    check(
      'identity_operator_audit_purpose',
      sql`${table.purpose} is null or ${table.purpose} in ('initial','reset')`,
    ),
  ],
);
