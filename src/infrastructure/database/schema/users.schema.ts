import {
  check,
  pgTable,
  pgEnum,
  uuid,
  varchar,
  text,
  boolean,
  integer,
  timestamp,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

import { sql } from 'drizzle-orm';
import { USER_ROLES } from '../../../domain/entities/user.entity';
export const userRoleEnum = pgEnum('user_role', USER_ROLES);

export const users = pgTable(
  'users',
  {
    id: uuid('id').defaultRandom().primaryKey(),

    companyUserId: varchar('company_user_id', {
      length: 64,
    })
      .notNull()
      .unique(),

    fullName: varchar('full_name', {
      length: 150,
    }).notNull(),

    email: varchar('email', {
      length: 255,
    }),

    passwordHash: text('password_hash').notNull(),

    role: userRoleEnum('role').notNull(),

    authorizationVersion: integer('authorization_version').default(1).notNull(),
    inactiveReason: text('inactive_reason', {
      enum: ['pending', 'suspended', 'deactivated'],
    }),
    isActive: boolean('is_active').default(true).notNull(),

    createdAt: timestamp('created_at', {
      withTimezone: true,
    })
      .defaultNow()
      .notNull(),

    updatedAt: timestamp('updated_at', {
      withTimezone: true,
    })
      .defaultNow()
      .notNull(),
  },
  (t) => [
    uniqueIndex('users_normalized_email_unique').on(
      sql`lower(btrim(${t.email}))`,
    ),
    check(
      'valid_inactivity',
      sql`${t.inactiveReason} is null or (not ${t.isActive} and ${t.inactiveReason} in ('pending','suspended','deactivated'))`,
    ),
    check('positive_authorization_version', sql`${t.authorizationVersion}>0`),
  ],
);

export type User = typeof users.$inferSelect;
export type NewUser = typeof users.$inferInsert;
