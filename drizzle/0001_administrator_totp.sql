CREATE TABLE "mfa_attempts" (
	"digest" text PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"purpose" text NOT NULL,
	"version" integer NOT NULL,
	"encrypted_secret" text,
	"failures" integer DEFAULT 0 NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"closed_at" timestamp with time zone,
	CONSTRAINT "mfa_attempt_purpose" CHECK ("mfa_attempts"."purpose" in ('login', 'enrollment')),
	CONSTRAINT "mfa_attempt_counters" CHECK ("mfa_attempts"."failures" between 0 and 5 and "mfa_attempts"."version" >= 0)
);
--> statement-breakpoint
CREATE TABLE "mfa_audit_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"event" text NOT NULL,
	"occurred_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "mfa_audit_event" CHECK ("mfa_audit_events"."event" in ('grant', 'reset', 'recovery', 'enrolled', 'verified', 'locked'))
);
--> statement-breakpoint
CREATE TABLE "mfa_enrollment_grants" (
	"digest" text PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"purpose" text NOT NULL,
	"issued_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"consumed_at" timestamp with time zone,
	CONSTRAINT "mfa_grant_purpose" CHECK ("mfa_enrollment_grants"."purpose" in ('initial', 'reset')),
	CONSTRAINT "mfa_grant_expiry" CHECK ("mfa_enrollment_grants"."expires_at" > "mfa_enrollment_grants"."issued_at")
);
--> statement-breakpoint
CREATE TABLE "mfa_rate_limits" (
	"user_id" uuid NOT NULL,
	"purpose" text NOT NULL,
	"window_start" timestamp with time zone NOT NULL,
	"failures" integer NOT NULL,
	CONSTRAINT "mfa_rate_limits_user_id_purpose_pk" PRIMARY KEY("user_id","purpose"),
	CONSTRAINT "mfa_rate_purpose" CHECK ("mfa_rate_limits"."purpose" in ('totp', 'recovery')),
	CONSTRAINT "mfa_rate_failures_positive" CHECK ("mfa_rate_limits"."failures" between 1 and 10)
);
--> statement-breakpoint
CREATE TABLE "mfa_recovery_codes" (
	"digest" text PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"version" integer NOT NULL,
	"issued_at" timestamp with time zone DEFAULT now() NOT NULL,
	"consumed_at" timestamp with time zone,
	CONSTRAINT "mfa_recovery_version_positive" CHECK ("mfa_recovery_codes"."version" > 0)
);
--> statement-breakpoint
CREATE TABLE "user_mfa_totp" (
	"user_id" uuid PRIMARY KEY NOT NULL,
	"encrypted_secret" text,
	"version" integer DEFAULT 0 NOT NULL,
	"last_step" bigint,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "mfa_factor_version_nonnegative" CHECK ("user_mfa_totp"."version" >= 0),
	CONSTRAINT "mfa_step_nonnegative" CHECK ("user_mfa_totp"."last_step" >= 0)
);
--> statement-breakpoint
ALTER TABLE "mfa_attempts" ADD CONSTRAINT "mfa_attempts_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "mfa_audit_events" ADD CONSTRAINT "mfa_audit_events_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "mfa_enrollment_grants" ADD CONSTRAINT "mfa_enrollment_grants_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "mfa_rate_limits" ADD CONSTRAINT "mfa_rate_limits_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "mfa_recovery_codes" ADD CONSTRAINT "mfa_recovery_codes_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_mfa_totp" ADD CONSTRAINT "user_mfa_totp_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "mfa_attempt_user_idx" ON "mfa_attempts" USING btree ("user_id","purpose");--> statement-breakpoint
CREATE INDEX "mfa_attempt_expiry_idx" ON "mfa_attempts" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "mfa_audit_user_time_idx" ON "mfa_audit_events" USING btree ("user_id","occurred_at");--> statement-breakpoint
CREATE INDEX "mfa_grants_user_idx" ON "mfa_enrollment_grants" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "mfa_recovery_user_version_idx" ON "mfa_recovery_codes" USING btree ("user_id","version");