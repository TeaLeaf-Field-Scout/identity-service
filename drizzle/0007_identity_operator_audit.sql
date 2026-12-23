CREATE TABLE "identity_operator_audit" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"operator_login" text NOT NULL,
	"action" text NOT NULL,
	"target_user_id" uuid NOT NULL,
	"purpose" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "identity_operator_audit_operator" CHECK (length(trim("operator_login")) > 0),
	CONSTRAINT "identity_operator_audit_action" CHECK ("action" in ('administrator_bootstrapped','administrator_activation_reissued','administrator_activation_revoked','mfa_enrollment_grant_issued','mfa_enrollment_grants_revoked')),
	CONSTRAINT "identity_operator_audit_purpose" CHECK ("purpose" is null or "purpose" in ('initial','reset')),
	CONSTRAINT "identity_operator_audit_target_user_id_users_id_fk" FOREIGN KEY ("target_user_id") REFERENCES "public"."users"("id") ON DELETE NO ACTION ON UPDATE NO ACTION
);
--> statement-breakpoint
CREATE INDEX "identity_operator_audit_target_time" ON "identity_operator_audit" USING btree ("target_user_id","created_at");
--> statement-breakpoint
REVOKE ALL ON TABLE public.identity_operator_audit FROM PUBLIC, identity_runtime;
