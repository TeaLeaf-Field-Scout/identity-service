CREATE TABLE "account_permissions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"permission" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked_at" timestamp with time zone,
	CONSTRAINT "explicit_permission" CHECK (length(trim("account_permissions"."permission"))>0)
);
--> statement-breakpoint
CREATE TABLE "password_proofs" (
	"digest" text PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"version" integer NOT NULL,
	"purpose" text NOT NULL,
	"code_digest" text,
	"attempts" integer DEFAULT 0 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"consumed_at" timestamp with time zone,
	CONSTRAINT "proof_state" CHECK ("password_proofs"."attempts" between 0 and 5 and "password_proofs"."version">0 and "password_proofs"."expires_at">"password_proofs"."created_at" and "password_proofs"."purpose" in ('activation','otp','reset') and (("password_proofs"."purpose"='otp')=("password_proofs"."code_digest" is not null)))
);
--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN "inactive_reason" text;--> statement-breakpoint
ALTER TABLE "account_permissions" ADD CONSTRAINT "account_permissions_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "password_proofs" ADD CONSTRAINT "password_proofs_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "account_permission_owner" ON "account_permissions" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "proof_owner" ON "password_proofs" USING btree ("user_id","purpose");--> statement-breakpoint
CREATE INDEX "proof_expiry" ON "password_proofs" USING btree ("expires_at");--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE (attempts, consumed_at) ON public.password_proofs TO identity_runtime;
--> statement-breakpoint
CREATE TRIGGER identity_account_permissions_changed AFTER INSERT OR UPDATE OR DELETE ON public.account_permissions FOR EACH ROW EXECUTE FUNCTION public.identity_scope_changed();
--> statement-breakpoint
CREATE FUNCTION public.identity_close_attempts() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE public.mfa_attempts SET closed_at=now(), encrypted_secret=NULL WHERE user_id=NEW.id AND closed_at IS NULL;
 UPDATE public.mfa_enrollment_grants SET consumed_at=now() WHERE user_id=NEW.id AND consumed_at IS NULL;
 RETURN NULL;
END $$;
--> statement-breakpoint
CREATE TRIGGER identity_close_attempts AFTER UPDATE ON public.users FOR EACH ROW
WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash OR OLD.role IS DISTINCT FROM NEW.role OR OLD.is_active IS DISTINCT FROM NEW.is_active)
EXECUTE FUNCTION public.identity_close_attempts();
