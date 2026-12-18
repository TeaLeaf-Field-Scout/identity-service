CREATE TABLE "organizational_assignments" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"estate_id" uuid NOT NULL,
	"division_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked_at" timestamp with time zone,
	CONSTRAINT "assignment_dates" CHECK ("organizational_assignments"."revoked_at" is null or "organizational_assignments"."revoked_at">="organizational_assignments"."created_at")
);
--> statement-breakpoint
CREATE TABLE "divisions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"estate_id" uuid NOT NULL,
	"code" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "divisions_estate_id_id_unique" UNIQUE("estate_id","id"),
	CONSTRAINT "divisions_estate_id_code_unique" UNIQUE("estate_id","code"),
	CONSTRAINT "division_code" CHECK (length(trim("divisions"."code"))>0)
);
--> statement-breakpoint
CREATE TABLE "estates" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"code" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "estates_code_unique" UNIQUE("code"),
	CONSTRAINT "estate_code" CHECK (length(trim("estates"."code"))>0)
);
--> statement-breakpoint
CREATE TABLE "scoped_grants" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"assignment_id" uuid NOT NULL,
	"permission" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	CONSTRAINT "grant_validity" CHECK (length(trim("scoped_grants"."permission"))>0 and ("scoped_grants"."expires_at" is null or "scoped_grants"."expires_at">"scoped_grants"."created_at"))
);
--> statement-breakpoint
CREATE TABLE "identity_sessions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"role" "user_role" NOT NULL,
	"authorization_version" integer NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"revoked_at" timestamp with time zone,
	CONSTRAINT "session_dates" CHECK ("identity_sessions"."expires_at" > "identity_sessions"."created_at" and "identity_sessions"."authorization_version">0)
);
--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN "authorization_version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "organizational_assignments" ADD CONSTRAINT "organizational_assignments_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "organizational_assignments" ADD CONSTRAINT "organizational_assignments_estate_id_division_id_divisions_estate_id_id_fk" FOREIGN KEY ("estate_id","division_id") REFERENCES "public"."divisions"("estate_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "divisions" ADD CONSTRAINT "divisions_estate_id_estates_id_fk" FOREIGN KEY ("estate_id") REFERENCES "public"."estates"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scoped_grants" ADD CONSTRAINT "scoped_grants_assignment_id_organizational_assignments_id_fk" FOREIGN KEY ("assignment_id") REFERENCES "public"."organizational_assignments"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "identity_sessions" ADD CONSTRAINT "identity_sessions_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "assignment_owner" ON "organizational_assignments" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "grant_assignment" ON "scoped_grants" USING btree ("assignment_id");--> statement-breakpoint
CREATE INDEX "sessions_owner" ON "identity_sessions" USING btree ("user_id","expires_at");--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE (revoked_at) ON public.identity_sessions TO identity_runtime;
--> statement-breakpoint
CREATE FUNCTION public.identity_user_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.role, NEW.is_active, NEW.password_hash) IS DISTINCT FROM (OLD.role, OLD.is_active, OLD.password_hash)
 OR NEW.authorization_version IS DISTINCT FROM OLD.authorization_version THEN
 NEW.authorization_version := OLD.authorization_version + 1;
 END IF;
 RETURN NEW;
END $$;
--> statement-breakpoint
CREATE TRIGGER identity_user_changed BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.identity_user_changed();
--> statement-breakpoint
CREATE FUNCTION public.identity_scope_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME = 'scoped_grants' THEN
 UPDATE public.users SET authorization_version = authorization_version + 1 WHERE id IN
 (SELECT user_id FROM public.organizational_assignments WHERE id IN (OLD.assignment_id,NEW.assignment_id));
 ELSE
 UPDATE public.users SET authorization_version = authorization_version + 1 WHERE id IN (OLD.user_id,NEW.user_id);
 END IF;
 RETURN NULL;
END $$;
--> statement-breakpoint
CREATE TRIGGER identity_assignment_changed AFTER INSERT OR UPDATE OR DELETE ON public.organizational_assignments FOR EACH ROW EXECUTE FUNCTION public.identity_scope_changed();
--> statement-breakpoint
CREATE TRIGGER identity_grant_changed AFTER INSERT OR UPDATE OR DELETE ON public.scoped_grants FOR EACH ROW EXECUTE FUNCTION public.identity_scope_changed();
