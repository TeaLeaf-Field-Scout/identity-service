CREATE TABLE "management_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"actor_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"event" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "management_action" CHECK ("management_events"."event" in ('create','suspended','deactivated','active','revoke','review_grants'))
);
--> statement-breakpoint
ALTER TABLE "management_events" ADD CONSTRAINT "management_events_actor_id_users_id_fk" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "management_events" ADD CONSTRAINT "management_events_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "managed_user" ON "management_events" USING btree ("user_id","created_at");--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "valid_inactivity" CHECK ("users"."inactive_reason" is null or (not "users"."is_active" and "users"."inactive_reason" in ('pending','suspended','deactivated')));--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "positive_authorization_version" CHECK ("users"."authorization_version">0);--> statement-breakpoint
REVOKE ALL ON public.management_events FROM PUBLIC, identity_runtime;
--> statement-breakpoint
GRANT INSERT ON public.management_events TO identity_runtime;
--> statement-breakpoint
GRANT INSERT ON public.organizational_assignments TO identity_runtime;
--> statement-breakpoint
GRANT INSERT, UPDATE (revoked_at) ON public.scoped_grants TO identity_runtime;
