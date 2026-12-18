CREATE TABLE "login_windows" (
	"digest" text PRIMARY KEY NOT NULL,
	"started_at" timestamp with time zone NOT NULL,
	"attempts" integer NOT NULL,
	CONSTRAINT "positive_attempts" CHECK ("login_windows"."attempts">0)
);
--> statement-breakpoint
CREATE TABLE "security_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid,
	"event" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "security_event_kind" CHECK ("security_events"."event" in ('password_verified','password_rejected','login_limited','session_created','session_revoked','password_changed'))
);
--> statement-breakpoint
ALTER TABLE "security_events" ADD CONSTRAINT "security_events_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "login_window_age" ON "login_windows" USING btree ("started_at");--> statement-breakpoint
CREATE INDEX "security_events_owner" ON "security_events" USING btree ("user_id","created_at");--> statement-breakpoint
REVOKE ALL ON public.security_events, public.login_windows FROM PUBLIC, identity_runtime;
--> statement-breakpoint
GRANT INSERT ON public.security_events TO identity_runtime;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE (started_at, attempts) ON public.login_windows TO identity_runtime;
