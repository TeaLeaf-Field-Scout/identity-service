CREATE SEQUENCE "public"."company_user_numbers" INCREMENT BY 1 MINVALUE 1 MAXVALUE 9223372036854775807 START WITH 1 CACHE 1;--> statement-breakpoint
CREATE SEQUENCE "public"."estate_numbers" INCREMENT BY 1 MINVALUE 1 MAXVALUE 9223372036854775807 START WITH 1 CACHE 1;--> statement-breakpoint
CREATE TABLE "identity_outbox" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"event" text NOT NULL,
	"version" integer NOT NULL,
	"session_id" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"published_at" timestamp with time zone,
	CONSTRAINT "outbox_kind" CHECK ("identity_outbox"."version">0 and "identity_outbox"."event" in ('identity.authorization.changed','identity.session.revoked','identity.account.created'))
);
--> statement-breakpoint
ALTER TABLE "identity_outbox" ADD CONSTRAINT "identity_outbox_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "identity_outbox" ADD CONSTRAINT "identity_outbox_session_id_identity_sessions_id_fk" FOREIGN KEY ("session_id") REFERENCES "public"."identity_sessions"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "pending_events" ON "identity_outbox" USING btree ("published_at","created_at");--> statement-breakpoint
GRANT USAGE ON SEQUENCE public.company_user_numbers TO identity_runtime;
--> statement-breakpoint
REVOKE ALL ON public.identity_outbox FROM PUBLIC, identity_runtime;
--> statement-breakpoint
GRANT INSERT ON public.identity_outbox TO identity_runtime;
--> statement-breakpoint
CREATE FUNCTION public.identity_emit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='identity_sessions' THEN
 INSERT INTO public.identity_outbox(user_id,version,event,session_id) VALUES(NEW.user_id,NEW.authorization_version,'identity.session.revoked',NEW.id);
 ELSIF TG_OP='INSERT' THEN
 INSERT INTO public.identity_outbox(user_id,version,event) VALUES(NEW.id,NEW.authorization_version,'identity.account.created');
 ELSIF NEW.authorization_version<>OLD.authorization_version THEN
 INSERT INTO public.identity_outbox(user_id,version,event) VALUES(NEW.id,NEW.authorization_version,'identity.authorization.changed');
 END IF;
 RETURN NULL;
END $$;
--> statement-breakpoint
CREATE TRIGGER identity_account_event AFTER INSERT OR UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.identity_emit();
--> statement-breakpoint
CREATE TRIGGER identity_session_event AFTER UPDATE ON public.identity_sessions FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL) EXECUTE FUNCTION public.identity_emit();
--> statement-breakpoint
CREATE FUNCTION public.identity_factor_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE public.identity_sessions SET revoked_at=now() WHERE user_id=NEW.user_id AND revoked_at IS NULL;
 RETURN NULL;
END $$;
--> statement-breakpoint
CREATE TRIGGER identity_factor_changed AFTER UPDATE ON public.user_mfa_totp FOR EACH ROW WHEN (OLD.version<>NEW.version) EXECUTE FUNCTION public.identity_factor_changed();
