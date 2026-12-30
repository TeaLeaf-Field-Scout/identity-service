CREATE TABLE "identity_email_changes" (
	"user_id" uuid PRIMARY KEY NOT NULL,
	"session_id" uuid NOT NULL,
	"version" integer NOT NULL,
	"previous" text NOT NULL,
	"proposed" text NOT NULL,
	"old_digest" text NOT NULL,
	"new_digest" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	CONSTRAINT "independent_digests" CHECK ("identity_email_changes"."old_digest" ~ '^[0-9a-f]{64}$' and "identity_email_changes"."new_digest" ~ '^[0-9a-f]{64}$' and "identity_email_changes"."old_digest"<>"identity_email_changes"."new_digest" and "identity_email_changes"."previous"<>"identity_email_changes"."proposed")
);
--> statement-breakpoint
ALTER TABLE "identity_email_changes" ADD CONSTRAINT "identity_email_changes_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
REVOKE ALL ON public.identity_email_changes FROM PUBLIC,identity_runtime,identity_bootstrap;
--> statement-breakpoint
CREATE FUNCTION public.contact_operation(actor uuid,sid uuid,op text,d1 text,d2 text,address text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE u public.users%ROWTYPE; request public.identity_email_changes%ROWTYPE;
BEGIN
 SELECT * INTO u FROM public.users WHERE id=actor FOR UPDATE;
 PERFORM public.identity_subject(actor,sid);
 IF op='begin' THEN
  IF u.email IS NULL OR address IS NULL OR address<>lower(btrim(address)) OR length(address)>254
   OR address !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$' OR lower(btrim(u.email))=address
   THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
  DELETE FROM public.identity_email_changes WHERE user_id=actor;
  INSERT INTO public.identity_email_changes(user_id,session_id,version,previous,proposed,old_digest,new_digest,expires_at)
   VALUES(actor,sid,u.authorization_version,u.email,address,d1,d2,clock_timestamp()+interval '10 minutes');
 ELSIF op='cancel' THEN
  DELETE FROM public.identity_email_changes WHERE user_id=actor AND session_id=sid AND old_digest=d1 AND new_digest=d2;
 ELSIF op='confirm' THEN
  DELETE FROM public.identity_email_changes WHERE user_id=actor AND session_id=sid AND version=u.authorization_version
   AND previous=u.email AND expires_at>clock_timestamp() AND old_digest=d1 AND new_digest=d2 RETURNING * INTO request;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
  UPDATE public.users SET email=request.proposed,authorization_version=authorization_version+1,updated_at=clock_timestamp() WHERE id=actor;
  UPDATE public.password_proofs SET consumed_at=clock_timestamp() WHERE user_id=actor AND consumed_at IS NULL;
  UPDATE public.mfa_enrollment_grants SET consumed_at=clock_timestamp() WHERE user_id=actor AND consumed_at IS NULL;
  UPDATE public.mfa_attempts SET closed_at=clock_timestamp() WHERE user_id=actor AND closed_at IS NULL;
  UPDATE public.identity_sessions SET revoked_at=clock_timestamp() WHERE user_id=actor AND revoked_at IS NULL;
 ELSE RAISE insufficient_privilege; END IF;
 INSERT INTO public.identity_changes(actor,target,action) VALUES(actor,actor,'contact_'||op);
END $body$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.contact_operation(uuid,uuid,text,text,text,text) FROM PUBLIC;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION public.contact_operation(uuid,uuid,text,text,text,text) TO identity_runtime;

--> statement-breakpoint
CREATE FUNCTION public.record_contact_notice(actor uuid,kind text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF kind NOT IN ('reminder_sent','reminder_failed') AND kind !~ '^(account_activated|mfa_enrolled|password_changed)_(accepted|unavailable|failed)$' THEN RAISE invalid_parameter_value; END IF;
 INSERT INTO public.identity_changes(actor,target,action) VALUES(actor,actor,kind);
END $body$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.record_contact_notice(uuid,text) FROM PUBLIC;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION public.record_contact_notice(uuid,text) TO identity_runtime;
