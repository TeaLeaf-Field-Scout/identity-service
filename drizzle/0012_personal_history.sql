CREATE TABLE "identity_changes" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"actor" uuid NOT NULL,
	"target" uuid NOT NULL,
	"action" text NOT NULL,
	"reason" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "change_reason" CHECK (length(btrim("identity_changes"."reason")) between 1 and 500)
);
--> statement-breakpoint
CREATE TABLE "identity_personal" (
	"user_id" uuid PRIMARY KEY NOT NULL,
	"phone" text,
	"language" text,
	"profile_version" integer DEFAULT 1 NOT NULL,
	"preference_version" integer DEFAULT 1 NOT NULL,
	"review_escalations" boolean DEFAULT false NOT NULL,
	"device_session_alerts" boolean DEFAULT false NOT NULL,
	"weekly_summary" boolean DEFAULT false NOT NULL,
	CONSTRAINT "personal_versions" CHECK ("identity_personal"."profile_version">0 and "identity_personal"."preference_version">0),
	CONSTRAINT "personal_language" CHECK ("identity_personal"."language" in ('en','si','ta')),
	CONSTRAINT "personal_phone" CHECK ("identity_personal"."phone" ~ '^([+]94|0)[0-9]{9}$')
);
--> statement-breakpoint
ALTER TABLE "identity_changes" ADD CONSTRAINT "identity_changes_actor_users_id_fk" FOREIGN KEY ("actor") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "identity_personal" ADD CONSTRAINT "identity_personal_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "change_time" ON "identity_changes" USING btree ("created_at","id");
--> statement-breakpoint
REVOKE ALL ON public.identity_changes,public.identity_personal FROM PUBLIC,identity_runtime,identity_bootstrap;
--> statement-breakpoint
CREATE FUNCTION public.identity_subject(actor uuid, sid uuid) RETURNS public.user_role
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r public.user_role;
BEGIN
 SELECT u.role INTO r FROM public.users u JOIN public.identity_sessions s
 ON s.user_id=u.id AND s.role=u.role AND s.authorization_version=u.authorization_version
 WHERE u.id=actor AND s.id=sid AND u.is_active AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
 FOR SHARE OF u,s;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT401'; END IF;
 RETURN r;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.identity_subject(uuid,uuid) FROM PUBLIC,identity_runtime;
--> statement-breakpoint
CREATE FUNCTION public.personal_operation(actor uuid,sid uuid,op text,p jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE rec public.identity_personal%ROWTYPE; who public.user_role; result jsonb; pg int; sz int;
BEGIN
 who:=public.identity_subject(actor,sid);
 IF op IN ('logins','security') THEN
  pg:=coalesce((p->>'page')::int,1); sz:=coalesce((p->>'pageSize')::int,20);
  IF pg NOT BETWEEN 1 AND 1000000 OR sz NOT BETWEEN 1 AND 50 THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
  WITH records AS (
   SELECT created_at AS t,id,NULL::text AS event FROM public.identity_sessions WHERE user_id=actor AND op='logins'
   UNION ALL SELECT created_at,id,event FROM public.security_events WHERE user_id=actor AND op='security'
   UNION ALL SELECT occurred_at,id,'mfa.'||event FROM public.mfa_audit_events WHERE user_id=actor AND op='security'
   UNION ALL SELECT created_at,id,action FROM public.identity_changes WHERE target=$1 AND op='security' AND action IN ('profile','preferences','role','staff','assignments')
  ), slice AS (SELECT * FROM records ORDER BY t DESC,id LIMIT sz OFFSET (pg-1)*sz)
  SELECT jsonb_build_object('page',pg,'pageSize',sz,'total',(SELECT count(*) FROM records),
    'items',coalesce(jsonb_agg(CASE WHEN op='logins' THEN jsonb_build_object('signedInAt',t)
     ELSE jsonb_build_object('occurredAt',t,'event',event) END ORDER BY t DESC,id),'[]')) INTO result FROM slice;
  RETURN result;
 END IF;
 IF op IN ('profile','preferences') AND p IS NOT NULL THEN
  INSERT INTO public.identity_personal(user_id) VALUES(actor) ON CONFLICT DO NOTHING;
  SELECT * INTO rec FROM public.identity_personal WHERE user_id=actor FOR UPDATE;
  IF op='profile' THEN
   IF rec.profile_version IS DISTINCT FROM (p->>'version')::int THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
   IF nullif(btrim(p->>'fullName'),'') IS NULL OR length(p->>'fullName')>150 OR p->>'preferredLanguage' IS NULL THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
   UPDATE public.users SET full_name=btrim(p->>'fullName'),updated_at=clock_timestamp() WHERE id=actor;
   UPDATE public.identity_personal SET language=p->>'preferredLanguage',phone=CASE WHEN p?'phone' THEN p->>'phone' ELSE phone END, profile_version=profile_version+1 WHERE user_id=actor;
  ELSE
   IF rec.preference_version IS DISTINCT FROM (p->>'version')::int THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
   IF who<>'ADMINISTRATOR' AND ((p->>'reviewEscalations')::boolean OR (p->>'weeklySummary')::boolean) THEN RAISE EXCEPTION USING ERRCODE='PT403'; END IF;
   UPDATE public.identity_personal SET review_escalations=(p->>'reviewEscalations')::boolean,weekly_summary=(p->>'weeklySummary')::boolean,device_session_alerts=(p->>'deviceSessionAlerts')::boolean, preference_version=preference_version+1 WHERE user_id=actor;
  END IF;
  INSERT INTO public.identity_changes(actor,target,action) VALUES(actor,actor,op);
 END IF;
 SELECT * INTO rec FROM public.identity_personal WHERE user_id=actor;
 IF op='profile' THEN RETURN jsonb_build_object('version',coalesce(rec.profile_version,1),'fullName',(SELECT full_name FROM public.users WHERE id=actor),'preferredLanguage',rec.language,'phone',rec.phone); END IF;
 IF op='preferences' THEN RETURN jsonb_build_object('version',coalesce(rec.preference_version,1),'reviewEscalations',who='ADMINISTRATOR' AND coalesce(rec.review_escalations,false),'weeklySummary',who='ADMINISTRATOR' AND coalesce(rec.weekly_summary,false),'deviceSessionAlerts',coalesce(rec.device_session_alerts,false)); END IF;
 RAISE EXCEPTION USING ERRCODE='PT400';
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.personal_operation(uuid,uuid,text,jsonb) FROM PUBLIC;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION public.personal_operation(uuid,uuid,text,jsonb) TO identity_runtime;
