CREATE TABLE "identity_display_settings" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"version" integer NOT NULL,
	"state" text NOT NULL,
	"language" text NOT NULL,
	"timezone" text NOT NULL,
	"date_format" text NOT NULL,
	"actor" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "identity_display_settings_version_unique" UNIQUE("version"),
	CONSTRAINT "display_values" CHECK ("identity_display_settings"."state" in ('draft','published') and "identity_display_settings"."version">0 and "identity_display_settings"."language" in ('en','si','ta') and "identity_display_settings"."timezone" in ('UTC','Asia/Colombo') and "identity_display_settings"."date_format" in ('DD MMM YYYY','YYYY-MM-DD','DD/MM/YYYY'))
);
--> statement-breakpoint
ALTER TABLE "divisions" ADD COLUMN "name" text;--> statement-breakpoint
ALTER TABLE "divisions" ADD COLUMN "status" text DEFAULT 'active' NOT NULL;--> statement-breakpoint
ALTER TABLE "divisions" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "estates" ADD COLUMN "name" text;--> statement-breakpoint
ALTER TABLE "estates" ADD COLUMN "region" text;--> statement-breakpoint
ALTER TABLE "estates" ADD COLUMN "status" text DEFAULT 'active' NOT NULL;--> statement-breakpoint
ALTER TABLE "estates" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "identity_personal" ADD COLUMN "employee_id" text;--> statement-breakpoint
ALTER TABLE "identity_personal" ADD COLUMN "staff_version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "identity_display_settings" ADD CONSTRAINT "identity_display_settings_actor_users_id_fk" FOREIGN KEY ("actor") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "division_name_unique" ON "divisions" USING btree ("estate_id",lower(btrim("name")));--> statement-breakpoint
CREATE UNIQUE INDEX "estate_name_unique" ON "estates" USING btree (lower(btrim("name")));--> statement-breakpoint
ALTER TABLE "identity_personal" ADD CONSTRAINT "identity_personal_employee_id_unique" UNIQUE("employee_id");--> statement-breakpoint
ALTER TABLE "divisions" ADD CONSTRAINT "division_status" CHECK ("divisions"."status" in ('active','inactive') and "divisions"."version">0);--> statement-breakpoint
ALTER TABLE "estates" ADD CONSTRAINT "estate_status" CHECK ("estates"."status" in ('active','inactive') and "estates"."version">0);
--> statement-breakpoint
REVOKE ALL ON public.identity_display_settings FROM PUBLIC,identity_runtime,identity_bootstrap;
--> statement-breakpoint
-- Fixed mapping. No automatic grants.
CREATE FUNCTION public.identity_capability(text) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$ SELECT CASE $1 WHEN 'organization' THEN 'identity.organization.manage' WHEN 'staff' THEN 'identity.staff.manage' WHEN 'roles' THEN 'identity.roles.manage' WHEN 'settings' THEN 'identity.settings.manage' WHEN 'audit' THEN 'identity.audit.read' END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.identity_capability(text) FROM PUBLIC;
--> statement-breakpoint
CREATE FUNCTION public.identity_require_manager(a uuid,s uuid,area text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE needed text:=public.identity_capability(area);
BEGIN
 IF public.identity_subject(a,s)<>'ADMINISTRATOR' OR needed IS NULL OR needed='identity.users.manage' THEN RAISE EXCEPTION USING ERRCODE='PT403'; END IF;
 PERFORM 1 FROM public.account_permissions g JOIN public.account_permissions b ON b.user_id=g.user_id
 JOIN public.identity_sessions session ON session.user_id=b.user_id
 JOIN public.mfa_audit_events proof ON proof.id=session.id AND proof.user_id=b.user_id
 JOIN public.user_mfa_totp f ON f.user_id=b.user_id
 WHERE b.user_id=a AND b.permission='identity.users.manage' AND b.revoked_at IS NULL AND g.permission=needed AND g.revoked_at IS NULL
 AND session.id=s AND f.version>0 AND length(f.encrypted_secret)>0 AND f.last_step IS NOT NULL
 AND proof.event IN ('verified','enrolled') AND proof.occurred_at<=session.created_at
 FOR SHARE OF g,b,f;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT403'; END IF;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.identity_require_manager(uuid,uuid,text) FROM PUBLIC;
--> statement-breakpoint
CREATE FUNCTION public.protect_location() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
 IF NEW.id<>OLD.id OR NEW.code<>OLD.code OR (to_jsonb(NEW)->>'estate_id') IS DISTINCT FROM (to_jsonb(OLD)->>'estate_id') THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
 RETURN NEW;
END $$;
--> statement-breakpoint
CREATE TRIGGER protect_estate BEFORE UPDATE OR DELETE ON public.estates FOR EACH ROW EXECUTE FUNCTION public.protect_location();
--> statement-breakpoint
CREATE TRIGGER protect_division BEFORE UPDATE OR DELETE ON public.divisions FOR EACH ROW EXECUTE FUNCTION public.protect_location();
--> statement-breakpoint
CREATE FUNCTION public.organization_read(op text,p jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE result jsonb; filter text:=lower(btrim(p->>'search')); sz int:=coalesce((p->>'pageSize')::int,25); pg int:=coalesce((p->>'page')::int,1);
BEGIN
 IF pg NOT BETWEEN 1 AND 1000000 OR sz NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
 WITH catalog AS (
 SELECT e.id,e.name,e.code,e.status,e.version,e.created_at,NULL::uuid AS parent,e.region,
 (SELECT count(*) FROM public.divisions d WHERE d.estate_id=e.id) AS children
 FROM public.estates e WHERE op='estates'
 UNION ALL SELECT d.id,d.name,d.code,d.status,d.version,d.created_at,d.estate_id,NULL,NULL FROM public.divisions d WHERE op='divisions'
 ), filtered AS (
 SELECT id,CASE WHEN p->>'sort'='code' THEN code ELSE lower(name) END AS ordering,
 jsonb_build_object('id',id,'name',name,'code',code,'status',status,'version',version,'createdAt',created_at) ||
 CASE WHEN op='estates' THEN jsonb_build_object('region',region,'divisionCount',children)
 ELSE jsonb_build_object('estateId',parent) END AS item FROM catalog
 WHERE (p->>'id' IS NULL OR id=(p->>'id')::uuid) AND (p->>'status' IS NULL OR status=p->>'status')
 AND (p->>'estateId' IS NULL OR parent=(p->>'estateId')::uuid)
 AND (filter IS NULL OR strpos(lower(concat_ws(' ',code,name,region)),filter)>0)
 ), ranked AS (
 SELECT *,row_number() OVER(ORDER BY CASE WHEN p->>'direction'='desc' THEN ordering END DESC,
 CASE WHEN coalesce(p->>'direction','asc')='asc' THEN ordering END ASC,id) AS rn FROM filtered
 )
 SELECT jsonb_build_object('items',coalesce(jsonb_agg(item ORDER BY rn),'[]'),'total',(SELECT count(*) FROM filtered)) INTO result
 FROM ranked WHERE rn BETWEEN (pg-1)*sz+1 AND pg*sz;
 IF p?'id' THEN
  IF result->'items'->0 IS NULL THEN RAISE EXCEPTION USING ERRCODE='PT404'; END IF;
  RETURN result->'items'->0;
 END IF;
 RETURN result;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.organization_read(text,jsonb) FROM PUBLIC;
--> statement-breakpoint
CREATE SEQUENCE public.division_numbers AS bigint START WITH 1 NO CYCLE;
--> statement-breakpoint
REVOKE ALL ON SEQUENCE public.division_numbers FROM PUBLIC,identity_runtime,identity_bootstrap;
--> statement-breakpoint
-- No owner integration is trusted to certify retirement yet.
CREATE FUNCTION public.retirement_clearance(uuid) RETURNS boolean LANGUAGE sql SET search_path=pg_catalog AS $$ SELECT false $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.retirement_clearance(uuid) FROM PUBLIC;
--> statement-breakpoint
CREATE FUNCTION public.next_division_code() RETURNS text LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE n text;
BEGIN
 LOOP
  n:=nextval('public.division_numbers')::text;
  n:='DIV-'||lpad(n,greatest(3,length(n)),'0');
  EXIT WHEN NOT EXISTS(SELECT FROM public.divisions WHERE code=n);
 END LOOP;
 RETURN n;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.next_division_code() FROM PUBLIC;
--> statement-breakpoint
CREATE FUNCTION public.location_write(op text,p jsonb) RETURNS uuid LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE subject uuid:=(p->>'id')::uuid; parent uuid:=(p->>'estateId')::uuid; label text:=normalize(regexp_replace(btrim(p->>'name'),'[[:space:]]+',' ','g'),NFC); reg text:=btrim(p->>'region'); n text; old_status text; v int;
BEGIN
 IF label IS NULL OR length(label) NOT BETWEEN 1 AND 150 OR (op='estates' AND (reg IS NULL OR length(reg) NOT BETWEEN 1 AND 100)) THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
 IF subject IS NOT NULL THEN
  IF op='estates' THEN SELECT status,version INTO old_status,v FROM public.estates WHERE id=subject FOR UPDATE;
  ELSE SELECT status,version,estate_id INTO old_status,v,parent FROM public.divisions WHERE id=subject FOR UPDATE; END IF;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT404'; END IF;
  IF v IS DISTINCT FROM (p->>'version')::int THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
 END IF;
 IF op='divisions' THEN
  PERFORM 1 FROM public.estates WHERE id=parent AND status='active' FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
 END IF;
 IF p->>'status' IS DISTINCT FROM coalesce(old_status,'active') THEN
  IF subject IS NULL THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
  IF p->>'status'='inactive' THEN
  IF EXISTS(SELECT FROM public.organizational_assignments WHERE (estate_id=subject OR division_id=subject) AND revoked_at IS NULL)
    OR EXISTS(SELECT FROM public.divisions WHERE estate_id=subject AND status='active') THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
  IF public.retirement_clearance(subject) IS NOT TRUE THEN RAISE EXCEPTION USING ERRCODE='PT503'; END IF;
  END IF;
 END IF;
 IF op='estates' THEN
  IF subject IS NULL THEN
   LOOP
    n:=nextval('public.estate_numbers')::text;
    INSERT INTO public.estates(name,region,code) VALUES(label,reg,'EST-'||lpad(n,greatest(3,length(n)),'0')) ON CONFLICT(code) DO NOTHING RETURNING id INTO subject;
    EXIT WHEN FOUND;
   END LOOP;
  ELSE UPDATE public.estates SET name=label,region=reg,status=p->>'status',version=version+1 WHERE id=subject; END IF;
 ELSE
  IF subject IS NULL THEN INSERT INTO public.divisions(name,estate_id,code) VALUES(label,parent,public.next_division_code()) RETURNING id INTO subject;
  ELSE UPDATE public.divisions SET name=label,status=p->>'status',version=version+1 WHERE id=subject; END IF;
 END IF;
 RETURN subject;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.location_write(text,jsonb) FROM PUBLIC;

--> statement-breakpoint
CREATE FUNCTION public.assignment_operation(subject uuid,p jsonb,op text) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE u public.users%ROWTYPE; result jsonb; requested jsonb:=p->'pairs'; ids uuid[]; sz int:=coalesce((p->>'pageSize')::int,25); pg int:=coalesce((p->>'page')::int,1);
BEGIN
 SELECT * INTO u FROM public.users WHERE id=subject FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT404'; END IF;
 IF op='history' THEN
  WITH records AS (SELECT e.code AS "estateCode",d.code AS "divisionCode",a.created_at AS "assignedAt",a.revoked_at AS "revokedAt",a.id
   FROM public.organizational_assignments a JOIN public.estates e ON e.id=a.estate_id
   JOIN public.divisions d ON d.id=a.division_id AND d.estate_id=e.id WHERE a.user_id=subject),
  slice AS (SELECT * FROM records ORDER BY "assignedAt" DESC,id LIMIT sz OFFSET (pg-1)*sz)
  SELECT jsonb_build_object('total',(SELECT count(*) FROM records),'items',coalesce(jsonb_agg(to_jsonb(slice)-'id' ORDER BY "assignedAt" DESC,id),'[]')) INTO result FROM slice;
  RETURN result;
 END IF;
 IF op='replace' THEN
  IF u.role NOT IN ('SUPERVISOR','REPORTING_USER','DISEASE_EXPERT','FIELD_WORKER') OR NOT u.is_active OR u.authorization_version IS DISTINCT FROM (p->>'version')::int THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
  IF jsonb_typeof(requested) IS DISTINCT FROM 'array' OR jsonb_array_length(requested)>100 THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
  SELECT coalesce(array_agg(t.id),'{}') INTO ids FROM (
    SELECT d.id FROM jsonb_to_recordset(requested) AS v("estateId" uuid,"divisionId" uuid)
    JOIN public.estates e ON e.id=v."estateId" AND e.status='active'
    JOIN public.divisions d ON d.id=v."divisionId" AND d.estate_id=e.id AND d.status='active'
    ORDER BY e.id,d.id FOR SHARE OF d,e
  ) t;
  IF cardinality(ids)<>jsonb_array_length(requested) OR cardinality(ids)<>(SELECT count(DISTINCT x) FROM unnest(ids) x)
    OR EXISTS(SELECT FROM public.organizational_assignments WHERE user_id=subject AND revoked_at IS NULL GROUP BY division_id HAVING count(*)>1)
  THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
  UPDATE public.scoped_grants g SET revoked_at=clock_timestamp() FROM public.organizational_assignments x
    WHERE g.assignment_id=x.id AND x.user_id=subject AND x.revoked_at IS NULL AND g.revoked_at IS NULL AND NOT (x.division_id=ANY(ids));
  UPDATE public.organizational_assignments SET revoked_at=clock_timestamp() WHERE user_id=subject AND revoked_at IS NULL AND NOT (division_id=ANY(ids));
  INSERT INTO public.organizational_assignments(user_id,estate_id,division_id)
   SELECT subject,d.estate_id,d.id FROM public.divisions d WHERE d.id=ANY(ids) AND NOT EXISTS(
   SELECT FROM public.organizational_assignments a WHERE a.user_id=subject AND a.division_id=d.id AND a.revoked_at IS NULL);
  UPDATE public.identity_sessions s SET revoked_at=clock_timestamp() WHERE s.user_id=subject AND s.revoked_at IS NULL AND s.authorization_version<>(SELECT authorization_version FROM public.users WHERE id=subject);
 END IF;
 SELECT jsonb_build_object('version',(SELECT authorization_version FROM public.users WHERE id=subject),
 'pairs',coalesce(jsonb_agg(jsonb_build_object('estateId',e.id,'divisionId',d.id,'estateCode',e.code,'divisionCode',d.code) ORDER BY e.code,d.code),'[]'))
 INTO result FROM public.organizational_assignments a JOIN public.estates e ON a.estate_id=e.id JOIN public.divisions d ON d.estate_id=e.id AND d.id=a.division_id WHERE a.user_id=subject AND a.revoked_at IS NULL;
 RETURN result;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.assignment_operation(uuid,jsonb,text) FROM PUBLIC;
--> statement-breakpoint
CREATE FUNCTION public.admin_operation(a uuid,s uuid,op text,p jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE area text; target_id uuid:=(p->>'id')::uuid; result jsonb; v int; doc jsonb; rec public.identity_display_settings%ROWTYPE;
 sz int:=coalesce((p->>'pageSize')::int,25); pg int:=coalesce((p->>'page')::int,1); from_t timestamptz; to_t timestamptz;
BEGIN
 area:=CASE WHEN op IN ('estates','divisions','estate','division','assignments','replace','history') THEN 'organization'
 WHEN op IN ('settings','draft','publish','versions') THEN 'settings' WHEN op='audit' THEN 'audit' WHEN op IN ('staff','staffRead') THEN 'staff' WHEN op IN ('role','roleRead') THEN 'roles' END;
 IF area IS NULL OR pg NOT BETWEEN 1 AND 1000000 OR sz NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
 PERFORM public.identity_require_manager(a,s,area);
 IF op IN ('estates','divisions') THEN RETURN public.organization_read(op,p); END IF;
 IF op IN ('settings','versions') THEN
  WITH versions AS (SELECT id,version,state,language AS "defaultLanguage",timezone AS "timeZone",date_format AS "dateFormat",created_at AS "createdAt" FROM public.identity_display_settings)
  SELECT CASE WHEN op='settings' THEN jsonb_build_object('version',coalesce(max(version),0),
    'published',(SELECT to_jsonb(t) FROM versions t WHERE state='published' ORDER BY version DESC LIMIT 1),
    'draft',(SELECT to_jsonb(t) FROM versions t WHERE state='draft' AND version=(SELECT max(version) FROM versions)))
   ELSE jsonb_build_object('total',count(*),'items',coalesce((SELECT jsonb_agg(t ORDER BY version DESC) FROM (SELECT * FROM versions ORDER BY version DESC LIMIT sz OFFSET (pg-1)*sz) t),'[]')) END INTO result FROM versions;
  RETURN result;
 END IF;
 IF op='audit' THEN
  to_t:=coalesce((p->>'until')::timestamptz,clock_timestamp()); from_t:=coalesce((p->>'since')::timestamptz,to_t-interval '31 days');
  IF from_t>=to_t OR to_t>from_t+interval '31 days' THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
  WITH events AS (
    SELECT id,created_at,actor_id,user_id,event FROM public.management_events
    UNION ALL SELECT id,created_at,actor,target,action FROM public.identity_changes WHERE action <> 'audit_read'
  ), filtered AS (SELECT e.id,e.created_at AS "occurredAt",e.event,x.company_user_id AS "actor",y.company_user_id AS "target"
   FROM events e LEFT JOIN public.users x ON x.id=e.actor_id LEFT JOIN public.users y ON y.id=e.user_id
   WHERE e.created_at>=from_t AND e.created_at<to_t AND (p->>'event' IS NULL OR e.event=p->>'event')
   AND (p->>'actor' IS NULL OR x.company_user_id=p->>'actor') AND (p->>'target' IS NULL OR y.company_user_id=p->>'target')
   AND (p->>'search' IS NULL OR strpos(lower(concat_ws(' ',e.event,x.company_user_id,y.company_user_id)),lower(p->>'search'))>0)),
   slice AS (SELECT * FROM filtered ORDER BY "occurredAt" DESC,id LIMIT sz OFFSET (pg-1)*sz)
  SELECT jsonb_build_object('items',coalesce(jsonb_agg(to_jsonb(slice)-'id' ORDER BY "occurredAt" DESC,id),'[]'),'total',(SELECT count(*) FROM filtered)) INTO result FROM slice;
  INSERT INTO public.identity_changes(actor,target,action) VALUES(a,a,'audit_read');
  RETURN result;
 END IF;
 IF op IN ('assignments','history') THEN RETURN public.assignment_operation(target_id,p,op); END IF;
 IF op='roleRead' THEN
  SELECT jsonb_build_object('role',role,'version',authorization_version) INTO result FROM public.users WHERE id=target_id;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT404'; END IF;
  RETURN result;
 END IF;
 IF op='staffRead' THEN
  SELECT jsonb_build_object('employeeId',i.employee_id,'version',coalesce(i.staff_version,1)) INTO result FROM public.users u LEFT JOIN public.identity_personal i ON i.user_id=u.id WHERE u.id=target_id;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT404'; END IF;
  RETURN result;
 END IF;
 IF nullif(btrim(p->>'reason'),'') IS NULL OR length(p->>'reason')>500 THEN RAISE EXCEPTION USING ERRCODE='PT400'; END IF;
 IF op IN ('estate','division') THEN
  target_id:=public.location_write(op||'s',p);
  result:=public.organization_read(op||'s',jsonb_build_object('id',target_id));
 ELSIF op IN ('draft','publish') THEN
  LOCK TABLE public.identity_display_settings IN SHARE ROW EXCLUSIVE MODE;
  SELECT coalesce(max(version),0) INTO v FROM public.identity_display_settings;
  IF v IS DISTINCT FROM (p->>'version')::int THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
  IF op='draft' THEN doc:=p->'document';
  ELSE
   SELECT jsonb_build_object('defaultLanguage',language,'timeZone',timezone,'dateFormat',date_format) INTO doc FROM public.identity_display_settings WHERE id=(p->>'draftId')::uuid AND state='draft' AND version=v;
   IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
  END IF;
  INSERT INTO public.identity_display_settings(version,state,language,timezone,date_format,actor)
   VALUES(v+1,CASE WHEN op='draft' THEN 'draft' ELSE 'published' END,doc->>'defaultLanguage',doc->>'timeZone',doc->>'dateFormat',a) RETURNING * INTO rec;
  target_id:=rec.id; result:=jsonb_build_object('id',rec.id,'version',rec.version,'state',rec.state);
 ELSIF op='replace' THEN
  IF target_id=a THEN RAISE EXCEPTION USING ERRCODE='PT403'; END IF;
  result:=public.assignment_operation(target_id,p,op);
 ELSIF op='role' THEN
  IF target_id=a OR p->>'role' NOT IN ('SUPERVISOR','DISEASE_EXPERT','REPORTING_USER','FIELD_WORKER') THEN RAISE EXCEPTION USING ERRCODE='PT403'; END IF;
  PERFORM 1 FROM public.users WHERE id=target_id AND role<>'ADMINISTRATOR' AND is_active AND authorization_version=(p->>'version')::int AND role::text<>p->>'role' FOR UPDATE;
  IF NOT FOUND OR EXISTS(SELECT FROM public.organizational_assignments WHERE user_id=target_id AND revoked_at IS NULL)
   OR EXISTS(SELECT FROM public.account_permissions WHERE user_id=target_id AND revoked_at IS NULL)
   OR EXISTS(SELECT FROM public.scoped_grants g JOIN public.organizational_assignments x ON x.id=g.assignment_id WHERE x.user_id=target_id AND g.revoked_at IS NULL)
   THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
  UPDATE public.users SET role=(p->>'role')::public.user_role,updated_at=clock_timestamp() WHERE id=target_id
   RETURNING jsonb_build_object('version',authorization_version,'role',role) INTO result;
  UPDATE public.identity_sessions SET revoked_at=clock_timestamp() WHERE user_id=target_id AND revoked_at IS NULL;
  UPDATE public.identity_personal SET review_escalations=false,weekly_summary=false,preference_version=preference_version+1 WHERE user_id=target_id;
 ELSIF op='staff' THEN
  IF target_id=a THEN RAISE EXCEPTION USING ERRCODE='PT403'; END IF;
  PERFORM 1 FROM public.users WHERE id=target_id AND is_active FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
  INSERT INTO public.identity_personal(user_id) VALUES(target_id) ON CONFLICT DO NOTHING;
  UPDATE public.identity_personal SET employee_id=upper(btrim(p->>'employeeId')),staff_version=staff_version+1 WHERE user_id=target_id AND staff_version=(p->>'version')::int
  RETURNING jsonb_build_object('employeeId',employee_id,'version',staff_version) INTO result;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT409'; END IF;
 ELSE RAISE EXCEPTION USING ERRCODE='PT403'; END IF;
 INSERT INTO public.identity_changes(actor,target,action,reason) VALUES(a,target_id,op,p->>'reason');
 RETURN result;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.admin_operation(uuid,uuid,text,jsonb) FROM PUBLIC;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION public.admin_operation(uuid,uuid,text,jsonb) TO identity_runtime;
