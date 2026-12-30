CREATE OR REPLACE FUNCTION public.admin_operation(a uuid,s uuid,op text,p jsonb) RETURNS jsonb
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
  WITH capabilities AS (
    SELECT id,created_at,target_user_id,action,
      CASE WHEN pg_input_is_valid(evidence,'jsonb') THEN evidence::jsonb END AS data
    FROM public.identity_operator_audit
    WHERE action IN ('capability_granted','capability_revoked') AND created_at>=from_t AND created_at<to_t
  ), events AS (
    SELECT id,created_at,actor_id,user_id,event,'management'::text AS source,
      NULL::text AS permission,NULL::text AS ticket,NULL::text AS reason FROM public.management_events
    UNION ALL SELECT id,created_at,actor,target,action,'identity',NULL,NULL,
      CASE WHEN reason ~* '^(staff update|role transfer|scope update|assignment change|settings update|estate update|division update)$' THEN reason END
      FROM public.identity_changes WHERE action <> 'audit_read'
    UNION ALL SELECT id,created_at,NULL::uuid,target_user_id,action,'operator',data->>'permission',
      CASE WHEN jsonb_typeof(data->'ticket')='string' AND data->>'ticket' ~ '^[A-Za-z0-9_-]{4,64}$'
        THEN data->>'ticket' END,NULL::text
      FROM capabilities WHERE data->>'permission' IN
        ('identity.organization.manage','identity.audit.read','identity.settings.manage','identity.staff.manage','identity.roles.manage')
  ), filtered AS (SELECT e.id,e.created_at AS "occurredAt",e.event,x.company_user_id AS "actor",y.company_user_id AS "target",
    e.source,CASE WHEN e.source='operator' THEN 'operator' WHEN x.id IS NULL THEN 'unknown' ELSE 'account' END AS "actorType",
    e.permission,e.ticket,e.reason
   FROM events e LEFT JOIN public.users x ON x.id=e.actor_id LEFT JOIN public.users y ON y.id=e.user_id
   WHERE e.created_at>=from_t AND e.created_at<to_t AND (p->>'event' IS NULL OR e.event=p->>'event')
   AND (p->>'actor' IS NULL OR x.company_user_id=p->>'actor') AND (p->>'target' IS NULL OR y.company_user_id=p->>'target')
   AND (p->>'search' IS NULL OR strpos(lower(concat_ws(' ',e.event,x.company_user_id,y.company_user_id,e.source,e.permission,e.ticket,e.reason)),lower(p->>'search'))>0)),
   slice AS (SELECT * FROM filtered ORDER BY "occurredAt" DESC,source,id LIMIT sz OFFSET (pg-1)*sz)
  SELECT jsonb_build_object('items',coalesce(jsonb_agg(to_jsonb(slice)-'id' ORDER BY "occurredAt" DESC,source,id),'[]'),'total',(SELECT count(*) FROM filtered)) INTO result FROM slice;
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
