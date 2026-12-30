CREATE TABLE "security_alert_receipts" (
	"event_id" uuid PRIMARY KEY NOT NULL,
	"read_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "security_alert_receipts" ADD CONSTRAINT "security_alert_receipts_event_id_security_events_id_fk" FOREIGN KEY ("event_id") REFERENCES "public"."security_events"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
REVOKE ALL ON public.security_alert_receipts FROM PUBLIC, identity_runtime;
--> statement-breakpoint
CREATE FUNCTION public.identity_inbox(a uuid,s uuid,op text,p jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE result jsonb; subject uuid:=(p->>'id')::uuid;
 pg int:=coalesce((p->>'page')::int,1); sz int:=coalesce((p->>'pageSize')::int,20);
BEGIN
 IF op='assignedPermissions' THEN
  PERFORM public.identity_require_manager(a,s,'roles');
  PERFORM 1 FROM public.users WHERE id=subject FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT404'; END IF;
  WITH assigned AS (
   SELECT g.permission,NULL::text AS estate,NULL::text AS division,
    u.is_active AND u.role='ADMINISTRATOR' AND EXISTS(SELECT 1 FROM public.account_permissions b
     WHERE b.user_id=u.id AND b.permission='identity.users.manage' AND b.revoked_at IS NULL) AS effective
   FROM public.account_permissions g JOIN public.users u ON u.id=g.user_id
   WHERE u.id=subject AND g.revoked_at IS NULL AND g.permission IN
    ('identity.users.manage','identity.organization.manage','identity.audit.read','identity.settings.manage','identity.staff.manage','identity.roles.manage')
   UNION ALL
   SELECT g.permission,e.code,d.code,u.is_active AND u.role='SUPERVISOR' AND e.status='active' AND d.status='active'
    AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp())
   FROM public.scoped_grants g JOIN public.organizational_assignments x ON x.id=g.assignment_id
   JOIN public.users u ON u.id=x.user_id JOIN public.estates e ON e.id=x.estate_id
   JOIN public.divisions d ON d.id=x.division_id AND d.estate_id=e.id
   WHERE u.id=subject AND x.revoked_at IS NULL AND g.revoked_at IS NULL AND g.permission IN ('review.queue.read_scoped','review.details.read')
  )
  SELECT coalesce(jsonb_agg(jsonb_build_object('permission',permission,'estateCode',estate,'divisionCode',division,
    'effective',effective) ORDER BY permission,estate,division),'[]') INTO result FROM assigned;
  RETURN result;
 END IF;
 PERFORM public.identity_subject(a,s);
 IF op='markRead' THEN
  PERFORM 1 FROM public.security_events WHERE id=subject AND user_id=a;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='PT404'; END IF;
  INSERT INTO public.security_alert_receipts(event_id) VALUES(subject) ON CONFLICT(event_id) DO NOTHING;
  RETURN jsonb_build_object('id',subject,'read',true);
 END IF;
 IF op IS DISTINCT FROM 'alerts' OR pg NOT BETWEEN 1 AND 1000000 OR sz NOT BETWEEN 1 AND 50 THEN
  RAISE EXCEPTION USING ERRCODE='PT400';
 END IF;
 WITH owned AS (
  SELECT e.id,e.created_at,e.event,r.event_id IS NOT NULL AS seen FROM public.security_events e
  LEFT JOIN public.security_alert_receipts r ON r.event_id=e.id WHERE e.user_id=a
 ), filtered AS (SELECT * FROM owned WHERE NOT seen OR coalesce(p->>'unread','false')='false'),
 slice AS (SELECT * FROM filtered ORDER BY created_at DESC,id LIMIT sz OFFSET (pg-1)*sz)
 SELECT jsonb_build_object('page',pg,'pageSize',sz,'total',(SELECT count(*) FROM filtered),
  'unreadCount',(SELECT count(*) FROM owned WHERE NOT seen),
  'items',coalesce(jsonb_agg(jsonb_build_object('id',id,'event',event,'occurredAt',created_at,'read',seen)
   ORDER BY created_at DESC,id),'[]')) INTO result FROM slice;
 RETURN result;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.identity_inbox(uuid,uuid,text,jsonb) FROM PUBLIC;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION public.identity_inbox(uuid,uuid,text,jsonb) TO identity_runtime;
