ALTER TABLE "identity_operator_audit" DROP CONSTRAINT "identity_operator_audit_action";--> statement-breakpoint
ALTER TABLE "identity_operator_audit" ADD CONSTRAINT "identity_operator_audit_action" CHECK ("identity_operator_audit"."action" in ('administrator_bootstrapped','administrator_activation_reissued','administrator_activation_revoked','mfa_enrollment_grant_issued','mfa_enrollment_grants_revoked','historical_exception_approved','activation_recovered','administrator_management_granted','capability_granted','capability_revoked'));
--> statement-breakpoint
CREATE FUNCTION public.set_management_capability(target uuid, company text, registered text, expected_version integer, capability text, enable boolean, ticket text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE grant_id uuid; audit_id uuid; next_version integer; revoked integer;
BEGIN
 IF NOT pg_has_role(session_user,'identity_bootstrap','MEMBER')
 OR session_user IN ('identity_runtime','identity_migrator')
 OR EXISTS(SELECT FROM pg_roles WHERE rolname=session_user AND (rolsuper OR rolcreaterole OR rolbypassrls OR rolcreatedb))
 THEN RAISE insufficient_privilege; END IF;
 IF enable IS NULL OR ticket IS NULL OR ticket !~ '^[A-Za-z0-9_-]{4,64}$' OR capability IS NULL OR capability NOT IN
 ('identity.organization.manage','identity.audit.read','identity.settings.manage','identity.staff.manage','identity.roles.manage')
 THEN RAISE invalid_parameter_value; END IF;
 PERFORM 1 FROM public.users WHERE id=target AND company_user_id=company AND email=registered
 AND role='ADMINISTRATOR' AND authorization_version=expected_version AND (NOT enable OR (is_active AND inactive_reason IS NULL)) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Stale or ineligible target'; END IF;
 IF enable THEN
  PERFORM 1 FROM public.user_mfa_totp f JOIN public.account_permissions p ON p.user_id=f.user_id
   WHERE f.user_id=target AND f.version>0 AND length(f.encrypted_secret)>0 AND f.last_step IS NOT NULL
   AND p.permission='identity.users.manage' AND p.revoked_at IS NULL FOR SHARE OF f,p;
  IF NOT FOUND OR EXISTS(SELECT FROM public.account_permissions WHERE user_id=target AND permission=capability AND revoked_at IS NULL)
   THEN RAISE EXCEPTION 'Ineligible grant'; END IF;
  INSERT INTO public.account_permissions(user_id,permission) VALUES(target,capability) RETURNING id INTO grant_id;
 ELSE
  UPDATE public.account_permissions SET revoked_at=clock_timestamp() WHERE user_id=target AND permission=capability AND revoked_at IS NULL RETURNING id INTO grant_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'Grant absent'; END IF;
 END IF;
 SELECT authorization_version INTO next_version FROM public.users WHERE id=target;
 IF next_version IS DISTINCT FROM expected_version+1 THEN RAISE EXCEPTION 'Version mismatch'; END IF;
 UPDATE public.identity_sessions SET revoked_at=clock_timestamp() WHERE user_id=target AND revoked_at IS NULL;
 GET DIAGNOSTICS revoked=ROW_COUNT;
 INSERT INTO public.identity_operator_audit(operator_login,action,target_user_id,evidence)
 VALUES(session_user,CASE WHEN enable THEN 'capability_granted' ELSE 'capability_revoked' END,target,
 json_build_object('permission',capability,'ticket',ticket,'grantId',grant_id,'previousVersion',expected_version,'version',next_version,'sessionsRevoked',revoked)::text)
 RETURNING id INTO audit_id;
 RETURN audit_id;
END $body$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.set_management_capability(uuid,text,text,integer,text,boolean,text) FROM PUBLIC,identity_runtime;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION public.set_management_capability(uuid,text,text,integer,text,boolean,text) TO identity_bootstrap;
