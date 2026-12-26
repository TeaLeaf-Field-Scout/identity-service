ALTER TABLE public.management_events
 DROP CONSTRAINT management_actor, DROP CONSTRAINT management_action,
 ADD CONSTRAINT management_actor CHECK (
   (event in ('activation_recovered','administrator_management_granted')) = (actor_id is null)
   AND (actor_id is null) = (operator_audit_id is not null)),
 ADD CONSTRAINT management_action CHECK (event IN ('create','suspended','deactivated','active','revoke','review_grants','activation_delivery_failed','activation_recovered','administrator_management_granted','administrator_management_provisioned'));
--> statement-breakpoint
ALTER TABLE public.identity_operator_audit
 DROP CONSTRAINT identity_operator_audit_action,
 ADD CONSTRAINT identity_operator_audit_action CHECK (action IN ('administrator_bootstrapped','administrator_activation_reissued','administrator_activation_revoked','mfa_enrollment_grant_issued','mfa_enrollment_grants_revoked','historical_exception_approved','activation_recovered','administrator_management_granted'));
--> statement-breakpoint
CREATE OR REPLACE FUNCTION public.guard_recovery_audit() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
  IF NEW.event IN ('activation_recovered','administrator_management_granted','administrator_management_provisioned') AND current_user <> 'identity_migrator' THEN
    RAISE insufficient_privilege;
  END IF;
  RETURN NEW;
END $$;
--> statement-breakpoint
CREATE FUNCTION public.grant_administrator_management(target uuid, company text, registered text, expected_version integer)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
  account public.users%ROWTYPE;
  audit_id uuid;
  grant_id uuid;
  advanced integer;
  revoked integer;
BEGIN
  IF NOT pg_has_role(session_user,'identity_bootstrap','MEMBER')
     OR session_user IN ('identity_runtime','identity_migrator')
     OR EXISTS (SELECT FROM pg_roles WHERE rolname=session_user AND (rolsuper OR rolcreaterole OR rolbypassrls OR rolcreatedb))
  THEN RAISE insufficient_privilege; END IF;

  SELECT * INTO account FROM public.users WHERE id=target FOR UPDATE;
  IF NOT FOUND OR account.company_user_id IS DISTINCT FROM company
     OR registered IS NULL OR account.email IS DISTINCT FROM registered
     OR account.role <> 'ADMINISTRATOR' OR NOT account.is_active OR account.inactive_reason IS NOT NULL
     OR account.authorization_version IS DISTINCT FROM expected_version
     OR EXISTS (SELECT FROM public.account_permissions WHERE user_id=target AND permission='identity.users.manage' AND revoked_at IS NULL)
  THEN RAISE EXCEPTION 'Ineligible or stale target'; END IF;

  PERFORM 1 FROM public.user_mfa_totp WHERE user_id=target AND version>0
    AND length(encrypted_secret)>0 AND last_step IS NOT NULL FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Enrolled factor required'; END IF;

  -- The existing permission trigger advances the version and emits the change.
  INSERT INTO public.account_permissions(user_id,permission)
    VALUES(target,'identity.users.manage') RETURNING id INTO grant_id;
  SELECT authorization_version INTO advanced FROM public.users WHERE id=target;
  IF advanced IS DISTINCT FROM expected_version+1 THEN RAISE EXCEPTION 'Version mismatch'; END IF;
  UPDATE public.identity_sessions SET revoked_at=now() WHERE user_id=target AND revoked_at IS NULL;
  GET DIAGNOSTICS revoked = ROW_COUNT;
  INSERT INTO public.identity_operator_audit(operator_login,action,target_user_id,evidence)
    VALUES(session_user,'administrator_management_granted',target,
      json_build_object('permission','identity.users.manage','grantId',grant_id,
        'previousVersion',expected_version,'version',advanced,'sessionsRevoked',revoked)::text)
    RETURNING id INTO audit_id;
  INSERT INTO public.management_events(user_id,event,operator_audit_id)
    VALUES(target,'administrator_management_granted',audit_id);
  RETURN audit_id;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.grant_administrator_management(uuid,text,text,integer) FROM PUBLIC,identity_runtime;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION public.grant_administrator_management(uuid,text,text,integer) TO identity_bootstrap;
--> statement-breakpoint
-- The target is always the result of this INSERT, never a caller-provided user ID.
CREATE FUNCTION public.create_managing_administrator(
  actor uuid, authenticated_session uuid, company text, display_name text,
  registered text, placeholder text
) RETURNS TABLE(id uuid, version integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
  target uuid;
BEGIN
  IF session_user <> 'identity_runtime' THEN RAISE insufficient_privilege; END IF;
  PERFORM 1 FROM public.users u
    JOIN public.identity_sessions s ON s.user_id=u.id AND s.role=u.role
    JOIN public.user_mfa_totp f ON f.user_id=u.id
    JOIN public.mfa_audit_events proof ON proof.id=s.id AND proof.user_id=u.id
    JOIN public.account_permissions p ON p.user_id=u.id
  WHERE u.id=actor AND u.role='ADMINISTRATOR' AND u.is_active
    AND s.id=authenticated_session AND s.authorization_version=u.authorization_version
    AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
    AND f.version>0 AND length(f.encrypted_secret)>0 AND f.last_step IS NOT NULL
    AND proof.event IN ('verified','enrolled') AND proof.occurred_at<=s.created_at
    AND p.permission='identity.users.manage' AND p.revoked_at IS NULL
  FOR SHARE OF u,s,f,p;
  IF NOT FOUND THEN RAISE insufficient_privilege; END IF;

  IF company !~ '^USR-[0-9]{3,}$' OR registered IS NULL OR btrim(registered)=''
     OR btrim(display_name)='' OR placeholder NOT LIKE '$argon2id$%'
  THEN RAISE EXCEPTION 'Invalid pending Administrator'; END IF;
  INSERT INTO public.users(company_user_id,full_name,email,role,password_hash,is_active,inactive_reason)
    VALUES(company,display_name,registered,'ADMINISTRATOR',placeholder,false,'pending')
    ON CONFLICT (company_user_id) DO NOTHING RETURNING users.id INTO target;
  IF NOT FOUND THEN RETURN; END IF;
  IF target=actor THEN RAISE insufficient_privilege; END IF;
  INSERT INTO public.account_permissions(user_id,permission) VALUES(target,'identity.users.manage');
  INSERT INTO public.management_events(user_id,actor_id,event)
    VALUES(target,actor,'administrator_management_provisioned');
  -- Use the post-trigger version for the activation proof in the same outer transaction.
  RETURN QUERY SELECT u.id,u.authorization_version FROM public.users u WHERE u.id=target;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.create_managing_administrator(uuid,uuid,text,text,text,text) FROM PUBLIC,identity_bootstrap;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION public.create_managing_administrator(uuid,uuid,text,text,text,text) TO identity_runtime;
