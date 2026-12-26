ALTER TABLE "management_events" DROP CONSTRAINT "management_action";--> statement-breakpoint
ALTER TABLE "identity_operator_audit" DROP CONSTRAINT "identity_operator_audit_action";--> statement-breakpoint
ALTER TABLE "management_events" ALTER COLUMN "actor_id" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "management_events" ADD COLUMN "operator_audit_id" uuid;--> statement-breakpoint
ALTER TABLE "identity_operator_audit" ADD COLUMN "evidence" text;--> statement-breakpoint
ALTER TABLE "management_events" ADD CONSTRAINT "management_events_operator_audit_id_identity_operator_audit_id_fk" FOREIGN KEY ("operator_audit_id") REFERENCES "public"."identity_operator_audit"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "management_events" ADD CONSTRAINT "management_actor" CHECK (("management_events"."event" = 'activation_recovered') = ("management_events"."actor_id" is null) and ("management_events"."actor_id" is null) = ("management_events"."operator_audit_id" is not null));--> statement-breakpoint
ALTER TABLE "management_events" ADD CONSTRAINT "management_action" CHECK ("management_events"."event" in ('create','suspended','deactivated','active','revoke','review_grants','activation_delivery_failed','activation_recovered'));--> statement-breakpoint
ALTER TABLE "identity_operator_audit" ADD CONSTRAINT "identity_operator_audit_action" CHECK ("identity_operator_audit"."action" in ('administrator_bootstrapped','administrator_activation_reissued','administrator_activation_revoked','mfa_enrollment_grant_issued','mfa_enrollment_grants_revoked','historical_exception_approved','activation_recovered'));
--> statement-breakpoint
CREATE FUNCTION public.guard_recovery_audit() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
  IF NEW.event='activation_recovered' AND current_user <> 'identity_migrator' THEN
    RAISE insufficient_privilege;
  END IF;
  RETURN NEW;
END $$;
--> statement-breakpoint
CREATE TRIGGER guard_recovery_audit BEFORE INSERT ON public.management_events
FOR EACH ROW EXECUTE FUNCTION public.guard_recovery_audit();
--> statement-breakpoint
CREATE FUNCTION public.recover_failed_activation(target uuid, company text, registered text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  account public.users%ROWTYPE;
  failure public.management_events%ROWTYPE;
  audit_id uuid;
BEGIN
  IF NOT pg_has_role(session_user,'identity_bootstrap','MEMBER')
    OR session_user IN ('identity_runtime','identity_migrator')
    OR EXISTS (SELECT FROM pg_roles WHERE rolname=session_user AND (rolsuper OR rolcreaterole OR rolbypassrls))
  THEN RAISE insufficient_privilege; END IF;

  SELECT * INTO account FROM public.users WHERE id=target FOR UPDATE;
  IF account.id IS NULL OR account.company_user_id IS DISTINCT FROM company
    OR account.role <> 'ADMINISTRATOR' OR account.is_active
    OR account.inactive_reason IS DISTINCT FROM 'deactivated'
    OR account.authorization_version <> 2 OR account.email IS NULL
    OR account.email IS DISTINCT FROM lower(trim(registered)) OR account.email=''
    OR EXISTS (SELECT FROM public.security_events WHERE user_id=target)
    OR EXISTS (SELECT FROM public.identity_sessions WHERE user_id=target)
    OR EXISTS (SELECT FROM public.user_mfa_totp WHERE user_id=target)
    OR EXISTS (SELECT FROM public.mfa_audit_events WHERE user_id=target)
    OR EXISTS (SELECT FROM public.mfa_attempts WHERE user_id=target)
    OR EXISTS (SELECT FROM public.mfa_enrollment_grants WHERE user_id=target)
    OR EXISTS (SELECT FROM public.mfa_recovery_codes WHERE user_id=target)
    OR EXISTS (SELECT FROM public.identity_operator_audit WHERE target_user_id=target AND action <> 'historical_exception_approved')
    OR (SELECT count(*) FROM public.management_events WHERE user_id=target) <> 2
    OR (SELECT count(*) FROM public.password_proofs WHERE user_id=target) <> 1
  THEN RAISE EXCEPTION 'Ineligible activation history'; END IF;

  SELECT f.* INTO failure FROM public.management_events f
    JOIN public.management_events c ON c.user_id=f.user_id AND c.actor_id=f.actor_id
    JOIN public.password_proofs p ON p.user_id=f.user_id
    JOIN public.users u ON u.id=f.user_id
    WHERE f.user_id=target AND c.event='create' AND c.created_at=u.created_at
      AND f.created_at>=c.created_at AND f.created_at<=u.updated_at
      AND p.purpose='activation' AND p.version=1 AND p.attempts=0
      AND p.created_at=c.created_at AND p.consumed_at BETWEEN f.created_at AND u.updated_at
      AND p.xmin=f.xmin AND u.xmin=f.xmin
      AND (f.event='activation_delivery_failed' OR
        (f.event='deactivated' AND EXISTS (
          SELECT FROM public.identity_operator_audit a
          WHERE a.id=f.id AND a.target_user_id=target AND a.action='historical_exception_approved'
            AND a.evidence IS NOT NULL AND a.created_at BETWEEN clock_timestamp()-interval '15 minutes' AND clock_timestamp()
        ))) FOR UPDATE OF p;
  IF NOT FOUND THEN RAISE EXCEPTION 'Missing delivery failure evidence'; END IF;

  -- The only prior proof must already be invalidated by the cancellation.
  UPDATE public.users SET inactive_reason='pending', authorization_version=authorization_version+1,
    updated_at=clock_timestamp() WHERE id=target;
  INSERT INTO public.identity_operator_audit(operator_login,action,target_user_id,evidence)
    VALUES(session_user,'activation_recovered',target,
      format('source=%s event=%s deactivated -> pending version 2 -> 3',failure.event,failure.id))
    RETURNING id INTO audit_id;
  INSERT INTO public.management_events(user_id,event,operator_audit_id)
    VALUES(target,'activation_recovered',audit_id);
  RETURN audit_id;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.recover_failed_activation(uuid,text,text) FROM PUBLIC,identity_runtime;
GRANT EXECUTE ON FUNCTION public.recover_failed_activation(uuid,text,text) TO identity_bootstrap;
