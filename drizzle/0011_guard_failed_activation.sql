-- Keep ordinary status changes from bypassing restricted activation recovery.
CREATE FUNCTION public.guard_failed_activation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF EXISTS (
    SELECT FROM public.management_events failed
    WHERE failed.user_id = OLD.id AND failed.event = 'activation_delivery_failed'
      AND NOT EXISTS (
        SELECT FROM public.management_events recovered
        WHERE recovered.user_id = OLD.id AND recovered.event = 'activation_recovered'
          AND recovered.created_at > failed.created_at
      )
  ) THEN
    RAISE check_violation USING CONSTRAINT = 'unresolved_activation_failure',
      MESSAGE = 'Activation recovery required';
  END IF;
  RETURN NEW;
END $$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION public.guard_failed_activation() FROM PUBLIC, identity_runtime, identity_bootstrap;
--> statement-breakpoint
CREATE TRIGGER guard_failed_activation BEFORE UPDATE OF is_active ON public.users
FOR EACH ROW WHEN (NEW.is_active AND NOT OLD.is_active)
EXECUTE FUNCTION public.guard_failed_activation();
