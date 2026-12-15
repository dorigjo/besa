CREATE TABLE IF NOT EXISTS public.besa_commercial_tenants (
  tenant_id text PRIMARY KEY,
  entitlement_status text NOT NULL CHECK (entitlement_status IN ('active', 'past_due', 'canceled', 'indeterminate')),
  monthly_limit bigint NOT NULL CHECK (monthly_limit > 0),
  stripe_customer_id text UNIQUE,
  stripe_meter_event_name text CONSTRAINT besa_commercial_meter_event_name_check
    CHECK (stripe_meter_event_name IS NULL OR stripe_meter_event_name ~ '^[A-Za-z0-9_]{1,100}$'),
  meter_lease_token text,
  meter_lease_until timestamptz,
  last_billing_event_created bigint NOT NULL DEFAULT 0,
  last_billing_event_status text NOT NULL DEFAULT 'indeterminate',
  CONSTRAINT besa_commercial_meter_lease_check
    CHECK ((meter_lease_token IS NULL) = (meter_lease_until IS NULL))
);

ALTER TABLE public.besa_commercial_tenants
  ADD COLUMN IF NOT EXISTS stripe_meter_event_name text,
  ADD COLUMN IF NOT EXISTS meter_lease_token text,
  ADD COLUMN IF NOT EXISTS meter_lease_until timestamptz;

CREATE TABLE IF NOT EXISTS public.besa_stripe_checkout_attempts (
  tenant_id text PRIMARY KEY REFERENCES public.besa_commercial_tenants(tenant_id) ON DELETE CASCADE,
  idempotency_key_hash text NOT NULL CHECK (length(idempotency_key_hash) = 64 AND idempotency_key_hash ~ '^[0-9a-f]{64}$'),
  plan text NOT NULL CHECK (plan IN ('production', 'business', 'infrastructure')),
  price_id text NOT NULL CHECK (price_id ~ '^price_[A-Za-z0-9]+$'),
  success_url text NOT NULL CHECK (success_url LIKE 'https://%'),
  cancel_url text NOT NULL CHECK (cancel_url LIKE 'https://%'),
  provider_idempotency_key text NOT NULL UNIQUE,
  stripe_customer_id text,
  managed_payments_enabled boolean,
  stripe_session_id text UNIQUE,
  attempt_state text NOT NULL DEFAULT 'pending' CHECK (attempt_state IN ('pending', 'expired', 'completed')),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE public.besa_stripe_checkout_attempts
  ADD COLUMN IF NOT EXISTS managed_payments_enabled boolean;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'besa_commercial_meter_event_name_check'
      AND conrelid = 'public.besa_commercial_tenants'::regclass) THEN
    ALTER TABLE public.besa_commercial_tenants
      ADD CONSTRAINT besa_commercial_meter_event_name_check
      CHECK (stripe_meter_event_name IS NULL OR stripe_meter_event_name ~ '^[A-Za-z0-9_]{1,100}$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'besa_commercial_meter_lease_check'
      AND conrelid = 'public.besa_commercial_tenants'::regclass) THEN
    ALTER TABLE public.besa_commercial_tenants
      ADD CONSTRAINT besa_commercial_meter_lease_check
      CHECK ((meter_lease_token IS NULL) = (meter_lease_until IS NULL));
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.besa_verification_usage (
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  usage_month date NOT NULL,
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 128),
  request_digest text NOT NULL CHECK (length(request_digest) = 64 AND request_digest ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL,
  verification_lease_token uuid,
  verification_lease_until timestamptz,
  verification_result jsonb,
  CHECK ((verification_lease_token IS NULL) = (verification_lease_until IS NULL)),
  PRIMARY KEY (tenant_id, idempotency_key)
);

ALTER TABLE public.besa_verification_usage
  ADD COLUMN IF NOT EXISTS verification_lease_token uuid,
  ADD COLUMN IF NOT EXISTS verification_lease_until timestamptz,
  ADD COLUMN IF NOT EXISTS verification_result jsonb;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'besa_verification_lease_check'
      AND conrelid = 'public.besa_verification_usage'::regclass) THEN
    ALTER TABLE public.besa_verification_usage
      ADD CONSTRAINT besa_verification_lease_check
      CHECK ((verification_lease_token IS NULL) = (verification_lease_until IS NULL));
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.besa_verification_usage_monthly (
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  usage_month date NOT NULL,
  used_count bigint NOT NULL CHECK (used_count >= 0),
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, usage_month)
);

CREATE TABLE IF NOT EXISTS public.besa_tenant_api_rate_limits (
  tenant_id text PRIMARY KEY REFERENCES public.besa_commercial_tenants(tenant_id) ON DELETE CASCADE,
  window_start timestamptz NOT NULL,
  request_count integer NOT NULL CHECK (request_count > 0)
);

CREATE TABLE IF NOT EXISTS public.besa_source_api_rate_limits (
  source_hash text PRIMARY KEY CHECK (source_hash ~ '^[0-9a-f]{64}$'),
  window_start timestamptz NOT NULL,
  request_count integer NOT NULL CHECK (request_count > 0)
);
CREATE INDEX IF NOT EXISTS besa_source_api_rate_limits_window_start_idx
  ON public.besa_source_api_rate_limits (window_start);

INSERT INTO public.besa_verification_usage_monthly (tenant_id, usage_month, used_count, updated_at)
SELECT tenant_id, usage_month, count(*)::bigint, max(created_at)
FROM public.besa_verification_usage
GROUP BY tenant_id, usage_month
ON CONFLICT (tenant_id, usage_month) DO NOTHING;

CREATE TABLE IF NOT EXISTS public.besa_stripe_events (
  event_id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  event_type text NOT NULL,
  event_created bigint NOT NULL,
  status_applied text NOT NULL,
  received_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS public.besa_stripe_subscriptions (
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id) ON DELETE CASCADE,
  stripe_subscription_id text NOT NULL UNIQUE CHECK (stripe_subscription_id ~ '^sub_[A-Za-z0-9]+$'),
  stripe_customer_id text NOT NULL CHECK (stripe_customer_id ~ '^cus_[A-Za-z0-9]+$'),
  status text NOT NULL CHECK (status IN ('active', 'past_due', 'canceled', 'indeterminate')),
  last_event_created bigint NOT NULL CHECK (last_event_created >= 0),
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, stripe_subscription_id)
);

CREATE TABLE IF NOT EXISTS public.besa_stripe_meter_outbox (
  event_identifier text PRIMARY KEY CHECK (length(event_identifier) = 64 AND event_identifier ~ '^[a-f0-9]{64}$'),
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  stripe_customer_id text NOT NULL CHECK (stripe_customer_id ~ '^cus_[A-Za-z0-9]+$'),
  event_name text NOT NULL CHECK (event_name ~ '^[A-Za-z0-9_]{1,100}$'),
  occurred_at timestamptz NOT NULL,
  status text NOT NULL CHECK (status IN ('pending', 'leased', 'sent', 'ambiguous', 'rejected')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  first_attempt_at timestamptz,
  next_attempt_at timestamptz NOT NULL,
  lease_token text,
  lease_until timestamptz,
  last_error_code text,
  sent_at timestamptz,
  created_at timestamptz NOT NULL,
  CHECK ((status = 'leased' AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
      OR (status <> 'leased' AND lease_token IS NULL AND lease_until IS NULL))
);

CREATE TABLE IF NOT EXISTS public.besa_stripe_meter_error_reports (
  event_id text PRIMARY KEY CHECK (event_id ~ '^evt_[A-Za-z0-9_]+$'),
  event_type text NOT NULL CHECK (event_type IN ('v1.billing.meter.error_report_triggered', 'v1.billing.meter.no_meter_found')),
  validation_start timestamptz NOT NULL,
  validation_end timestamptz NOT NULL,
  error_count integer NOT NULL CHECK (error_count >= 0),
  error_codes jsonb NOT NULL,
  matched_event_count integer NOT NULL CHECK (matched_event_count >= 0),
  received_at timestamptz NOT NULL,
  CHECK (validation_end >= validation_start)
);

CREATE INDEX IF NOT EXISTS besa_stripe_meter_outbox_pending_idx
  ON public.besa_stripe_meter_outbox (next_attempt_at, created_at)
  WHERE status = 'pending';

ALTER TABLE public.besa_commercial_tenants
  ADD COLUMN IF NOT EXISTS tenant_name text,
  ADD COLUMN IF NOT EXISTS owner_issuer text,
  ADD COLUMN IF NOT EXISTS owner_subject text,
  ADD COLUMN IF NOT EXISTS verification_config jsonb,
  ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT clock_timestamp();

CREATE TABLE IF NOT EXISTS public.besa_account_login_transactions (
  state_hash text PRIMARY KEY CHECK (state_hash ~ '^[a-f0-9]{64}$'),
  nonce text NOT NULL,
  code_verifier text NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS besa_account_login_transactions_expiry_idx
  ON public.besa_account_login_transactions (expires_at);

CREATE TABLE IF NOT EXISTS public.besa_account_sessions (
  session_hash text PRIMARY KEY CHECK (session_hash ~ '^[a-f0-9]{64}$'),
  csrf_hash text NOT NULL CHECK (csrf_hash ~ '^[a-f0-9]{64}$'),
  owner_issuer text NOT NULL,
  owner_subject text NOT NULL,
  auth_time bigint NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS besa_account_sessions_owner_idx
  ON public.besa_account_sessions (owner_issuer, owner_subject, expires_at)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS besa_account_sessions_cleanup_idx
  ON public.besa_account_sessions (expires_at, created_at);

CREATE TABLE IF NOT EXISTS public.besa_tenant_api_keys (
  key_id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  key_hash text NOT NULL UNIQUE CHECK (key_hash ~ '^[a-f0-9]{64}$'),
  created_by_issuer text NOT NULL,
  created_by_subject text NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);

ALTER TABLE public.besa_tenant_api_keys ADD COLUMN IF NOT EXISTS expires_at timestamptz;
UPDATE public.besa_tenant_api_keys
SET expires_at = created_at + interval '90 days'
WHERE expires_at IS NULL;
ALTER TABLE public.besa_tenant_api_keys ALTER COLUMN expires_at SET NOT NULL;

CREATE INDEX IF NOT EXISTS besa_tenant_api_keys_active_idx
  ON public.besa_tenant_api_keys (tenant_id, key_id)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS public.besa_trust_enrollment_challenges (
  challenge_id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  purpose text NOT NULL CHECK (purpose IN ('admission', 'authority', 'delegation', 'execution', 'regulatory')),
  public_key_id text NOT NULL CHECK (public_key_id ~ '^[a-f0-9]{64}$'),
  public_key text NOT NULL,
  challenge text NOT NULL,
  payload_digest text NOT NULL CHECK (payload_digest ~ '^[a-f0-9]{64}$'),
  created_by_issuer text NOT NULL,
  created_by_subject text NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'besa_trust_enrollment_challenges_purpose_check'
      AND conrelid = 'public.besa_trust_enrollment_challenges'::regclass
      AND pg_get_constraintdef(oid) NOT LIKE '%regulatory%') THEN
    ALTER TABLE public.besa_trust_enrollment_challenges
      DROP CONSTRAINT besa_trust_enrollment_challenges_purpose_check;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'besa_trust_enrollment_challenges_purpose_check'
      AND conrelid = 'public.besa_trust_enrollment_challenges'::regclass) THEN
    ALTER TABLE public.besa_trust_enrollment_challenges
      ADD CONSTRAINT besa_trust_enrollment_challenges_purpose_check
      CHECK (purpose IN ('admission', 'authority', 'delegation', 'execution', 'regulatory'));
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS besa_trust_enrollment_challenges_expiry_idx
  ON public.besa_trust_enrollment_challenges (tenant_id, expires_at);

CREATE TABLE IF NOT EXISTS public.besa_tenant_control_audit (
  event_id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  actor_issuer text NOT NULL,
  actor_subject text NOT NULL,
  event_type text NOT NULL CONSTRAINT besa_tenant_control_audit_event_type_check CHECK (event_type IN
    ('tenant.created', 'api_key.created', 'api_key.revoked', 'api_key.rotated', 'trust_anchor.enrollment_challenge_created',
      'trust_anchor.enrolled', 'trust_anchor.issuer_rotated', 'trust_anchor.revoked')),
  object_id text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  occurred_at timestamptz NOT NULL
);

DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'public.besa_tenant_control_audit'::regclass
      AND conname = 'besa_tenant_control_audit_event_type_check'
      AND pg_get_constraintdef(oid) LIKE '%api_key.rotated%'
      AND pg_get_constraintdef(oid) LIKE '%trust_anchor.enrollment_challenge_created%'
      AND pg_get_constraintdef(oid) LIKE '%trust_anchor.issuer_rotated%'
  ) THEN
    ALTER TABLE public.besa_tenant_control_audit
      DROP CONSTRAINT IF EXISTS besa_tenant_control_audit_event_type_check;
    ALTER TABLE public.besa_tenant_control_audit
      ADD CONSTRAINT besa_tenant_control_audit_event_type_check CHECK (event_type IN
        ('tenant.created', 'api_key.created', 'api_key.revoked', 'api_key.rotated', 'trust_anchor.enrollment_challenge_created',
          'trust_anchor.enrolled', 'trust_anchor.issuer_rotated', 'trust_anchor.revoked'));
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS besa_tenant_control_audit_tenant_idx
  ON public.besa_tenant_control_audit (tenant_id, occurred_at DESC, event_id);

CREATE OR REPLACE FUNCTION public.besa_reject_control_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'BESA tenant control audit is append-only';
END;
$$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'besa_tenant_control_audit_no_update_delete'
      AND tgrelid = 'public.besa_tenant_control_audit'::regclass) THEN
    CREATE TRIGGER besa_tenant_control_audit_no_update_delete
      BEFORE UPDATE OR DELETE ON public.besa_tenant_control_audit
      FOR EACH ROW EXECUTE FUNCTION public.besa_reject_control_audit_mutation();
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'besa_tenant_control_audit_no_truncate'
      AND tgrelid = 'public.besa_tenant_control_audit'::regclass) THEN
    CREATE TRIGGER besa_tenant_control_audit_no_truncate
      BEFORE TRUNCATE ON public.besa_tenant_control_audit
      FOR EACH STATEMENT EXECUTE FUNCTION public.besa_reject_control_audit_mutation();
  END IF;
END $$;
