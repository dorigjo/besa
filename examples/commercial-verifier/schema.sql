CREATE TABLE IF NOT EXISTS public.besa_commercial_tenants (
  tenant_id text PRIMARY KEY,
  entitlement_status text NOT NULL CHECK (entitlement_status IN ('active', 'past_due', 'canceled', 'indeterminate')),
  monthly_limit bigint NOT NULL CHECK (monthly_limit > 0),
  stripe_customer_id text UNIQUE,
  stripe_usage_consent_at timestamptz,
  stripe_usage_terms jsonb,
  stripe_usage_consent_digest text,
  stripe_entitlement_price_id text,
  stripe_entitlement_expires_at timestamptz,
  stripe_meter_event_name text CONSTRAINT besa_commercial_meter_event_name_check
    CHECK (stripe_meter_event_name IS NULL OR stripe_meter_event_name ~ '^[A-Za-z0-9_]{1,100}$'),
  meter_lease_token text,
  meter_lease_until timestamptz,
  last_billing_event_created bigint NOT NULL DEFAULT 0,
  last_billing_event_status text NOT NULL DEFAULT 'indeterminate',
  CONSTRAINT besa_commercial_meter_lease_check
    CHECK ((meter_lease_token IS NULL) = (meter_lease_until IS NULL))
);

CREATE TABLE IF NOT EXISTS public.besa_stripe_checkout_attempts (
  tenant_id text PRIMARY KEY REFERENCES public.besa_commercial_tenants(tenant_id) ON DELETE CASCADE,
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  provider_key text NOT NULL UNIQUE,
  price_id text NOT NULL CHECK (price_id ~ '^price_[A-Za-z0-9]+$'),
  success_url text NOT NULL,
  cancel_url text NOT NULL,
  customer_id text,
  session_id text UNIQUE,
  subscription_id text,
  state text NOT NULL CHECK (state IN ('pending', 'completed', 'expired', 'canceled')),
  expires_at timestamptz NOT NULL
);

ALTER TABLE public.besa_stripe_checkout_attempts ADD COLUMN IF NOT EXISTS subscription_id text;
CREATE TABLE IF NOT EXISTS public.besa_stripe_plan_changes (
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id) ON DELETE CASCADE,
  request_key text NOT NULL CHECK (length(request_key) BETWEEN 16 AND 128),
  provider_key text NOT NULL UNIQUE,
  subscription_id text NOT NULL,
  item_id text NOT NULL,
  from_price text NOT NULL,
  to_price text NOT NULL,
  offer_digest text NOT NULL CHECK (offer_digest ~ '^[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('pending','applied')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, request_key)
);
CREATE UNIQUE INDEX IF NOT EXISTS besa_stripe_one_pending_plan_change
  ON public.besa_stripe_plan_changes(tenant_id) WHERE state='pending';
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'besa_checkout_subscription_unique'
      AND conrelid = 'public.besa_stripe_checkout_attempts'::regclass) THEN
    ALTER TABLE public.besa_stripe_checkout_attempts ADD CONSTRAINT besa_checkout_subscription_unique UNIQUE (subscription_id);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'besa_checkout_state_v2_check'
      AND conrelid = 'public.besa_stripe_checkout_attempts'::regclass) THEN
    ALTER TABLE public.besa_stripe_checkout_attempts DROP CONSTRAINT IF EXISTS besa_stripe_checkout_attempts_state_check;
    ALTER TABLE public.besa_stripe_checkout_attempts ADD CONSTRAINT besa_checkout_state_v2_check
      CHECK (state IN ('pending', 'completed', 'expired', 'canceled'));
  END IF;
END $$;

ALTER TABLE public.besa_commercial_tenants
  ADD COLUMN IF NOT EXISTS stripe_meter_event_name text,
  ADD COLUMN IF NOT EXISTS stripe_entitlement_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS stripe_usage_consent_at timestamptz,
  ADD COLUMN IF NOT EXISTS stripe_usage_terms jsonb,
  ADD COLUMN IF NOT EXISTS stripe_usage_consent_digest text,
  ADD COLUMN IF NOT EXISTS stripe_entitlement_price_id text,
  ADD COLUMN IF NOT EXISTS meter_lease_token text,
  ADD COLUMN IF NOT EXISTS meter_lease_until timestamptz;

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
  PRIMARY KEY (tenant_id, idempotency_key)
);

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
CREATE INDEX IF NOT EXISTS besa_source_api_rate_window_idx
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

CREATE INDEX IF NOT EXISTS besa_stripe_meter_invoice_window_idx
  ON public.besa_stripe_meter_outbox (tenant_id, stripe_customer_id, event_name, occurred_at);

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
  revoked_at timestamptz,
  expires_at timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '90 days')
);

ALTER TABLE public.besa_tenant_api_keys ADD COLUMN IF NOT EXISTS expires_at timestamptz;
UPDATE public.besa_tenant_api_keys SET expires_at = created_at + interval '90 days' WHERE expires_at IS NULL;
ALTER TABLE public.besa_tenant_api_keys ALTER COLUMN expires_at SET DEFAULT (clock_timestamp() + interval '90 days'),
  ALTER COLUMN expires_at SET NOT NULL;

CREATE INDEX IF NOT EXISTS besa_tenant_api_keys_active_idx
  ON public.besa_tenant_api_keys (tenant_id, key_id)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS public.besa_trust_enrollment_challenges (
  challenge_id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  purpose text NOT NULL CHECK (purpose IN ('admission', 'authority', 'delegation', 'execution')),
  public_key_id text NOT NULL CHECK (public_key_id ~ '^[a-f0-9]{64}$'),
  public_key text NOT NULL,
  challenge text NOT NULL,
  payload_digest text NOT NULL CHECK (payload_digest ~ '^[a-f0-9]{64}$'),
  created_by_issuer text NOT NULL,
  created_by_subject text NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS besa_trust_enrollment_challenges_expiry_idx
  ON public.besa_trust_enrollment_challenges (tenant_id, expires_at);

CREATE TABLE IF NOT EXISTS public.besa_tenant_control_audit (
  event_id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
  actor_issuer text NOT NULL,
  actor_subject text NOT NULL,
  event_type text NOT NULL CHECK (event_type IN
    ('tenant.created', 'api_key.created', 'api_key.revoked', 'trust_anchor.enrolled', 'trust_anchor.revoked', 'usage_consent.granted', 'usage_consent.revoked')),
  object_id text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  occurred_at timestamptz NOT NULL
);

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='besa_control_audit_plan_check'
      AND conrelid='public.besa_tenant_control_audit'::regclass) THEN
    ALTER TABLE public.besa_tenant_control_audit DROP CONSTRAINT IF EXISTS besa_tenant_control_audit_event_type_check;
    ALTER TABLE public.besa_tenant_control_audit DROP CONSTRAINT IF EXISTS besa_control_audit_consent_check;
    ALTER TABLE public.besa_tenant_control_audit ADD CONSTRAINT besa_control_audit_plan_check CHECK (event_type IN
      ('tenant.created','api_key.created','api_key.revoked','trust_anchor.enrolled','trust_anchor.revoked',
       'trust_anchor.enrollment_challenge_created','trust_anchor.issuer_rotated','api_key.rotated',
       'usage_consent.granted','usage_consent.revoked','billing.plan_change_requested'));
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname IN ('besa_control_audit_consent_check','besa_control_audit_plan_check')
      AND conrelid='public.besa_tenant_control_audit'::regclass) THEN
    ALTER TABLE public.besa_tenant_control_audit DROP CONSTRAINT IF EXISTS besa_tenant_control_audit_event_type_check;
    ALTER TABLE public.besa_tenant_control_audit ADD CONSTRAINT besa_control_audit_consent_check CHECK (event_type IN
      ('tenant.created','api_key.created','api_key.revoked','trust_anchor.enrolled','trust_anchor.revoked',
       'trust_anchor.enrollment_challenge_created','trust_anchor.issuer_rotated','api_key.rotated',
       'usage_consent.granted','usage_consent.revoked'));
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
