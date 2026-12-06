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

CREATE INDEX IF NOT EXISTS besa_stripe_meter_outbox_pending_idx
  ON public.besa_stripe_meter_outbox (next_attempt_at, created_at)
  WHERE status = 'pending';
