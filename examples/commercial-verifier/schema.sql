CREATE TABLE IF NOT EXISTS public.besa_commercial_tenants (
  tenant_id text PRIMARY KEY,
  entitlement_status text NOT NULL CHECK (entitlement_status IN ('active', 'past_due', 'canceled', 'indeterminate')),
  monthly_limit bigint NOT NULL CHECK (monthly_limit > 0),
  stripe_customer_id text UNIQUE,
  last_billing_event_created bigint NOT NULL DEFAULT 0,
  last_billing_event_status text NOT NULL DEFAULT 'indeterminate'
);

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
