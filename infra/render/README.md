# Render Sovereign: founder-locked preparation

V2_LAUNCH_STATUS: FOUNDER_LOCKED. Nothing in this directory authorizes provisioning.
Render Blueprint creation and sync can create paid resources and immediately deploy.
Do not connect either blueprint without separate procurement and deployment approval.
Auto-deploy and preview generation are disabled; this does not prevent initial deployment.

## Provisioning checklist

1. Obtain founder approval for the exact commit, region, providers, budget and initial deployment.
   Render: New > Blueprint, select the reviewed repository and commit/branch; use
   `render.yaml` for production or `infra/render/staging.yaml` as the Blueprint path
   for a separate staging project. Review the proposed resources and prices before applying.
   Do not enable automatic previews or deploys. Frankfurt is immutable after creation.
2. Create separate databases and OIDC clients per environment. Configure an HTTPS OIDC
   issuer supporting discovery, signed ID tokens, PKCE S256 and max_age. Register the
   exact public origin + `/v1/account/callback`. Enter OIDC and database secrets in
   Render's secret environment fields, not source control. No identity provider is provisioned.
3. Keep the Render database public IP allowlist empty. Render internal connections
   do not support verify-full; use the private network only if its trust boundary is
   accepted. For strict certificate verification, qualify a separately approved
   verified-TLS topology; do not disable certificate validation to make it work.
4. As database owner create distinct non-superuser migration and application logins.
   Revoke public schema CREATE. Give migration ownership of the BESA schema objects;
   never give the application role ownership or DDL rights. In a one-off approved
   job using the migration login and `BESA_MIGRATION_APPROVED=1`,
   `BESA_APP_ROLE=<app-role>`, run `node infra/render/migrate.mjs`.
   Set the service DATABASE_URL to the application login, not the owner.
   Confirm grants and migration on staging first. The migration is transactional
   and serialized; review backup and rollback before each schema change.
5. After separately approved deployment, Cloudflare Workers: create a Worker from
   `infra/render/edge-worker.mjs`, set BESA_RENDER_ORIGIN to the Render HTTPS
   onrender.com origin, and set BESA_EDGE_INGRESS_SECRET in both Worker secrets
   and Render secret environment variables. Generate at least 32 random bytes
   encoded base64url. Use different secrets per environment. Set the Worker
   route/custom domain only after separate DNS authorization. Never expose the
   secret in logs. Direct origin requests other than health/readiness must fail.
   This is application-layer authentication, not a network firewall; direct
   traffic can still consume Render resources. Qualify actual edge forwarding,
   spoofed headers, IPv6 and origin rejection before launch.
6. Billing stays disabled in both Blueprints. The adapter defaults to test mode;
   live mode additionally requires `BESA_STRIPE_MODE=live` and
   `BESA_LIVE_BILLING_AUTHORIZED=1` plus matching live credentials. These are
   configuration guards, not founder authorization. Do not set them or enter
   live keys before separate founder approval and hosted qualification. Three
   consecutive authenticated sandbox runs and recovery tests remain required.
7. Check /health and /ready through the edge and direct-origin denial; verify
   login and tenant isolation with synthetic staging identities. In Render metrics
   monitor CPU, RSS, connections, disk, egress and 5xx; alert on saturation and
   projected budget. Keep logs free of credentials and payloads.
8. Enable and verify provider recovery retention. Test point-in-time recovery to a
   new isolated instance and verify application state before switching connections.
   Roll back application via Render's previous reviewed deploy; do not blindly
   roll back database state. Disable edge routing if necessary only with approval.

## Release and incident gates

## Commercial scope

The candidate offers receiver-bound pre-execution verification, tenant trust
enrollment, portable evidence verification and usage accounting. Offline SDK
verification remains open. Experimental regulatory profiles are not certified
authority integrations and are excluded from the hosted commercial offer.
Prices, limits and usage consent must be reviewed by the founder before any
Stripe product is created; configured price IDs are not approval of a price.
No SLA, legal compliance guarantee or customer adoption is asserted.

Support intake should collect a tenant-scoped correlation ID and redacted reason
code only. For a suspected security incident, suspend affected credentials,
preserve the audit trail and escalate to the founder; never request raw payloads
or secret keys. Billing disputes require reconciliation against the durable
outbox and provider records before any adjustment.

Before a founder-approved staging run, record the exact Git SHA, image digest,
database migration version and previous healthy deploy ID. Configure provider
alerts for readiness failures, sustained 5xx, CPU/RSS and DB connection/disk
saturation, and budget notifications. Confirm delivery to the authorized operator
without sending secrets or payloads. Validate OIDC login, tenant isolation,
direct-origin denial, signed webhooks and recovery in staging. Billing remains off
until three authenticated sandbox runs and separate founder authorization.

On incident, stop the billing worker first if delivery is ambiguous; retain the
outbox and reconcile provider state before resuming. Keep authorization fail-closed.
Roll back to the recorded healthy Render deploy, then check `/health`, `/ready`,
edge authentication and tenant isolation. Database migrations are not reversed by
an application rollback: restore to a separate instance, validate it, and obtain
approval before changing the connection. PITR creates a billable instance;
authorize its cost and cleanup separately. Escalate unresolved data loss or
billing discrepancies to the founder. No automatic production rollback is enabled.

## Budget and limits

`budget.json` models $27.50 production and $27.50 staging, $55 fixed total,
leaving $20 for all unpriced items. Prices are estimates from
https://render.com/pricing and https://render.com/docs/outbound-bandwidth .
The worker is not provisioned while billing is disabled. An additional starter
worker is estimated at $7/month if separately approved. A paid
Cloudflare Worker is not assumed; Free request/CPU limits apply to edge traffic.
OIDC, tax, bandwidth overage, extra backup retention, monitoring and Stripe fees
are not priced without a provider contract and workload. The $75 ceiling is
not proven inclusive until these are priced. Production DB HA requires a larger
instance/workspace and is not included. No production capacity or availability
claim is made from local tests. Separate staging doubles fixed resources.

## Evidence and integration

PR #104 is the base. PR #101 diverges substantially; a direct merge produced
conflicts in protocol, SQL, package locks and documentation. No automatic
resolution or merge was performed. Reconcile those contracts in a reviewed
integration before deploying PR #101 regulatory capabilities.
Run `node scripts/render-qualify.mjs`, the edge tests and
`docker build -f infra/render/Dockerfile -t besa-render-local:qualification .`.
The image includes Node, Python and OpenSSL; official schema artifacts and
external authority qualification are not included. Exact-head CI and actual
Render/Cloudflare account qualification remain separate gates.

Sources: https://render.com/docs/blueprint-spec ,
https://render.com/docs/postgresql-creating-connecting ,
https://render.com/docs/postgresql-backups ,
https://developers.cloudflare.com/workers/platform/pricing/ .
