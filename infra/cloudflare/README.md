# Cloudflare preparation (2026-12-15)

V2_LAUNCH_STATUS: FOUNDER_LOCKED. This directory does not provision or deploy
anything. No Stripe requests, DNS writes, paid resources or release actions.
The local qualification workflow has read-only GitHub permissions and no
Cloudflare credentials. The existing GitHub Pages workflow is separate; its
manual publish path is not a Cloudflare launch authorization.

## Architecture

* Serve only the five allowlisted `site/` files via Cloudflare static hosting.
  Build with `node scripts/cloudflare-prepare.mjs`, verify with
  `node scripts/cloudflare-verify.mjs`. The output is
  `dist/cloudflare-site` and its SHA-256 manifest is beside it. Do not upload
  the repository root or the manifest as a public site. No artifact is deployed.
* Prefer Workers Static Assets for a new project; the generated directory is
  also suitable for a separately approved Pages direct upload. Existing GitHub
  Pages is not Cloudflare Pages. Cloudflare's current CLI uses the
  `cloudflare.config.ts` build system; no CLI or bundler is installed here.
  Verify the chosen toolchain and account before the founder provisions hosting.
* Keep the Node commercial verifier and PostgreSQL on a private compatible
  host. The server binds to 127.0.0.1. Run cloudflared on that host using the
  example ingress only after authorization; deny public origin/database ingress.
  A container requires a reviewed private network and an explicit loopback
  arrangement. Cloudflare Tunnel is not a database or authentication service.
* `api.withbesa.com` routes to the private verifier only after launch approval.
  Do not cache API responses; bypass cache for the entire API hostname. Preserve
  application authentication, PostgreSQL replay, source/tenant limits and
  webhook signature verification. Do not put interactive challenges on API or
  webhook routes. Monitor /health and /ready; /ready requires the database.
* The default address resolver ignores forwarded headers unless the socket peer
  is explicitly trusted. Do not set trusted proxies on a public listener.
  For a same-host tunnel, a trusted loopback peer is safe only when local
  processes are trusted and cloudflared's actual X-Forwarded-For behavior has
  been verified. Otherwise limits apply to the connector address and can
  aggregate customers. Test IPv4, IPv6 and injected forwarding chains on staging.
* No separate docs/status host is necessary initially. Use the existing
  documentation and monitored health endpoints. Staging requires separate
  database, identity configuration and sandbox-only credentials; no production
  data or live billing. A private Access policy may protect human staging.

## Domain and edge change proposal (not applied)

After founder authorization, attach the chosen static project to
`withbesa.com`; redirect `www.withbesa.com` to the apex via a scoped
Cloudflare redirect rule preserving path and query. Route only
`api.withbesa.com` through the named tunnel. Do not change NS, MX, SPF, DKIM,
Zoho verification, DMARC or DNSSEC. Do not proxy mail records. Check existing
A/AAAA/CNAME conflicts before creating any route. The template contains no
account identifiers or credentials. No `docs`, `status` or `staging` DNS
records are requested by this package.

Use HTTPS redirects and verified TLS on any network origin; no Flexible TLS.
The static headers start HSTS at 300 seconds, without includeSubDomains or
preload. Increase only after checking all affected hosts. API sends no-store
and a restrictive CSP. Free-plan WAF/rate-limit capabilities and limits differ
by product; confirm available rules in the dashboard. Use an edge rate rule as
defense in depth, never instead of the shared PostgreSQL limiter.

## Database and operations

Use a private PostgreSQL endpoint and a least-privilege application role;
separate migration credentials. Configure verified TLS for network database
connections (trusted CA and hostname verification); never disable verification.
Confirm the Node pg configuration and hosting CA before provisioning. Each
verifier replica currently uses up to 10 pooled connections. Budget total
connections across replicas, migrations and monitoring. Hyperdrive is not
required for this Node origin; adopting it would require transaction and replay
qualification. No D1 substitution. Apply reviewed schema migrations with backup
and restore rehearsal before starting the new version. Stop rollout if /ready
fails. Keep the prior application artifact and schema-compatible rollback
plan; database rollback requires a separate reviewed restore procedure.

## Configuration and launch procedure

Provisioning requires founder decisions and separate authorization. Secret
names only: DATABASE_URL, BESA_OIDC_ISSUER, BESA_OIDC_CLIENT_ID,
BESA_OIDC_CLIENT_SECRET, BESA_OIDC_REDIRECT_URI, BESA_PUBLIC_ORIGIN.
Billing is optional only for supported configurations; account mode permits
no billing settings. When explicitly approved, provision the complete
STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, BESA_BILLING_RETURN_ORIGIN and
server-controlled STRIPE_PRICE_* settings through the secret manager. Meter
webhooks additionally require STRIPE_METER_WEBHOOK_SECRET. Never log values.
No billing is activated here. Three genuine consecutive Managed Payments
qualification runs and separate production approval remain required.
The current Stripe adapter explicitly accepts only test secret keys and
rejects live events. It is not a production billing implementation; do not
replace those guards or provision live credentials as part of this preparation.

1. Review exact commit, mandatory CI, security findings, independent review,
   official-schema limitations, legal documents and the launch lock.
2. Verify Cloudflare account and zone read access; separately approve hosting,
   tunnel, DNS changes, resource costs and production environment permissions.
3. Build from the reviewed clean commit:
   `node scripts/cloudflare-prepare.mjs`, then
   `node scripts/cloudflare-verify.mjs`, then
   `node scripts/cloudflare-launch-plan.mjs --dry-run`.
4. Only the founder may authorize the actual release under the existing
   authorization policy. After account and toolchain qualification, the founder
   can use the documented static-assets command
   `cf deploy dist/cloudflare-site`. This is a real deployment, not a dry run;
   never execute it before the founder's direct launch instruction and all
   mandatory gates. No credentialed workflow is provided. Keep artifacts and
   manifest with the reviewed commit. Confirm the CLI's target account and
   resulting Worker before separately approving custom-domain attachment.
5. After separately approved deployment, check HTTPS, canonical redirect,
   headers, `/health`, `/ready`, unauthenticated rejection, tenant isolation
   and cache bypass. Do not send billable requests as smoke tests.
6. Roll back to the previously reviewed static artifact and verifier image
   using the hosting platform's version rollback. Disable the new tunnel route
   if necessary. Restore database state only under an approved recovery plan.

## Costs and evidence

Cloudflare Workers pricing:
https://developers.cloudflare.com/workers/platform/pricing/ .
Static asset requests are free; Worker invocations have separate quotas.
Paid Workers starts at USD 5/month, including 10M requests and 30M CPU-ms;
overages USD 0.30/M requests and USD 0.02/M CPU-ms. Free Worker limit:
100,000 requests/day and 10 ms CPU per invocation. Tunnel, WAF and plan limits:
https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/
and https://developers.cloudflare.com/waf/rate-limiting-rules/ .
Check current prices and plan availability before purchase.

Illustration, not a measured quote: for 1k / 100k / 1M / 10M / 100M
verifications per month, the selected architecture has no Worker invocation
per verification. Budget separately for Node hosting, PostgreSQL, backups,
logs and bandwidth. At an assumed 2-6 SQL statements per verification, this
is 2k-6k / 200k-600k / 2M-6M / 20M-60M / 200M-600M statements. Measure actual
query count, CPU, payload size and contention before capacity commitments.
An optional Worker on every request at an assumed 7 CPU-ms/request would
cost approximately USD 5 / 5 / 5 / 5.80 / 45.40 monthly on Standard, excluding
other account usage and taxes. The 100M case includes USD 27 requests and
USD 13.40 CPU overage. No Stripe fee is included; use contracted fees and
actual payment volume separately. Database and support costs are unknown.

Static headers and routing are locally checked, not proof of deployed edge
behavior. Cloudflare plan, DNSSEC dashboard status, account authorization,
origin reachability, certificate issuance and production load testing remain
unverified. Do not equate public DNS answers with account authentication.
