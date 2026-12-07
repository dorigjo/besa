# Reddit Comment Reply Drafts

Status: UNPUBLISHED / INTERNAL DRAFT. On 2026-12-07, the rendered public thread
was reviewed. It exposed six comment entries: five substantive BESA-related
comments and one unrelated benchmarking comment. A prior unauthenticated JSON
snapshot reported a different aggregate count; that count is historical and
does not establish which comments are currently visible. Recheck the live
thread and subreddit rules in the account owner's signed-in UI before posting.

## Publication Access Status

The current environment has a generic in-app browser but no Reddit-specific
connector or MCP integration, and no logged-in Reddit browser session. The
plugin catalog returned no Reddit connector; it listed a general browser
automation integration, but that integration is not connected and is not a
Reddit-authorized publishing method. No Reddit OAuth app, approved API access,
or publishing credentials are configured. No reply has been published.

Correction for this review: the web tool opened Reddit's public `.json` URL
once while checking thread visibility. This was unauthenticated and was not an
approved Reddit API access path. Reddit's current policy requires explicit
approval for API access; no such approval is configured here. Stop further
Reddit API/JSON requests and do not treat that endpoint as an authorized
integration. The comment snapshot is incomplete (six returned objects versus
the page's count of ten) and must not be used to claim complete thread review.

Reddit's Responsible Builder Policy requires explicit approval before API
access to Reddit data and applies to apps including AI agents. Reddit's
October 8, 2026 changelog says new requests for public API access stopped on
October 31, 2026; existing public apps and bots are moving to Devvit, with
access removals beginning January 12, 2027 and remaining public API access
ending in March 2027. Devvit supports `submitComment` as the user, but its
policy requires an explicit user action and app approval; it is not an
autonomous posting path. Commercial API use additionally requires Reddit's
express written approval.

Official references:

- [Responsible Builder Policy](https://support.reddithelp.com/hc/en-us/articles/42728983564564-Responsible-Builder-Policy)
- [October 8, 2026 Reddit changelog](https://support.reddithelp.com/hc/en-us/articles/54353370049684-Changelog-October-8-2026)
- [Devvit user actions](https://developers.reddit.com/docs/capabilities/server/userActions)
- [Reddit Data API Terms](https://redditinc.com/policies/data-api-terms)

For immediate publication, the supported route available without a Reddit app
is manual use of Reddit's own UI: the account owner opens
https://www.reddit.com/login/, signs in, opens the target thread, reviews the
current comment context and subreddit rules, and individually clicks submit
for each chosen reply. The minimum authorization is the owner's own sign-in
and explicit submission of every comment; no password, OTP, OAuth secret, or
token should be sent in chat.

The official developer alternative is Devvit: start at
https://developers.reddit.com/new, create and connect a developer account,
build an app with the `SUBMIT_COMMENT` `asUser` permission, and put each
comment behind its own explicit user action. Submit the app with `npx devvit
publish` for review and install it only where permitted. Reddit requires
explicit user action for comments made as a user; this is not an autonomous
posting mechanism and is disproportionate for these five replies. The legacy
Data API is not available here: no approved OAuth app/access is configured,
Reddit says new public API requests stopped October 31, 2026, and commercial
API use requires separate written approval.

Release status checked on 2026-12-07 with `npm view @dorigjo/besa@latest`:
the latest public package is `1.6.0`; there is no verified public BESA V2
release. Do not describe repository-only examples as npm SDK features.

## Individually Tailored Reply Drafts

These are drafts only. They describe the published `@dorigjo/besa@1.6.0`
surface and the local reference examples as they exist; they do not claim a
public V2 release, production deployment, external adoption, or independent
customer verification. The author should recheck the comment context and edit
as needed before manually submitting.

### QuanTradin — Remove authority when possible

> I agree with the least-authority point. If an agent never needs a privileged
> write, removing that authority from its credentials is simpler and stronger
> than adding a grant protocol; BESA should not be used to re-create a
> capability the agent does not need. The narrower case is when the same
> authenticated principal must sometimes perform a write, but only for a
> specific operation/resource/parameter set. BESA's executor wrapper checks
> the exact request and receiver policy before calling the protected callback;
> the receiver still owns trust configuration and must keep privileged
> credentials outside the agent. The local credential-isolation example
> compares broad credentials, restricted credentials, and conditional
> admission with synthetic data. It is not a claim that the protocol replaces
> credential isolation. [Evaluation and limits](https://github.com/dorigjo/besa/blob/main/docs/COMMERCIAL_VERIFICATION.md).

### Plastic-Risk-6309 — Calls outside the gate

> Agreed: a handler wrapper cannot stop an alternate path that bypasses it.
> BESA's guarantee applies only when the resource is reachable exclusively
> through the protected executor and its credentials are unavailable to the
> agent. The reference credential-boundary demo tests a local synthetic
> resource, including restricted agent access; the container variant is a
> bounded example, not a general host/process sandbox. Operators still need
> OS/container/network controls and must close alternate routes. If direct
> access remains possible, the BESA gate is not an enforcement boundary for
> that path. [Runtime boundary](https://github.com/dorigjo/besa/blob/main/docs/RUNTIME_ADMISSION.md#executor-side-receipt-enforcement).

### rahul_watertech — Consequential-action classification

> In the published SDK, classification is an explicit receiver/operator policy
> over tool, operation, resource, risk/scope and parameter constraints; it is
> deterministic and does not ask an LLM to make the final authorization
> decision. Unmatched actions default to DENY, and overlapping rules use the
> most restrictive result. `REQUIRE_APPROVAL` does not itself call a human or
> authorize execution: an external approval system must provide trusted
> evidence, after which the action is evaluated again. The classification
> policy is receiver-owned and is not embedded in the v1 receipt, so an
> independent verifier needs the request and trusted policy. [Admission
> contract](https://github.com/dorigjo/besa/blob/main/docs/RUNTIME_ADMISSION.md#deterministic-action-classification).

### verstands — Shared grants across runtimes

> I agree that a local library may be enough for one runtime. The case for a
> portable artifact is when a separate receiver needs to check the same
> principal/action/policy binding without relying on the issuer's private logs.
> In 1.6.0, the receiver verifies the signed admission against its own trust
> material and exact request; the reference package also demonstrates a
> separate Python/OpenSSL verification path. Distributed one-use execution
> requires shared atomic replay state at the executor; a nonce or short TTL
> alone does not provide global replay protection. Offline historical
> verification does not check current revocation or consume replay state, and
> signed execution evidence is a recorder statement, not proof of an external
> side effect. [Reproducible evaluation](https://github.com/dorigjo/besa/blob/main/docs/COMMERCIAL_VERIFICATION.md#independent-evaluation-protocol).

### Ok_Explorer7384 — Who issues grants and why trust them?

> The issuer can be an automated policy service; requiring a human to sign
> every grant is not the design premise. But a valid signature only proves
> which key signed the decision. It does not prove that the issuer had proper
> authority or evaluated sound policy. The receiver must configure trusted
> issuer/authority roots, bind audience, executor, principal, policy digest,
> exact action and validity, and independently verify the delegation chain.
> Trust enrollment and upstream identity validation remain operator
> responsibilities; the commercial reference account flow's OIDC login proves
> control of an issuer/subject, not legal organization ownership. [Trust
> boundaries](https://github.com/dorigjo/besa/blob/main/docs/TRUST_CONTRACT.md).

The sixth visible entry was unrelated model-benchmarking advice and does not
call for a BESA response. No claim is made that the rendered page exhausts all
comments Reddit may expose to a signed-in account.

## Publishing Checklist

- Confirm the current release and thread content.
- Check the current community rules and avoid repeated or substantially similar
  promotional posts.
- Keep V2 described as unreleased unless a public package/tag is independently
  verified.
- Do not claim production integrations, external acceptance, customer demand,
  revenue, or real-world effects from local fixtures.
- Do not use the unauthenticated `.json` endpoint again. Publish only through
  the account owner's manual UI action or a Reddit-approved integration with
  the required user confirmation.
