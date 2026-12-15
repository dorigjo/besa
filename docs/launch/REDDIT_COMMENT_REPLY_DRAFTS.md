# Reddit Comment Reply Drafts

Status: UNPUBLISHED / INTERNAL DRAFT. On 2026-12-07, the signed-out rendered
thread showed a count of ten and six visible comment entries: five substantive
BESA-related comments and one unrelated benchmarking comment. Four comments
were not visible in the rendered tree, so these drafts do not claim to cover
them. Recheck the live thread and subreddit rules in the account owner's
signed-in UI before posting.

## Objection Evidence Matrix — 2026-12-13

Source reviewed: [original r/mcp thread](https://www.reddit.com/r/mcp/comments/1wr2okk/i_built_an_exactaction_gate_for_consequential_mcp/).
The signed-out public rendering reports ten comments but exposes six entries:
five technically relevant comments and one unrelated generic benchmarking
comment. Four entries were not visible, so this is not a complete review of all
ten. The rendering did not expose verifiable permalinks for the owner's
previously reported five replies; that report is neither contradicted nor
independently verified here. No post or reply was submitted during this review.

| Comment concern | Existing implementation and acceptance evidence | Remaining gap and limitation | Commercial implication |
| --- | --- | --- | --- |
| QuanTradin: remove write authority from agent credentials when possible. | `examples/credential-isolation-proof.mjs`; `npm run demo:credential-isolation` compares broad credentials, restricted credentials, and conditional BESA admission. Current synthetic run: broad write succeeds; restricted direct write is 403; conditional path has no privileged agent credential, direct write is 401, authorized handler is called once, mutation and replay reject. | Synthetic local resource only. It does not replace least privilege, OS isolation or downstream authorization. Container proof is a bounded configuration example. | Credential removal is the simpler solution when the agent does not need conditional write authority. BESA is only additive where a principal needs constrained, receiver-enforced writes. No buyer demand is inferred. |
| Plastic-Risk-6309: requests outside the protocol path bypass it. | `scripts/credential-isolation.test.mjs`, `npm run demo:credential-isolation:container`, and the container CI smoke test check that the agent has no resource credential, network, writable root, added capabilities or alternate handler call in the demonstrated boundary. | The operator must make the protected resource reachable only through the executor. BESA cannot prevent arbitrary routes outside that configured boundary and is not a general OS sandbox. | A viable integration must combine BESA with network/process/credential controls; an unclosed alternate path removes the enforcement value. |
| rahul_watertech: how are consequential actions classified? | Receiver-owned deterministic `classifyAction` policy; `src/tests/pre-execution.test.ts` covers ALLOW, DENY, REQUIRE_APPROVAL, unmatched and restrictive-overlap behavior. `npm test` passed 480 main tests plus 12 supplemental tests on this candidate. | Policy quality and action inventory remain operator responsibilities. REQUIRE_APPROVAL is not itself authorization and no BESA-operated human workflow is provided. | Reduces ambiguity only when the receiver can define and maintain reliable rules; no universal autonomous classification claim. |
| verstands: short TTL, action/argument binding, one-shot nonce, value across runtimes. | Exact request/action/parameter binding and expiry are covered by V1/V2 conformance; replay is enforced by receiver-owned atomic stores. `npm run test:e2e:agentgateway`, `npm run test:replay:postgres`, and independent Python/OpenSSL vectors exercise applicable paths. | Distributed one-use behavior requires correctly shared durable state. BESA cannot prove an external effect; runtime count alone is not adoption or network effect. | Cross-runtime portability may help where multiple independent verifiers accept the same artifact. With one runtime or sufficient native controls, a separate protocol may not justify integration cost. |
| Ok_Explorer7384: who issues grants and why trust policy automation? | Issuer keys are checked against receiver-owned trust; `admitPreExecution` evaluates the receiver policy and binds issuer, audience, exact action, expiry and nonce. Trust/enrollment and delegation tests are included in the root suite. | A valid signature proves key possession/signing, not organizational authority or policy correctness. Organizational trust and claims require external verification/configuration. | The buyer must own trust enrollment and policy authority. There is no founder-operated grant approval or identity service. |
| Fit-Corner2382: generic advice on deterministic benchmark environments. | No BESA-specific authorization or execution-boundary claim was made in that comment. | Not a substantive objection to the protocol; no BESA response is needed. | No commercial signal. |

These comments are technical feedback, not evidence of customers, willingness
to pay, adoption or independent deployment.

## Publication Access Status

At the 2026-12-07 access check, the environment had a supported in-app browser
and browser-control integration but no Reddit-specific connector or MCP
integration; the target thread was signed out. That check did not submit any
reply. The account owner later reported that five replies to the original
thread were published. The 2026-12-13 signed-out review did not expose their
permalinks, so publication remains owner-reported rather than independently
verified here. Do not duplicate those replies. No Reddit OAuth integration or
approved API publishing access was verified in this review.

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

For immediate publication without an approved Reddit app, the available route
is manual use of Reddit's own UI by the account owner: open
https://www.reddit.com/login/, sign in directly with Reddit, open the target
thread, review the live comment context and subreddit rules, then paste/edit
and submit each chosen reply yourself. Browser sign-in alone is not enough to
authorize automated submissions. No password, OTP, OAuth secret, or token
should be sent in chat. The current CUA environment can expose a browser for
the owner's manual use, but it does not provide a Reddit-specific write
integration.

The official programmatic alternative is an approved Devvit app: start at
https://developers.reddit.com/new, create and connect a developer account,
build an app with the `SUBMIT_COMMENT` `asUser` permission, and put each
comment behind its own explicit user action. Publish the app for Reddit review
and install it only where permitted. Reddit's docs say `runAs: 'USER'` needs
the `SUBMIT_COMMENT` permission and explicit user action; the app must be
approved for user actions to work for general users. This is not a way to
silently automate these five replies and is disproportionate for this task.
The legacy Data API is not configured here: there is no approved OAuth
integration, and Reddit says new public API requests stopped October 31, 2026.
Commercial API use requires separate written approval.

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
