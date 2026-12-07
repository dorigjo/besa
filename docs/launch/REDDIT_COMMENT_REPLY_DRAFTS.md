# Reddit Comment Reply Drafts

Status: UNPUBLISHED. These are drafts for the five substantive technical
comment themes recorded in the existing objection matrix. The earlier comment
snapshot also included one unrelated benchmarking tip. Comments have not been
re-fetched because current Reddit policy requires explicit Data API approval.
Check the current thread and community rules before any manual publication.

Release status checked on 2026-12-07 with `npm view @dorigjo/besa@latest`:
the latest public package is `1.6.0`; there is no verified public BESA V2
release. Do not describe repository-only examples as npm SDK features.

## 1. Credential Minimization

Agreed: removing the write credential from the agent is preferable whenever it
still supports the workflow. BESA is only relevant when the operation must
remain conditionally available. The repository's credential-isolation demo
uses synthetic credentials; it does not show that BESA is better than least
privilege in every case. The published `@dorigjo/besa@1.6.0` is the current
core package, not a hosted authorization service.

## 2. Enforcement Boundary and Bypass

Agreed: a gate protects only requests that actually reach its protected
executor. The repository's local/container proof tests that the configured
agent cannot directly reach that fixture's protected resource. It is not a
general sandbox or a claim about a production network. Operators must remove
alternate routes, restrict backend reachability, and keep privileged
credentials at the protected resource.

## 3. Replay Across Runtimes

A short TTL is not replay protection by itself. BESA's PostgreSQL replay tests
exercise atomic claims for executors that share the same durable store. The
process-local demo does not provide global single-use. The guarantee is
at-most-once admission within the shared-store boundary; it is not exactly-once
execution of an external side effect.

## 4. Authority, Identity, and Human Escalation

A signature proves that the corresponding key signed a statement; it does not
prove that the key belongs to a legitimate organization or that upstream
identity claims were correct. The receiver's configured trust anchors and
authority checks remain decisive. The published `1.6.0` SDK includes a
deterministic operator-configured action classifier, but `REQUIRE_APPROVAL` is
not permission to execute and does not provide a human-approval service.
OIDC account identity alone is not proof of corporate ownership.

## 5. Native Controls and Independent Evidence

If native IAM or gateway controls already enforce the action and produce
evidence acceptable to the receiver, BESA may add no value. The narrower
technical hypothesis is that a different receiver can validate portable,
exact-action-bound evidence against its own trust configuration. The
repository's Python/OpenSSL reference verifier demonstrates cross-implementation
behavior locally; it is not part of the npm SDK, an external operator
reproduction, or evidence of customer acceptance. That adoption question
remains unvalidated.

## Publishing Checklist

- Confirm the current release and thread content.
- Check the current community rules and avoid repeated or substantially similar
  promotional posts.
- Keep V2 described as unreleased unless a public package/tag is independently
  verified.
- Do not claim production integrations, external acceptance, customer demand,
  revenue, or real-world effects from local fixtures.
- Publish only through a permitted, authorized Reddit account/API path.
