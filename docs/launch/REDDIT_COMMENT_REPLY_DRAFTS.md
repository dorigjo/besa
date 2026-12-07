# Reddit Comment Reply Drafts

Status: UNPUBLISHED / INTERNAL DRAFT. On 2026-12-07, an unauthenticated public
JSON response reported `num_comments: 10` and returned six comment objects in
that response: five substantive BESA comments and one unrelated benchmarking
tip. This was not an authorized or complete thread review. Four comments were
not returned. Recheck only through an authorized, signed-in user workflow
before considering any response.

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

## Reply Preparation

Five comments in the incomplete snapshot raised BESA-relevant themes:

1. Prefer removing write credentials from the agent when that is enough; BESA
   is only relevant for conditional authority that must remain available.
2. A protocol gate cannot protect calls that bypass its executor; the operator
   must enforce exclusive resource reachability and isolate privileged keys.
3. Consequential-action classification is receiver-owned and deterministic;
   `REQUIRE_APPROVAL` does not itself provide a human workflow.
4. TTL does not prevent replay; shared atomic state is required for distributed
   single-use admission, and this is not exactly-once external execution.
5. A signature identifies what a trusted issuer signed, not whether its policy
   or upstream identity assertion was correct.

These are not a complete thread review or customer-validation evidence. The
account owner should inspect the live thread in the signed-in UI and prepare
individual replies only after verifying the current comments.

The sixth returned item was unrelated language-model benchmarking advice; it
was not treated as a BESA objection. Four of the page's reported ten comments
were not returned, so no conclusions are drawn about them.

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
