# Agentgateway v1.7 E2E

This local reference test places the BESA executor in the MCP application
behind the real, digest-pinned agentgateway v1.7.0 container. It uses a mock
refund handler and ephemeral test keys; it never contacts a payment processor.

## Run

Requirements: Docker with the pinned image available and Node.js 20 or later.

```sh
npm ci
docker pull cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b
npm run test:e2e:agentgateway
```

The runner uses `--pull=never` after the explicit image pull. The gateway
listener is published only on host loopback. On Docker Desktop, the mock
backend binds to loopback and is reached through `host.docker.internal`; on
Linux, it binds only to the default Docker bridge gateway address so the
container can reach it without a wildcard/LAN bind. Run only on a trusted
development machine: the short-lived test API key and backend capability are
embedded in the temporary gateway configuration and are not suitable for
production.

## What the test proves

The test uses the pinned container and an MCP Streamable HTTP client. It checks
that unauthenticated traffic is rejected before backend forwarding, a direct
backend call with spoofed identity headers is rejected, and a valid gateway
key alone cannot authorize a tool invocation. A missing admission and changed
refund amount are denied with zero protected-handler calls. The matching
admission reaches the protected handler once; replay is rejected without a
second call. The harness sends a bounded evidence bundle containing no signing
keys to a fresh Node.js verifier process. That process verifies the admission
and execution evidence using public trust material, then rejects modified
action parameters and a modified result.

Agentgateway is responsible for its configured request authentication and
routing. The application must establish trusted caller identity, map the
actual MCP tool and arguments into the BESA request, and keep every sensitive
execution path behind the protected handler. Native gateway policies can also
enforce tool and argument restrictions; this example does not claim that
BESA's allow/deny enforcement is unique. BESA's additional output is a
signed, exact-request-bound admission/evidence contract that can be retained
and verified without trusting gateway logs.

## Limits

- This is a local container and mock-handler test, not an external integration,
  production identity-provider test, or payment execution.
- The configured test identity is gateway key metadata. A production adapter
  must derive identity from a verified JWT, mTLS/workload identity, or another
  authenticated and integrity-protected source; arbitrary request headers are
  not trusted identity.
- Replay in this Agentgateway harness is in-memory and process-local. A
  separate database-backed test is available with
  `npm run test:replay:postgres`; it runs 16 independent local executor
  processes against one digest-pinned PostgreSQL primary. Production
  multi-host replay still depends on the operator's shared-store durability,
  failover, clock, access-control and network configuration.
- A direct network path to an unwrapped backend remains a deployment bypass.
  Restrict backend reachability and route every consequential implementation
  through the wrapper.
- Signed execution evidence authenticates the recorder's supplied result; it
  does not independently prove that an external system performed the action.
- The unauthenticated denial body may be plain text rather than MCP JSON-RPC;
  some local network stacks also reject the response as malformed HTTP. The
  runner accepts only an observed HTTP 401/403 or that specific transport
  rejection, and verifies zero backend forwarding and zero handler calls. It
  does not claim a valid JSON-RPC denial body.

Agentgateway documents MCP authorization by tool name/target and notes that
MCP arguments are not available to `mcpAuthorization` rules; route-level HTTP
authorization can inspect `mcp.tool.arguments`. See the [MCP authorization
documentation](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/)
and [agentgateway v1.7.0 release](https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0).

## Native-control substitution check (sources checked 2026-12-12)

The v1.7.x documentation confirms that the MCP-specific `mcpAuthorization`
hook cannot read tool arguments, but route-level HTTP `authorization` policies
can inspect `mcp.tool.arguments` at request time. Therefore a protected
Agentgateway route can enforce tool-argument conditions without BESA. This E2E
now runs both an equivalent native CEL guardrail and the BESA protected path
against the same synthetic refund limits. The pinned 1.7.0 native configuration
uses request-phase `mcpGuardrails` CEL, strict API-key authentication and
receiver-owned amount/currency/recipient checks. It permits the exact amount
once and rejects changed amount and recipient with no extra handler invocation.
The BESA path likewise executes once, rejects missing/modified admission and
replay, and produces admission plus execution evidence that a fresh process
verifies offline. Neither path is tested as an independent company deployment.

On the local Node 24.22.2 runner, a native guardrail denial returned the
expected MCP `isError` JSON in an HTTP response that Node `fetch` reported as
invalid chunk framing. The E2E captures only that exact denial payload and
asserts its reason plus zero extra handler calls; this transport behavior is
reported by the test and is not represented as a clean protocol success. The
comparison does not test native backend network isolation, replay policy,
portable evidence acceptance or third-party evidence acceptance.

AWS Bedrock AgentCore Policy is a strong native substitute for exact-argument
allow/deny: its official authorization flow evaluates the actual tool name,
caller claims, gateway resource and tool arguments through Cedar, and policy
sessions can provide state for temporal rules. AWS Greenlight is a policy
authoring and analysis workflow, not the runtime enforcement engine: it
proposes and checks Dogwood policies, then applies the policy set only after
approval; AgentCore Gateway or Strands Box enforces those policies. Greenlight
does not change IAM permissions or agent credentials. AWS also documents
separate permissions and network checks because an agent may otherwise reach
resources outside the gateway. Those checks and policy-management capabilities
are material substitutes for parts of BESA's workflow, but this repository has
not run an executable AgentCore/Greenlight head-to-head. The BESA E2E compares
the pinned Agentgateway native argument guardrail only. Source review refreshed
2026-12-13 against the [AgentCore authorization flow](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-authorization-flow.html),
[AgentCore policy concepts](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html),
the [Greenlight user guide](https://docs.aws.amazon.com/greenlight/latest/userguide/what-is-greenlight.html),
and the [Greenlight guide's policy and network-check details](https://docs.aws.amazon.com/pdfs/greenlight/latest/userguide/greenlight-gsg.pdf).

The current [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
defines optional authorization for MCP implementations and a transport-level
OAuth flow for HTTP. It does not define a portable signed, exact-action
admission receipt or execution-evidence format. That is a statement about the
specification's scope, not a claim that MCP implementations cannot add such
artifacts. Agentgateway's current [MCP authorization documentation](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/)
and the pinned v1.7.0 E2E configuration also show that native authorization
can inspect tool arguments through the appropriate request-phase controls.

These are material substitutes for BESA's local allow/deny function. The
remaining hypothesis is narrower: a receiver may value a common artifact that
binds the decision to exact action, authority and executor context and can be
verified offline by another implementation. This repository demonstrates
cross-language verification locally; it does not demonstrate that an
independent organization accepts that artifact, prefers it to native logs, or
will pay for it. If native policy plus its audit evidence meets the receiver's
requirements at lower cost, that is the simpler choice. AgentCore and
Greenlight are documented capabilities, not an executable head-to-head
comparison in this repository.

The demonstrated BESA addition is a separately verifiable signed action and
execution-evidence format, checked by different TypeScript and Python/OpenSSL
implementations with receiver-supplied trust. This proves local cross-runtime
verification, not acceptance by another organization, and not that BESA's
evidence is superior to a buyer's native audit records. If a recipient accepts
native gateway/IAM controls and their evidence at equal or lower integration
and operating cost, BESA adds no demonstrated value for that workflow. Direct
resource-route exclusivity remains an operator networking and credential
boundary, regardless of which policy engine is selected.
