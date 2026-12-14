# Agent Gateway Integration

Besa is not an agent gateway, MCP router, identity provider, or tool host. It is
the exact-action admission and evidence primitive that an application places in
front of a consequence-bearing handler.

```text
agent request
  -> application authentication and identity context
  -> ActionEnvelopeV1
  -> Besa capability, delegation, expiry, and replay checks
  -> application-owned tool or API
  -> signed ActionEvidenceV1
```

The gateway remains responsible for transport authentication, TLS, routing,
timeouts, tool discovery, request cancellation, and the real side effect.

Gateway-native authorization can overlap with Besa enforcement. For example,
agentgateway 1.7 documents MCP authorization over tool name and target; its
MCP authorization rules do not receive tool arguments, while route-level HTTP
authorization can inspect MCP tool arguments. Besa does
not claim that exact-argument allow/deny is unique to Besa. Its distinct
contract is a signed admission bound to the action and trusted authority,
policy, and executor context, which can be verified offline using pinned trust
material. This evidence does not prove that an external side effect occurred.
AWS Bedrock AgentCore Policy is another strong substitute: AWS documents
per-call Cedar evaluation over caller claims, tool, gateway resource, and actual
arguments, with session context available for temporal policies. The current
MCP authorization specification defines optional HTTP transport
authorization, not a portable signed execution-evidence contract. Neither
statement means those platforms cannot add or retain their own evidence, and
this repository has not run an independent AgentCore comparison. The only
demonstrated distinction here is local cross-language offline verification;
external receiver acceptance and commercial value remain unvalidated. See the
upstream [agentgateway MCP authorization documentation](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/),
[MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
and [AgentCore authorization flow](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-authorization-flow.html).

## Local enforcement

Use `withBesa(config, handler)` when the application already has an exact
`ActionEnvelopeV1`. The wrapper:

1. validates the action;
2. resolves and verifies its signed `ActionCapabilityV1`;
3. verifies a bound delegation chain when supplied or required;
4. atomically consumes replay state when enforcement is required;
5. rechecks expiry immediately before execution;
6. calls the handler only for a valid signed allow; and
7. signs and appends success or handler-failure evidence.

The wrapper performs no hidden network calls. Its capability resolver may call
a customer-operated admission service, load a local artifact, or use another
application-owned transport.

## MCP enforcement

Use `withBesaMcp(config, execute)` at the MCP tool execution boundary. It adds
two checks before delegating to `withBesa`:

- the Action Envelope `tool` must equal the actual MCP tool name; and
- `requestHash` must equal the canonical hash of the actual MCP arguments.

This prevents a capability for one tool or argument set from authorizing a
different call. See
[`examples/consequential-mcp-middleware.ts`](../examples/consequential-mcp-middleware.ts)
for the compile-checked reference integration.

## agentgateway v1.7 reference integration

The reference integration targets the stable agentgateway `v1.7.0` release.
Agentgateway remains responsible for MCP transport authentication, routing,
authorization, session handling, and upstream connectivity. Its MCP
authorization rules can match tool name and target; route-level HTTP
authorization can also inspect tool arguments. Besa runs in the routed MCP
application immediately before the consequence-bearing handler:

```text
MCP client
  -> agentgateway v1.7 authentication and routing
  -> trusted application identity adapter
  -> exact tool and actual argument snapshot
  -> signed external authority and Besa admission
  -> receipt persistence and atomic replay consumption
  -> protected MCP handler
  -> signed execution evidence
```

See
[`examples/agentgateway-v1-7-mcp.ts`](../examples/agentgateway-v1-7-mcp.ts).
The adapter uses only public Besa APIs and does not require an agentgateway
plugin, fork, or Besa-specific gateway build. This is intentional: the example
does not depend on an undocumented in-process extension API.

Gateway-native authorization can enforce allow/deny rules, including
argument-aware route policies. This integration does not claim that Besa is
the only way to enforce an exact-argument policy. Its additional contract is a
signed admission bound to the request and trusted authority/policy/executor
context, recorded and replay-consumed before the protected handler, followed
by portable evidence that can be verified offline. Whether that evidence adds
material buyer value beyond gateway-native controls remains commercially
unvalidated. A gateway decision or request log is not itself a Besa admission
receipt, and gateway authorization cannot bypass the independently verified
Besa admission at this application boundary. The upstream release and MCP
authorization documentation are the authoritative sources for gateway
behavior:

- [agentgateway v1.7.0 release](https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0)
- [agentgateway 1.7 MCP authorization](https://agentgateway.dev/docs/standalone/1.7.x/documentation/configuration/security/mcp-authz/)
- [agentgateway 1.7 HTTP authorization](https://agentgateway.dev/docs/standalone/1.7.x/documentation/configuration/security/http-authz/)

### Trusted identity handoff

`TrustedAgentgatewayIdentity` is a host-owned value. Populate it only after the
application has cryptographically verified the original JWT, mTLS workload
identity, or equivalent assertion, or after an authenticated and
integrity-protected hop from the gateway. Never construct it from MCP
arguments, arbitrary request headers, or a caller-provided `validated` flag.

The signed `ExternalAuthorityV1` must bind the same principal, agent, audience,
tool, operation, resource, scopes, constraints, and validity window that the
application maps into the exact action. The adapter derives `tool` and
`requestHash` from the actual MCP call and derives `executorId`, audience,
policy digest, gateway version, and route identity from trusted configuration.
Only the frozen, verified argument snapshot reaches the protected handler.

### Required deployment configuration

1. Pin agentgateway to `v1.7.0` (for example,
   `cr.agentgateway.dev/agentgateway:v1.7.0`) and review later upgrades.
2. Prevent direct network access to the MCP application that would bypass the
   wrapped handler.
3. Verify gateway identity assertions in the application or protect the
   gateway-to-application identity handoff with authenticated transport.
4. Use a decision authority key that is separate from the executor's evidence
   key.
5. Persist admission receipts before execution and use a durable, atomic shared
   `ReplayStore` when more than one process can execute the tool.
6. Route every consequential implementation of the tool through the wrapper;
   an unwrapped alternate handler remains outside Besa's guarantee.

### Reproducible v1.7 container proof

From a checkout containing this integration, run the proof with Node.js 24 and
Docker available. The runner uses `--pull=never`, so first fetch the exact
digest it verifies:

```sh
git clone https://github.com/dorigjo/besa.git
cd besa
npm ci
docker pull cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b
npm run test:e2e:agentgateway
```

The runner uses the official v1.7.0 image pinned to
`cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`
and verifies the image-reported revision
`26f5aebe99a36a037fe54f8080a608aca5547e15`. It validates the generated
configuration before starting a container, then routes real Streamable HTTP
MCP requests to a temporary protected refund backend.

The local gateway uses strict API-key authentication with test-only metadata.
A gateway request transformation replaces untrusted caller headers with the
authenticated key metadata and adds a random per-run backend capability. The
backend validates that capability before parsing the MCP request; forged
identity headers alone cannot call it directly. This capability is a local
test boundary, not production transport authentication or a substitute for
network controls. The backend still requires a matching Besa admission. The
proof asserts:

- no API key: Agentgateway rejects the request before a backend tool call;
- direct backend call with spoofed identity headers but no gateway capability:
  rejected before a backend tool or protected-handler call;
- valid gateway key but no Besa admission: zero refund-handler calls;
- amount changed after admission: zero refund-handler calls;
- exact admitted refund: one refund-handler call;
- receipt replay: no second refund-handler call; and
- admission receipt and execution evidence verify offline afterward.

The E2E requires a well-formed HTTP 401 or 403 for unauthenticated MCP access.
A malformed HTTP response, parser error, timeout, or any other transport
failure fails the gate; lack of backend forwarding does not convert an invalid
response into a successful HTTP rejection. The test also compares the backend
HTTP-request counter before and after the denied call, in addition to
zero-tool-call and zero-handler-call checks. A successful current run must
report the actual HTTP status it observed.

This is a local container E2E, not a production identity or side-effect test.
It uses an ephemeral API key, ephemeral gateway-to-backend capability,
ephemeral signing keys, an in-process replay store and a mock refund result.
The mock backend binds to loopback on non-Linux hosts and to the Docker bridge
gateway address on Linux so the test container can reach it; it does not bind
to all host interfaces. Run this only on a trusted development machine; local
users who can inspect the gateway process or config may also obtain the test
capability. It does not validate a production IdP,
multi-host replay durability, payment-rail completion, or the absence of a
separately deployed unprotected backend route. A separate no-Docker backend
self-test exercises the direct-call rejection and authorized handoff path.

The existing executor tests cover valid execution, explicit denial through
invalid or missing admission, argument and resource substitution, forged
identity, wrong executor, expiry, replay, concurrent replay, and admission
record failure. `agentgateway authentication alone cannot bypass Besa
admission` is the focused regression for this integration boundary.

### Guarantees and limitations

Besa proves that a trusted signer admitted the exact signed request and that
the reference executor verified and consumed that admission before invoking
its protected callback. The resulting receipt and evidence can be verified
offline with pinned public trust material.
The example returns the receipt and execution result, not the full admission
input or raw tool parameters. An operator that needs independent offline
verification must retain the exact admission input in a separately protected
audit store and provide it to `verifyPreExecutionAdmission(receipt,
admissionInput, config, at, "audit")`; audit mode verifies historical
evidence and never grants current execution authority. Do not forward the
private audit input in the MCP tool result.

Besa does not prove that agentgateway authenticated a request correctly, that
no separately deployed bypass exists, or that an external side effect actually
occurred. Signed execution evidence proves what the trusted recorder attested
about the supplied result. Agentgateway logs remain useful operational records,
but unsigned logs are not accepted as Besa admission evidence. After an
ambiguous downstream failure, do not retry with a new nonce unless the
application has independently established the side effect's idempotent state.

## Independent admission service

Run the self-hosted verifier separately when the decision authority should not
share a process with the executor:

```text
gateway -> POST /v1/actions/admit -> signed ActionCapabilityV1
gateway -> withBesa / withBesaMcp -> tool execution -> ActionEvidenceV1
auditor -> POST /v1/verify/* -> independent verification
```

`POST /v1/actions/admit` requires an explicit action policy, trust store,
existing encrypted signing key, and bearer token. A keyless verifier can run
with `besa serve --action-trust verifier-trust.json`. Besa v1.1 does not operate
a public hosted instance. See [HOSTED_VERIFIER.md](HOSTED_VERIFIER.md).

## Replay and retries

An action nonce is cryptographically bound but is not globally one-time by
itself. `InMemoryReplayStore` protects one process until expiry. A distributed
gateway must provide an atomic shared `ReplayStore` and use
`replayRequirement: "enforce"`.

Once replay state has been consumed, do not blindly retry after an ambiguous
tool, evidence-creation, or evidence-append failure. The side effect may have
happened even when the caller received an error.

## Trust separation

Strong deployments separate these roles where practical:

| Role | Responsibility |
|---|---|
| Identity system | Authenticates the principal and agent upstream. |
| Decision authority | Applies policy and signs Action Capabilities. |
| Executor | Performs the exact approved tool or API action. |
| Evidence recorder | Signs the supplied result linkage. |
| Verifier | Uses pinned public trust to verify artifacts independently. |
| Replay-store operator | Provides atomic one-time consumption guarantees. |

A process that can sign its own authorization or evidence is not independent
of itself. Cryptographic validity establishes origin and integrity only; the
verifier still decides which public keys and operators it trusts.

## Legacy skeleton

`examples/agent-gateway/server.ts` remains a compatibility example for the v1.0
SignedManifest and non-consuming `admit()` flow. It has no authentication, TLS,
durable metering, real tool forwarding, or signed exact-action evidence. Do not
use that skeleton as the v1.1 production integration; use the wrappers and
self-hosted verifier described above. Its HTTP example rejects bodies larger
than 1 MiB and uses `parseArtifactJson` to reject duplicate keys and ambiguous
JSON before interpreting the manifest. These parsing limits do not make the
skeleton a production gateway or provide caller authentication.
