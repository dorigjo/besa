# Native control replacement test

Source review: 2026-12-15. This is a documentation comparison, not a
third-party benchmark or evidence of customer demand.

## Same scenario

An authenticated agent requests a refund of a particular order for a particular
amount. The resource must reject changed parameters and enforce its own trust
policy. A downstream reviewer wants to verify the historical decision without
access to the caller's logs. The actual refund system must separately establish
whether money moved and deduplicate business operations.

| Control | Native alternative | BESA incremental boundary |
| --- | --- | --- |
| MCP authorization | [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) specifies OAuth resource and audience binding. | Use it for transport identity; it is not itself a portable signed refund decision. |
| Gateway | [Agentgateway MCP authorization](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/) supports tool/target rules; HTTP route policy can inspect arguments. | Do not claim argument checks are unique. BESA adds a signed action and receiver trust contract when a downstream party needs it. |
| AWS | [AgentCore Policy](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-getting-started.html) demonstrates Cedar refund amount conditions and deny-by-default enforcement. [Greenlight](https://aws.amazon.com/greenlight/faqs/) can deploy policies to AgentCore Gateway or Strands Box. | Native enforcement can suffice. Evaluate whether the receiver accepts its evidence before adding another protocol. |
| IAM and resource | [AgentCore inbound auth](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html) distinguishes authentication-only from authorization. [AWS Verified Permissions](https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/design-authz-strategy.html) evaluates Cedar policies. | Restrict direct credentials first. A signed BESA artifact is not a substitute for resource-side enforcement or proof of organizational authority. |
| Open source | [OPA decision logs](https://www.openpolicyagent.org/docs/management-decision-logs) provide policy/input and bundle metadata for audit. | Logs and decision IDs alone are not the BESA signed admission contract. An operator can build equivalent signing and trust distribution around OPA; compare total integration costs. |

## Acceptance experiment

1. Configure the native control to deny a changed order or amount, and remove
   the agent's direct refund credential. If that satisfies the receiver, stop.
2. For a receiver requiring portable evidence, run
   `npm run demo:credential-isolation:container` and
   `npm run test:receiver-audit` from the repository root.
3. Give the receiver the signed artifact and independently pinned trust; test
   changed parameters, revoked intermediates and replay at the execution
   boundary. Verify that a historical audit is never current execution authority.
4. Compare integration time, operational effort and recipient acceptance for
   both implementations. No external acceptance or cost advantage is established
   by the local demonstrations.

## Sender constraint

OAuth DPoP binds a token to a key and HTTP request target; see
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449). It does not by itself
authorize the business payload. The cited MCP revision does not establish a
BESA DPoP adapter. Validate provider support and retain OAuth validation;
do not infer interoperability from conceptual similarity.
