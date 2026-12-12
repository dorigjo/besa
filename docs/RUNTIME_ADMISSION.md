# Runtime Admission and Evidence

## Pre-execution admission contract

BESA decides whether a protected agent action may execute and produces
portable evidence of that decision. It does not merely detect malicious
behavior after execution.

Use `withPreExecutionAdmission` when the boundary must bind externally
validated authority and the exact policy digest as well as the action. The
existing `withBesa` capability API remains supported below.

```text
authenticated caller / verified external assertion
  -> trusted adapter -> signed ExternalAuthorityV1
  -> exact PreExecutionRequestV1
  -> authority and delegation verification -> deterministic policy
  -> signed ALLOW or DENY PreExecutionAdmissionReceiptV1
  -> independent verification -> await admissionSink.append(receipt)
  -> ALLOW only: atomic replay consumption
  -> final verification against current authority and policy
  -> protected executor -> signed ActionEvidenceV1
```

`AUTHENTICATED != AUTHORIZED != ADMITTED`. An identity or access token alone
does not authorize an arbitrary operation. External grants and Besa policy
must both allow the concrete action before the executor can be called.

### Deterministic action classification

`classifyAction(action, classificationPolicy)` provides an additive,
operator-configured classification stage with `ALLOW`, `DENY`, and
`REQUIRE_APPROVAL` results. It matches explicit tool, operation, resource,
scope, risk, and parameter constraints; the policy default is fixed to
`DENY`, and overlapping matches choose the most restrictive result
(`DENY` > `REQUIRE_APPROVAL` > `ALLOW`). It does not use a model to make the
final decision.

Classification is not an authorization artifact. In particular,
`REQUIRE_APPROVAL` never permits execution and this API does not collect or
verify human approval. `authorizeClassifiedAction` requires both a
classification of `ALLOW` and the existing `ActionPolicyV1` to allow the
action. The resulting decision still must pass the normal authority,
delegation, signed-admission, replay, and executor checks. If an operator uses
an external approval system, that system must produce applicable trusted
authority/evidence before a newly evaluated action can be admitted; a boolean
or caller-supplied flag is not approval evidence. These new classification
policies are not embedded in or retroactively added to v1 signed receipts.

For receiver-side enforcement, `PreExecutionRuntimeConfig` can additionally
take a trusted `classificationPolicy`. The runtime snapshots and validates this
policy when the executor wrapper is created, applies it before requesting an
admission, and rechecks it immediately before the protected callback. A result
other than `ALLOW` fails closed; `DENY` and `REQUIRE_APPROVAL` do not call the
admission provider or protected handler. Configure this policy in trusted
receiver code, never from agent input. This local gate does not change the V1
receipt schema. When configured, the request must include
`context.besaClassificationPolicy` with exactly `{ version: 1, policyId,
policyHash }`. `policyHash` is returned by `hashActionClassificationPolicy`:
SHA-256 over canonical policy JSON in the
`besa:action-classification-policy:v1` domain. The existing V1 request digest
covers this context, so a signed admission receipt binds the reference. The
receiver also compares it with its snapshotted policy and independently
reclassifies the action before execution. A missing or mismatched reference
fails before the admission provider is called.

The policy contents are not embedded in the receipt. An independent verifier
needs the original request and receiver-trusted policy to validate the digest
and reproduce the classification. The receipt does not prove that the issuer
authored or enforced the receiver's policy. The receiver must retain and
version its policy as part of its own trust and audit configuration.
`REQUIRE_APPROVAL` still needs an external approval flow
that produces trusted authority/evidence and a newly evaluated action.

```ts
const classified = authorizeClassifiedAction(
  action,
  operatorClassificationPolicy,
  actionPolicy,
);
if (classified.authorization.decision !== "allow") {
  throw new Error(classified.classification.reasonCode);
}
// Continue through signed pre-execution admission and the protected executor.
```

The action and both policies above must come from the trusted integration and
operator configuration, not from the agent request. Do not call the protected
handler directly after this classification step.

At custom HTTP/MCP/file transports, decode untrusted raw JSON with the SDK's
`parseArtifactJson(textOrUtf8Bytes)` before passing objects to admission or
verification. It rejects duplicate decoded keys, malformed Unicode and lossy
number tokens with bounded processing. Object APIs cannot recover ambiguity
discarded by an earlier parser. Schema/signature verification is still required;
successful decoding is never admission. See [SPEC](../SPEC.md#raw-json-boundary).

For OpenShell and other external enforcers, see the
[vendor-neutral trust contract](TRUST_CONTRACT.md). Runtime identity and policy
observations can use the existing hashed context/result; unsigned runtime logs
must never replace verified Besa admission. No vendor adapter is implied.

### Request and receipt

`PreExecutionAdmissionInput` contains `request`, `authority`, and an optional
`delegationChain`. The request has exactly seven fields:

- `requestVersion: 1` and the existing `ActionEnvelopeV1` in `action`.
- `parameters`: the actual plain JSON parameter object passed to the executor.
- `context`: the plain JSON execution context, for example CI job or coding
  agent session identifiers. Risk/context claims are data, not implicit trust.
- `audience`: the exact protected service identifier.
- `policy: { id, version, hash }`: a caller-pinned policy reference.
- `requestedAt`: a canonical UTC timestamp no later than admission.

When a receiver configures `classificationPolicy`, `context` must also contain
the exact `besaClassificationPolicy` binding documented above. This receiver
requirement is conditional; ordinary V1 requests and their frozen vectors do
not acquire a new required field.

The action's `requestHash` must equal `hashRequest(parameters)` and its required
`contextHash` must equal `hashRequest(context)`. Each declared action constraint
must occur with the same value in `parameters`. The trusted integration mapper
must derive operation/resource/risk from actual tool semantics. The executor
must consume the verified operation, resource and parameter snapshot; it must
not take an overriding resource or command from an unverified prompt, header,
ambient closure or alternate request field.

`admitPreExecution(input, config, at)` evaluates authority, optional delegation
and the pinned `ActionPolicyV1`, then signs a receipt. It is stateless and does
not consume a nonce. The receipt binds request/action digests, principal and
agent, audience, authority/assertion digests, delegation digest, policy
ID/version/hash, ALLOW/DENY, reason, issued time, expiry, nonce, and signing
key identity. ALLOW embeds the existing exact-action capability; DENY embeds
`capability: null`. It contains neither parameters nor raw credentials.

Supported canonical but denied requests receive signed denial receipts,
including expired actions and unsupported requested policy versions. An invalid
schema, non-JSON data, invalid clock, unusable signing key or invalid configured
policy cannot be faithfully signed: these fail before execution without a
fabricated receipt. Malformed authority that is representable as canonical JSON
can produce DENY; its unvalidated claims are not copied into evidence.

`verifyPreExecutionAdmission(receipt, input, config, at)` is an independent
offline verifier. It checks the receipt signature and trusted key, exact input,
policy digest, capability, authority validity at admission and execution,
delegation and decision. Supply the exact policy and signed normalized authority;
no secret token is needed. A valid DENY is `valid: true, authorized: false`.
The optional `"audit"` mode checks ALLOW at its admission time for historical
verification after expiry. Audit validity is never permission to execute.
Audit always returns `authorized: false`; inspect the signed receipt's decision
to establish historical admission.

Receivers that require short-lived grants can configure the optional
`maxActionLifetimeMs` on `PreExecutionVerificationConfig`. It must be a positive
safe integer; the check limits `action.expiresAt - receipt.issuedAt` both when
issuing and when verifying the receipt. Invalid limits deny with
`ADMISSION_MAX_ACTION_LIFETIME_INVALID`; an overlong action denies with
`ADMISSION_ACTION_LIFETIME_EXCEEDS_POLICY`. Omission preserves existing V1
behavior, so deployments that require a TTL ceiling must configure it at the
issuer and every protected verifier. This does not replace expiry checking at
the execution boundary.

### Minimal wrapper configuration

```ts
import {
  AppendOnlyEvidenceLog,
  InMemoryReplayStore,
  withPreExecutionAdmission,
  type PreExecutionAdmissionReceiptV1,
} from "@dorigjo/besa";

const execute = withPreExecutionAdmission({
  policy,
  audience: "https://tools.example/release",
  trustStore: admissionAndRecorderTrust,
  authorityTrustStore: normalizerTrust,
  delegationTrustStore: delegationRootTrust,
  resolveAdmission: input => admissionService.admit(input),
  admissionSink: new AppendOnlyEvidenceLog<PreExecutionAdmissionReceiptV1>(
    "./admissions.jsonl",
  ),
  replayStore: new InMemoryReplayStore(),
  evidenceKeyPair: recorderKeyPair,
  evidenceSink: new AppendOnlyEvidenceLog("./execution.jsonl"),
  recorderId: "recorder:release",
  executorId: "executor:release",
}, input => deploy(
  input.request.action.resource,
  input.request.parameters,
));

await execute({ request, authority, delegationChain });
```

All objects named in this snippet are application-supplied. `admissionService`
is an injected transport/client, not a new built-in cloud endpoint. Locally,
`resolveAdmission` can call `admitPreExecution` with an explicitly held issuer
key. Separating that issuer from the executor provides the meaningful security
boundary. The wrapper performs no hidden network calls, routing or retries.

The wrapper snapshots and deeply freezes intent before awaiting the resolver.
It verifies and awaits receipt storage before execution. A rejected append is
`ADMISSION_RECORD_FAILED`; unavailable admission is
`ADMISSION_VERIFIER_UNAVAILABLE`. Neither invokes the tool. After asynchronous
receipt storage and replay consumption it verifies current policy and trust
again immediately before invoking the executor. Late verification failure also
blocks the tool. A runtime failure record may describe this blocked attempt;
it does not assert that the external tool ran.

An ALLOW receipt describes an admission decision, not completion. Multiple
admission attempts may yield ALLOW for the same nonce; only enforced atomic
runtime consumption decides whether that action/nonce may execute once.
Failed or uncertain executions keep their consumed nonce. There is no automatic
retry or refund; the executor needs its own idempotency/resource transaction.

### Executor-side receipt enforcement

`withBesaExecutor(config, execute)` accepts `(input, receipt, caller)`. Unlike
the admission resolver wrapper, it consumes a receipt supplied by another
component; it does not need an admission signing key. It independently verifies
the signed authority, exact request, policy and receipt, commits the receipt,
consumes replay state and revalidates current trust before invoking `execute`.

The host must derive `caller.agentId` and `caller.principalId` from authenticated
transport/job context, not from request JSON or the receipt. They must match the
action. `input.request.context.executorId` must equal the configured executor ID;
the context digest cryptographically binds that ID to admission. Another executor
cannot reuse this receipt. Rejecting caller/executor substitution occurs before
storage. Stable errors are `SCHEMA_EXECUTOR_INPUT_INVALID`,
`ADMISSION_CALLER_MISMATCH` and `ADMISSION_EXECUTOR_MISMATCH`.

All privileged access must pass through the guarded callback. This API does not
authenticate transport, sandbox code, remove alternate credentials or prevent a
malicious executor from writing outside the wrapper. The operator owns that
boundary and must keep current policy/revocation state available to the wrapper.

### External identity adapters

`normalizeAccessTokenAuthority` consumes the output of an application-owned
IdP verifier. The callback must verify token signature or introspection result,
algorithm/key provenance, token type, issuer, protected-service audience,
validity, revocation when required, and the actual authenticated acting agent.
Its `VerifiedAccessTokenClaims` is a callback result, not a remotely trusted
`validated: true` JSON flag. Operator-configured scope-to-action mappings supply
narrow tools, operations, resources and constraints; the asserted scopes must
include the mapping's required scopes.

The `mcp-ema` profile uses the **access token resulting from exchange**, never
an ID token or raw ID-JAG. ID-JAG is an authorization-server grant, not an
execution capability. The adapter rejects those token-use types. Besa neither
implements OAuth nor guesses vendor claim names. An Okta/XAA-like flow is:
enterprise assertion -> resource authorization server exchange -> verified
access token/actor -> this adapter -> Besa admission -> protected action.
See the [MCP EMA specification](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/stable/enterprise-managed-authorization.mdx)
and [ID-JAG draft](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-03.html).

`normalizeWorkloadAuthority` requires an externally verified JWT-SVID or an
authenticated workload-session proof, the exact expected `spiffeId`, expected
issuer/audience, operator-assigned principal and explicit action grants. A
certificate or workload identity alone is insufficient. The verifier must
validate SPIFFE trust-domain and proof-of-possession/session requirements; the
adapter does not provide X.509/JWT-SVID validation. See [SPIFFE concepts](https://spiffe.io/docs/latest/spiffe/concepts/).

`normalizeDelegationAuthority` reuses existing Besa signed-chain verification
and binds its chain digest. Admission and runtime verification require that
same chain when the normalized authority or policy requires it.
The adapter requires `authenticatedAgentId` from the host's authentication
context and compares it with the leaf subject. Never derive this option from
the requested action: a publicly verifiable delegation proves granted rights,
not who currently holds or presents it. Known explicitly revoked issuer or
subject keys anywhere in the chain are rejected; unlisted intermediary keys
remain transitively authorized by the trusted root, not implicitly revoked.

`ExternalAuthorityV1` is a signed attestation by a pinned normalizer, not the
original IdP artifact. Its signature proves that normalizer's claims. Offline
verification cannot prove the original bearer token's signature from its digest,
retrieve upstream revocation, or establish that the adapter told the truth.
Keep the normalizer key away from the untrusted agent, and distribute current
normalizer/delegation revocations to executors. Short authority lifetimes bound
staleness; immediate upstream revocation requires an external online check.

### Executable reference

After `npm run build`, on Node 24 run:

```sh
node --experimental-strip-types examples/pre-execution.ts
node --experimental-strip-types examples/protected-artifact-publisher.ts
```

The example creates a real signed delegation and normalization artifact. A
prompt-injection-like request to delete the production database yields DENY,
zero executor calls and independently verified denial evidence. A permitted
staging deployment then executes once. Keys and logs are ephemeral for the
example; configure durable sinks and replay storage for deployment.

The same file provides typed `executeEnterpriseAction` and
`executeWorkloadAction` integration entry points. A MCP gateway calls them at
its authenticated tool boundary; a CI/CD agent or coding agent calls them at
the deploy/write/delete executor boundary. This is an SDK composition, not a
gateway/router or vendor client implementation. The existing MCP adapter
remains usable for legacy exact-action capabilities.

The artifact publisher performs a real local content-addressed filesystem write
under an operator-selected root. It validates the signed content hash and resource,
fsyncs a private temporary file and atomically hard-links complete bytes without
replacement. A new valid admission for identical content returns `created: false`;
different content has a different target. This is operation-specific idempotency,
not universal exactly-once execution. The example demonstrates missing-receipt
denial, persisted replay rejection after reconstructing the store, and an
idempotent freshly authorized attempt. It is a reference integration, not evidence
of an independently operated customer integration.

The cross-platform example explicitly selects `durability: "process"`; its local
keys are ephemeral and no private keys are written. On POSIX deployments choose
the strict replay default, provision durable receipt storage, authenticate the CI
job and protect the output/state directories. Hard-link and fsync guarantees
depend on the deployed filesystem. The example is not a multi-host publisher.

### Cloudflare private refund Airlock

[`examples/cloudflare-private-refund-airlock.ts`](../examples/cloudflare-private-refund-airlock.ts)
shows the executor-side boundary for a private refund service. Cloudflare Access
or another trusted edge supplies authenticated network context; the application
maps that context to `AuthenticatedExecutorCaller`. The caller identity must not
come from request JSON, headers forwarded from an untrusted client, or the
receipt. `withBesaExecutor` then binds the caller, tenant, exact refund payload,
policy, audience and executor before the refund handler receives a command.

The example's `CloudflareAtomicReplayStore` accepts a narrow atomic `claim()`
client. In a Workers deployment that client can call one Durable Object instance
selected by the replay security domain. Its implementation must atomically
create-or-reject each key and retain spent claims through their authorization
window. A Cloudflare KV read followed by a write is not an atomic claim and must
not be used to promise single-use execution. RPC failure, malformed response or
storage failure returns `REPLAY_STORE_UNAVAILABLE` and blocks the handler.

The repository test `src/tests/private-refund-airlock.test.ts` is a local
execution-boundary proof with ephemeral keys and no Cloudflare connection. It
proves a EUR 4,800 refund can execute once with an exact special admission, while
the EUR 200 policy returns a signed DENY and invokes the refund handler zero
times. It also covers payload, identity, delegation, tenant, signer, expiry and
replay failures, plus independent receipt and execution-evidence verification.

This does not prove a Cloudflare deployment, a payment processor mutation or the
absence of an alternate unprotected refund route. An admission receipt proves a
signed authorization decision. `ActionEvidenceV1` separately proves what the
configured recorder signed about the supplied result; it is not independent
observation of the payment rail. Evidence append happens after the handler and
cannot undo a completed refund if retention fails.

For an optional real-environment validation, deploy the private endpoint behind
Access, derive caller identity only from verified Access/workload context, route
all refund writes through the wrapper, bind one Durable Object namespace for
atomic replay claims, and use durable admission/evidence sinks. Then repeat the
positive, DENY, tamper and concurrent replay cases while measuring the payment
adapter invocation count. Until that procedure is executed, Cloudflare E2E is
`UNVERIFIED`.

## Migration

- Existing v1.0 and v1.1 signed bytes, signature domains, vectors and verification
  paths are unchanged. New authority and receipt artifacts have their own v1
  schemas and domains. Keep supported historical verifiers.
- Existing `withBesa` and `withBesaMcp` signatures remain supported. They now
  freeze their detached action/call data: handlers or mappers that mutate it
  must construct their own working copy. This deliberate behavior change closes
  parameter substitution across asynchronous resolution.
- The HTTP example now expects a plain JSON request DTO, checks its body hash
  and freezes the detached DTO. Do not pass a live framework socket/request.
- Enable `withPreExecutionAdmission` per protected executor, pin the expected
  audience and policy digest, configure normalizer trust and receipt storage,
  and require an enforced replay store. There is no legacy-capability,
  unknown-version, weak-authority or `detect-only` fallback in this path.
- The legacy hosted `/v1/actions/admit` endpoint still returns a v1.1 capability.
  It does not provide the new authority/policy receipt contract. Inject a service
  using the new SDK API for `resolveAdmission`; do not mistake bearer-token
  authentication at the legacy endpoint for the new admission guarantee.
- `ActionEvidenceV1.receiptHash` can now link the new admission receipt as well
  as a legacy receipt. Its field/schema/domain are unchanged; provide
  `hashPreExecutionReceipt(receipt)` to independent evidence verification.
- These additive APIs belong to package v1.2.0. Existing v1.1.1 registry artifacts
  are immutable. Existing callers need no artifact conversion; integrations that
  mutate wrapper inputs must use a working copy as described above.

The Besa runtime is the narrow control point directly before a consequential
handler. It consumes existing identity context, verifies an exact signed action
authorization, optionally verifies delegation, consumes replay state, executes
the handler only on allow, and records signed evidence afterward.

```text
existing authentication
  -> ActionEnvelopeV1
  -> ActionCapabilityV1 verification
  -> delegation verification, when required
  -> replay consumption
  -> guarded handler
  -> ActionEvidenceV1 and evidence sink
```

`withBesa` does not authenticate callers, inspect prompts, route MCP traffic,
or make policy decisions. It enforces a capability that was already issued by
a decision authority. `withBesaMcp` adds one MCP-specific check: the action's
tool name and request hash must match the supplied MCP call and arguments.

## Minimal integration

```ts
import {
  AppendOnlyEvidenceLog,
  InMemoryReplayStore,
  withBesa,
} from "@dorigjo/besa";

const execute = withBesa(
  {
    trustStore: verifierTrust,
    capability: resolveCapabilityForAction,
    replayStore: new InMemoryReplayStore(),
    replayRequirement: "enforce",
    evidenceKeyPair: recorderKeyPair,
    evidenceSink: new AppendOnlyEvidenceLog("./evidence.jsonl"),
    recorderId: "evidence-recorder:production",
    executorId: "payments-rail:primary",
    delegationChain,
    requireDelegation: true,
  },
  async (action) => paymentRail.transfer(action.constraints),
);

const outcome = await execute(actionEnvelope);
```

The capability resolver may call the self-hosted verifier, read a local
artifact, or use another application-owned transport. It must return an
`ActionCapabilityV1` for the exact action. The runtime does not perform hidden
network calls and does not require a Besa-operated service.

## Validation and execution order

1. Validate the Action Envelope and reject expiration or malformed fields.
2. Resolve the Action Capability, then verify it at a fresh post-resolution
   time against the configured trust store.
3. Reject a cryptographically valid signed deny before the handler runs.
4. Validate a supplied delegation chain and require its chain hash to match the
   capability when delegation is required or bound by the capability.
5. Consume the replay key derived from the action hash and nonce.
6. Recheck capability expiry and delegation after the asynchronous replay-store
   call, immediately before recording `startedAt` and invoking the handler.
7. Invoke the handler only after all prior checks succeed.
8. Sign and append success evidence. If the handler throws, sign and append
   failure evidence containing only the error type, then throw
   `BesaRuntimeError` with `ACTION_HANDLER_FAILED`.

Expiry is an admission-to-handler-start condition, not a lease over an
arbitrary asynchronous handler. The receiver checks the action, capability,
authority, delegation, and applicable policy immediately before invoking the
handler. If `expiresAt` passes after invocation, the runtime does not cancel or
roll back work already in progress; it records the eventual handler result.
Handlers that defer a consequential side effect, perform multiple effects, or
queue work must enforce their own deadline/cancellation and reauthorize at
each side-effect boundary. A downstream resource version or transaction check
is still needed for mutable state.

Validity checks use the configured runtime clock (`clock`) or the process wall
clock. Timestamps are canonical UTC and the boundary is strict: an artifact is
inactive when `now >= expiresAt`; Besa applies no clock-skew grace period and
does not provide a trusted-time service or clock-health monitor. Issuers and
executors in a distributed deployment therefore need synchronized, monitored
clocks and must fail closed when trustworthy time is unavailable. The
PostgreSQL replay adapter receives the executor's checked time; it does not
replace it with database time.

Revocation checks use the receiver trust material available at each verification
point. Besa does not poll upstream identity providers or distribute revocations
automatically. Revocation freshness is bounded by the deployment's trust-store
update mechanism and upstream authority-normalization policy; offline
verification can establish only the trust snapshot supplied to it.

If a successful handler result cannot be timestamped, canonically hashed, or
signed, the runtime reports `EVIDENCE_CREATION_FAILED`; it does not create a
false handler-failure record. If evidence append fails, the runtime reports
`EVIDENCE_RECORD_FAILED`. In either case the external side effect may already
have happened; callers must treat this as an operational incident, not retry
the action blindly.

## Replay model

`PostgresReplayStore` is an optional shared-store adapter for deployments
whose executors use one PostgreSQL primary. It is exported by the SDK but does
not add a PostgreSQL driver to BESA's runtime dependencies; inject a trusted
pool implementing `connect()` (for example, `Pool` from `pg`) and call
`await store.initialize()` before admitting traffic. For each claim, BESA
checks out one client, starts a transaction, performs the unique insert, and
returns `consumed` only after that transaction's `COMMIT` resolves. Do not pass
a transaction-scoped client or a query proxy that does not provide an isolated
connection. Provision the fixed table
once using `POSTGRES_REPLAY_SCHEMA_SQL` with a migration principal; runtime
initialization only checks that the table is present and does not issue DDL.
The callback constructor from an earlier pre-release draft was not shipped.
The released 1.4.0 SDK accepts the application pool directly, as shown below;
callers upgrading from 1.3.0 should use this constructor.
All executors must target
the same authoritative primary and use the same stable namespace for a given
security domain. Its primary key and one `INSERT ... ON CONFLICT DO NOTHING`
statement provide the atomic winner. Connection errors, failed/ambiguous
`COMMIT`, and ambiguous database results fail closed; an ambiguous commit may
leave the nonce spent even though the executor does not run. The integration
test uses separate Node processes and a pinned
local PostgreSQL container: `npm run test:replay:postgres`.

Provision the schema once using a migration principal (the SQL is static and
contains no caller input):

```ts
import { POSTGRES_REPLAY_SCHEMA_SQL } from "@dorigjo/besa";

await migrationPool.query(POSTGRES_REPLAY_SCHEMA_SQL);
```

Minimal runtime wiring (install `pg` in the application, not in BESA):

```ts
import { readFileSync } from "node:fs";
import { Pool } from "pg";
import { PostgresReplayStore } from "@dorigjo/besa";

const pool = new Pool({
  connectionString: process.env.BESA_REPLAY_DATABASE_URL,
  ssl: { ca: readFileSync(process.env.BESA_REPLAY_CA_FILE!), rejectUnauthorized: true },
});
const replayStore = new PostgresReplayStore(pool, { namespace: "payments-prod" });
await replayStore.initialize();
// Pass replayStore into withBesaExecutor; close the pool during shutdown.
```

Give the runtime role only the insert permission and the narrow column reads
needed by the unique conflict target and returned digest; keep migration/DDL
rights separate. The role should have no unrelated database privileges.

This guarantee depends on the operator's database configuration: use durable
storage with `fsync=on`, `synchronous_commit=on`, authenticated TLS connections
with certificate verification, restricted table privileges, and synchronous
replication/failover if claims must survive primary loss. Asynchronous replica
promotion can lose an acknowledged claim and permit replay. Do not use a
read-replica, eventually consistent proxy, or per-process database. Namespace
separation is operator-configured and does not replace tenant authorization.
Rows are deliberately not deleted by the adapter; an operator-managed retention
process must not remove claims before the corresponding admission can no longer
be presented. A crash after claim commit but before/during the external action
spends the nonce without proving completion. This is at-most-once admission,
not exactly-once side effects; use destination idempotency/transactions where
needed. The local FileReplayStore remains appropriate for one trusted local
filesystem, while in-memory storage is limited to one process lifetime.

The nonce is cryptographically bound to the action but that alone is not
global replay prevention.

| Store | Runtime mode | Guarantee |
|---|---|---|
| `VerificationOnlyReplayStore` | `detect-only` | Reports that one-time use is not enforced. Useful only when external controls own replay handling. |
| `InMemoryReplayStore` | `enforce` | Atomic one-time consumption within one process until expiry. It is bounded and fails closed at capacity. It does not survive restart or coordinate hosts. |
| `FileReplayStore` | `enforce` | Exclusive persisted claim across processes sharing one trusted local directory; survives process restart. Strict default requires file and directory fsync support. Not distributed or an execution-result cache. |
| `PostgresReplayStore` | `enforce` | Atomic single-winner claim across processes using the same PostgreSQL primary and namespace. HA durability depends on synchronous replication and storage configuration. Not exactly-once execution. |
| Other customer-provided `ReplayStore` | `enforce` | May implement alternative durable or distributed semantics. Its atomicity, availability, durability, and access control are customer responsibilities. |

When `replayRequirement` is `enforce`, any store that cannot atomically consume
the key fails closed before the handler executes. Do not represent a
verification-only store as global replay protection.

`new FileReplayStore(directory)` uses `durability: "power-loss"`: it checks
non-symlink directory ancestry, syncs directory ancestry, exclusively creates a
domain-separated hashed claim, fsyncs the file and then the directory before
returning `consumed`. Unsupported directory fsync (including Windows), permission,
disk or storage failures return `unavailable`; there is no implicit downgrade.
`{ durability: "process" }` explicitly omits directory fsync and cannot promise
survival of OS crash/power loss. Actual power-loss durability depends on the
filesystem/hardware honoring fsync; this adapter does not certify that stack.

Empty/partial claims remain spent, including after uncertain failure. Expired
claims are not automatically deleted. Preserve this private state, restrict
writer access and manage capacity/retention outside the core. Deleting/restoring
claims can re-enable execution. Do not use this adapter on NFS, independent hosts,
ephemeral serverless storage or a directory an untrusted actor can replace.
Use a deployment-specific durable transactional provider for those environments.

## Evidence and logs

`ActionEvidenceV1` links the exact Action Envelope, allow capability, optional
legacy receipt hash, hash of the supplied execution result, executor ID,
recorder ID, timestamps, and recorder signature. An independent verifier can
prove that those supplied values link and were signed by a trusted recorder.

It cannot prove a bank transfer, database deletion, deployment, or other
outside-world effect happened unless the recorder is independently trusted to
observe that effect. The executor and recorder should be separated when a
stronger evidence boundary matters.

`AppendOnlyEvidenceLog` writes canonical JSONL records, serializes appends in
one process, rejects symlink/non-regular targets, uses no-follow where the
platform supports it, caps one record at 1 MiB, and fsyncs each append. It is
not an immutable ledger, a cross-process lock, a retention system, or a remote
durable store. Rotate, retain, back up, and independently protect logs in the
deployment environment.

The log fsyncs file contents but does not fsync newly created parent directory
entries. If admission persistence must survive power loss, pre-provision and sync
the directory/log or supply a sink with that stronger commit contract. Append
completion alone cannot establish durability beyond the sink implementation.

## MCP reference point

Use [`examples/consequential-mcp-middleware.ts`](../examples/consequential-mcp-middleware.ts)
after normal MCP authentication and immediately before the privileged tool. It
derives `requestHash` from the exact MCP arguments, so an authenticated call to
one tool or parameter set cannot reuse a capability for another.

Authentication answers who reached the MCP service. Besa answers whether the
specific high-consequence action and constraints presented to the tool were
authorized. Neither replaces the other.

## Legacy HTTP attestation

`POST /v1/admit` remains available from `besa serve --trust ...` for v1.0
manifest/tool admission. It issues a signed, non-consuming
`AdmissionAttestation`; it is not an execution receipt and does not provide
distributed budget enforcement. New consequential-action integrations should
use `ActionEnvelopeV1`, `ActionCapabilityV1`, `ActionEvidenceV1`, and the
runtime described here.
