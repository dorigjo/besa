# EUDR V4 SOAP Admission Adapter

Status: locally implemented customer-hosted adapter boundary. It binds a validated BESA admission to an official V4 service endpoint, SOAP action, exact operation-body XML, and (when receiver-configured) `BodyIdentity`. It does not provide a SOAP stack or establish TRACES interoperability.

## Boundary

Use `withEudrV4SoapSubmissionAdmissionV2` with exactly one receiver-owned EUDR profile. The profile's official payload schema pin chooses the fixed HTTPS DDS or SD endpoint and Acceptance or Production environment. The admitted action chooses one of the six WSDL submit/amend/update/withdraw actions. The existing regulatory admission path checks the authenticated principal, tenant, audience, action, policy, approvals, replay state, exact payload digest, receiver pin, and required payload-validation callback before invoking the supplied transport.

If the receiver configures `operatorAccessBinding`, the adapter supplies a frozen V4 `BodyIdentity` descriptor whose `OperatorAccessIdentifier` is the receiver-pinned value already matched to the authenticated principal. The value is not read from a caller-selected SOAP header. Without this binding, the descriptor is `null`, consistent with the official API's single-operator behavior. A receiver serving multiple operators must configure the binding and its authenticated principal mapping.

The transport receives only the fixed endpoint, WSDL `SOAPAction`, operation name, exact validated XML operation body, and derived BodyIdentity descriptor. It must serialize the SOAP 1.1 request and must not accept a replacement endpoint or caller-controlled BodyIdentity. The operator remains responsible for a maintained SOAP serializer/client, WS-Security UsernameToken with PasswordDigest and timestamp, WebServiceClientId, TLS certificate validation, response authentication, correlation, retry/idempotency behavior, and secret handling. Credentials must not enter BESA evidence or logs.

## Reproduction

The protected-boundary regression is part of `src/tests/pre-execution.test.ts`:

```powershell
npm run build
node --test dist/tests/pre-execution.test.js dist/tests/sdk-surface.test.js
```

The test uses synthetic payloads and an injected callback. It verifies the configured Acceptance DDS endpoint, exact WSDL action, unchanged body XML, and receiver-derived `BodyIdentity`; it makes no HTTP request. The official XSD callback remains mandatory for an accepted schema-pinned request.

## Limits

The adapter descriptor is not itself a SOAP envelope or authenticated transport. A transport callback is inside the receiver's trusted computing boundary and could still disregard the descriptor; installations must keep outbound requests exclusively behind this adapter and review the transport implementation. No WS-Security implementation, authority credentials, authenticated response verifier, sandbox submission, production submission, external acceptance, legal eligibility determination, or legal compliance claim is included. A returned UUID or status is not proof of acceptance or external effect without independently authenticated response handling.

## Sources And Provenance

- [Official EUDR Operator API reference](https://acceptance.eudr.webcloud.ec.europa.eu/tracesnt/help/eudr-documentation/operator/index.html): V4 endpoints, HTTPS, WS-Security requirements, and `BodyIdentity` namespace/child semantics; accessed 2026-12-13.
- Official DDS V4 WSDL, Acceptance SHA-256 `562da9f523d55bb6cd39df23504881d7d28a61c7e1a4342655fec9cae3d9eb80`; Production SHA-256 `b421bc7394e450ab090d97ff4a2677c6bd9bc732d3f17f87f8333923f65903d9`.
- Official SD V4 WSDL, Acceptance SHA-256 `c2dc467a070f33e0899155cb685693b557531676108e8abae0fd87fdd332f699`; Production SHA-256 `b7c58dec0b045042a86e7f1aee790e087b2f49b3e97ec9f51d29ab8413fa6a2c`.
- WSDL operation names, SOAP 1.1 binding, SOAP actions, and HTTPS service addresses were inspected from these artifacts over verified HTTPS. No WSDL or credentials are bundled by this adapter.
