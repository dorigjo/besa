# EUDR Operator API V4 Schema Snapshots

These are unchanged XSD response bodies retrieved on 2026-12-11 from the European Commission EUDR Operator API's public `?xsd=1..7` endpoints. They are grouped by API service and endpoint environment because Acceptance and Production are not identical.

Official documentation: <https://acceptance.eudr.webcloud.ec.europa.eu/tracesnt/help/eudr-documentation/operator/index.html>

| Service | Environment | Bundle SHA-256 |
|---|---|---|
| EUDRDueDiligenceStatementServiceV4 | Acceptance | `33c74e21a0eacfe0fe442333b3f5199620a73c6ce3ae206348a57769ef33c888` |
| EUDRDueDiligenceStatementServiceV4 | Production | `816af5a0e7d0d129e107059bd0d7d7b40f12a2911dad8b7a457e7b501e49704b` |
| EUDRSimplifiedDeclarationServiceV4 | Acceptance | `8f30b1d2d6dbfa3ea3a64d5f9307d1ec91b9a1808f4222f00252708eb3a0a93a` |
| EUDRSimplifiedDeclarationServiceV4 | Production | `13469ff1dae054b5240b395540eb9788adfab652c93bdb57cc6e14fe41c30231` |

Each bundle digest is SHA-256 over sorted lines formatted as `<schema-number> NUL <individual-XSD-SHA-256>`, joined with LF. Individual response-body hashes are recorded in `docs/REGULATORY_PROFILE_READINESS_V2.json` and checked by `scripts/verify-eudr-schema-snapshots.mjs`.

Re-fetch and verify from the official endpoints with normal TLS validation and redirect rejection:

```powershell
node --use-system-ca scripts/extract-eudr-v4-schema-snapshots.mjs
```

To create absent snapshots in a clean checkout:

```powershell
node scripts/extract-eudr-v4-schema-snapshots.mjs --write
```

The writer refuses to overwrite an existing file with different bytes. The European Commission [legal notice](https://commission.europa.eu/legal-notice_en) describes the default reuse policy for EU-owned content; no EUDR schema-specific license notice was identified in the API documentation at retrieval time. This notice preserves source attribution and records that no separate legal-rights determination has been performed. The schemas are not endorsed by the Commission.

The snapshots validate the documented request-body XML structure only. They are not a SOAP client, legal applicability decision, due-diligence assessment, official status/acknowledgement verifier, or proof of compliance or authority acceptance.
