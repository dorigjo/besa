# NCTS Transit Submission Profile V2

Status: receiver-enforced submission-intent contract with operator-provisioned XSD 1.1 validation for the shared DDNTA 6.4.1 `CC015C` structure. The schema graph is sourced from Norwegian Customs and does not include Irish national adaptations. This is not an NCTS connector or authority integration.

The protocol profile composes with the receiver-pinned operation-profile and pre-execution runtimes. It binds a `ncts.transit.submit` operation to a transit declaration reference, NCTS phase, holder, declarant, departure and destination customs-office references, guarantee reference, and a canonical digest of the submitted declaration payload. Existing BESA policy, authenticated authority, configured delegation, expiry and enforced replay checks remain in force. A receiver must require delegation in its action policy when the filing principal acts for a different holder.

The profile requires receiver-verified `transit-guarantee-coverage` and `transit-filing-authority` evidence. Evidence labels and signatures alone do not prove guarantee validity or legal authority; the receiver's `verifyEvidence` callback must resolve and validate those claims against receiver-owned trust. A configured domain validator runs before admission and again inside the protected handler boundary. Exceptions and negative results fail closed.

## Regulatory and technical boundary

The Union Customs Code requires a guarantee unless an exception applies and makes the holder responsible for presentation and compliance obligations. See [Regulation (EU) No 952/2013, Articles 89 and 233](https://eur-lex.europa.eu/eli/reg/2013/952/oj/eng). The Commission's [NCTS overview](https://taxation-customs.ec.europa.eu/online-services/online-services-and-databases-customs/new-computerised-transit-system-ncts_en) describes the electronic transit process and MRN allocation after acceptance. Norwegian Customs publishes the shared [NCTS-P6 DDNTA development specifications](https://www.toll.no/en/corporate/transport-and-customs-warehouse/ncts--the-norwegian-customs-electronic-transit-system/documentation-and-specifications-for-development-of-ncts-software), including `DDNTA-6.4.1-v1.00`, XSD `60.4.16`, and the `CC015C` entry schema. National adaptations are not included. The repository pins the archive and six-file schema dependency graph; the archive and XSD files are not redistributed. The receiver profile remains configured for IE but is not thereby Irish-national qualified. Operators must review source licensing and third-party notices for their provisioned copy.

The commercial verifier accepts only the receiver-pinned schema ID, version, digest and `ncts.transit.submit` action. It runs the isolated, bounded Python `xmlschema` 4.3.2 XSD 1.1 validator over six operator-provisioned files whose per-file and aggregate hashes are checked before compilation. Independent `xmlschema` compilation and validation pass for the synthetic positive fixture; a changed message type is rejected. This establishes structural validity against the shared DDNTA artifact, not national Irish conformance. The separate bounded envelope parser binds NCTS6 message identity, LRN, holder, optional representative (or holder-as-declarant), departure/destination offices and one guarantee reference. Neither schema validation nor these bindings establish guarantee coverage, office/declarant eligibility, complete DDNTA business rules, legal applicability or customs acceptance. The reference does not connect to NCTS, authenticate IE028/MRN or rejection messages, manage amendment/cancellation lifecycle, authorize movement of goods, or claim sandbox interoperability.

Provision the official archive into an empty local folder and run the complete commercial-verifier tests:

```powershell
pwsh -File scripts/provision-ncts-p6-ddnta-xsd.ps1 -Destination "$env:LOCALAPPDATA\Besa\schemas\ncts-p6-ie"
$env:BESA_NCTS_P6_SCHEMA_ROOT = "$env:LOCALAPPDATA\Besa\schemas\ncts-p6-ie"
$env:BESA_NCTS_P6_PYTHON = "C:\\path\\to\\isolated-xmlschema-4.3.2\\python.exe"
npm run test:commercial-verifier
```

The provisioner has a bounded HTTPS download with TLS verification and redirects disabled, a pinned archive SHA-256, strict six-file allowlisting, per-file/bundle digests, bounded extraction and create-new output. Install `xmlschema==4.3.2` in an isolated Python environment and set `BESA_NCTS_P6_PYTHON` to that interpreter. The synthetic P6 fixture is not a real declaration. Missing tools, schema files, incompatible validator versions, timeouts and schema errors fail closed; there is no envelope-only fallback when the receiver requires this schema.

## Reproduction

Run `npm run build`, `npm test`, and `npm run test:regulatory:independent`. The independent Python/OpenSSL conformance path checks the profile envelope and frozen synthetic domain vector without importing the TypeScript policy engine. The bounded field-binding tests use synthetic data, but do not claim independent official XSD validation. The core pre-execution boundary tests remain local controls, not a customs authority test.
