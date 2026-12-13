# DOSE: EudraVigilance ICSR Submission

Status: partial receiver-enforced ICSR submission intent with locally verified ICH E2B(R3) v1.11 schema validation. EMA regional rule completeness, EudraVigilance gateway qualification, authority acceptance, clinical validity, and production interoperability are not established.

## Protected Boundary

The supported operation is the receiver-controlled submission of one ICSR XML message. The receiver-pinned profile binds the reporting organization, EEA destination, C.1.1 case reference, message identifier, exact XML digest, profile/schema version, and trusted sender-authority evidence whose subject reference must equal the reporting organization. Generic BESA admission supplies the configured principal/delegation, action policy, expiry, approvals, and replay checks. Receivers must run the pinned schema and any applicable regional validation in the mandatory payload-validation callback before the protected outbound handler.

The validator provisions the public ICH E2B(R3) Implementation Package 1.11 (published January 2026), checks the 167-file XSD tree digest, blocks external schema resolution, and validates both ICSR and acknowledgement reference instances. The independent bounded XML contract verifier also requires the inner N.2.r.1 message identifier and C.1.1 case identifier to match the admission envelope; the operator-provisioned XSD helper binds those identifiers alongside sender and receiver. This is structural/binding validation, not authenticated response or authority acceptance. The included EMA EU ICSR Implementation Guide remains a regional rules overlay and is not fully implemented here. The old EMA schema URL printed in the guide currently returns HTTP 404; the implementation therefore uses the current ICH-published package and does not claim EMA-specific XSD validation.

## Provision and Test

```powershell
./scripts/provision-ich-e2br3-schemas.ps1 -Destination "$env:TEMP/besa-ich-e2br3"
$env:BESA_ICH_E2BR3_SCHEMA_ROOT = "$env:TEMP/besa-ich-e2br3/schemas"
$env:BESA_ICH_E2BR3_PACKAGE = "$env:TEMP/besa-ich-e2br3/ICH_E2B_R3_1.11.zip"
python -m pip install --require-hashes -r conformance/requirements-xsd.txt
python -B -m unittest conformance.test_eudravigilance_official_xsd conformance.test_eudravigilance_icsr
```

The test uses the ICH-published reference instances directly from the locally provisioned archive and does not copy them into the repository or log their clinical contents. Synthetic envelope tests are separate from official schema tests.

## Limits

ICH XSD validity is structural validation, not a complete EU submission validation. The implementation does not validate MedDRA/EDQM terminology releases, all EMA business rules, reporter eligibility, case accuracy, reporting deadlines, authorization validity at EMA, EudraVigilance acknowledgements, EMA XCOMP/QAT completion, or production acceptance. An acknowledgement-shaped XML document is not authenticated authority evidence. Do not place patient data or raw ICSR XML in receipts, logs, test output, or BESA commercial storage. No patient case data is committed in this implementation.

## Sources

- [ICH E2B(R3) Implementation Guide and package downloads](https://ich.org/guidelines-products/estri/ich-e2br3-implementation-guide-and-qa/)
- [EMA EU ICSR Implementation Guide](https://www.ema.europa.eu/en/documents/regulatory-procedural-guideline/european-union-individual-case-safety-report-icsr-implementation-guide_en.pdf)
- [EMA EudraVigilance electronic reporting and QAT process](https://www.ema.europa.eu/en/human-regulatory-overview/research-development/pharmacovigilance-research-development/eudravigilance/eudravigilance-electronic-reporting)
