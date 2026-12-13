# AIRLOCK: FF-ICE Filed Flight Plan

Status: partial, receiver-enforced submission intent plus official FIXM XSD structural validation. This is not a flight-planning product, an air-traffic service integration, or a safety approval.

## Boundary

The supported action is a receiver-protected submission of an FF-ICE Filed Flight Plan (FFP). The signed receiver-pinned profile binds the GUFI, operator reference, message identifier, recipient audience, tenant, exact UTF-8 XML digest, profile version, trusted filing-authority issuer and the official schema-tree digest. Filing-authority evidence must identify the same operator as the action; lifecycle actions also bind active-plan evidence to the exact active message identifier. The generic BESA operation-profile admission additionally applies configured identity/delegation, policy, approvals, expiry and replay protection. A receiver must provide `validatePayload` for the pinned schema and must keep the actual outbound submission behind the protected handler. Missing, throwing or negative schema validation rejects admission.

The `FILED_FLIGHT_PLAN`, `FLIGHT_PLAN_UPDATE`, `FLIGHT_CANCELLATION`, and `SUBMISSION_RESPONSE` messages have separate pinned schema entry points and structural validators against the FIXM FF-ICE Message 1.1.0 templates with FIXM Core 4.3.0. The official XSD bundle is downloaded from [FIXM](https://www.fixm.aero/releases/FFICE-Msg-1.1.0/) and pinned by archive SHA-256 `c1f77b02f97272cf09d191781ee4ad933a3dfa03499089cc2455676dba5e6bf9`. The provisioner extracts only bounded local XSD members and verifies the 170-file tree digest `cf2023e52f872fb56bab71fd2fa631f9bf5b06a0b81b1d0cd93cded318557e21`. The schemas retain their embedded FIXM CCB BSD-style copyright and redistribution notices. See the [official FF-ICE template documentation](https://www.fixm.aero/releases/FFICE-Msg-1.1.0/doc/schema_documentation/ffice_templates/FficeTemplates.html).

The offline `validate_submission_response_xml` helper requires the official `SUBMISSION_RESPONSE` template, a valid response UUID, and a `referencedMessageIdentifier` equal to the expected submitted-message UUID. It recognizes FIXM's schema values `ACK`, `REJ`, and `MAN`; `ACK` means the eASP can process and act on the message, not that the flight plan was accepted or cleared. The `validate_filing_status_xml` helper requires the official `FILING_STATUS` template and correlates the response to the submitted message UUID, GUFI and operator flight-plan version. Its `ACCEPTABLE`, `NOT_ACCEPTABLE`, or `PENDING` result describes filing/route status only; it is not operational clearance. Both helpers explicitly report transport peer authentication, authority acceptance and external effect as unverified. A receiving adapter must independently authenticate the eASP transport and bind that peer to receiver-owned trust before acting on responses. No authenticated authority response is included in local fixtures.

## Protected lifecycle actions

The SDK provides separate signed operation profiles for `ffice.flightplan.update` and `ffice.flightplan.cancel`. Both bind the GUFI, operator, new message ID, exact XML digest, receiver, tenant, audience, pinned schema tree, filing-authority evidence, and trusted evidence identifying the active plan being changed. The update contract requires `operatorFlightPlanVersion` to be exactly `activePlanVersion + 1`; this follows the FIXM template documentation's version sequencing recommendation, but does not establish that the receiver's state is current. The receiver must verify active-plan evidence and must provide the exact official XSD validator for the selected schema ID before the protected outbound handler. The receiver-side schema callback must validate the exact `submissionPayload`; for lifecycle messages it should use `validate_lifecycle_payload` or an equivalent validator that additionally checks the embedded message type, GUFI and (for updates) operator flight-plan version against the bound BESA envelope. Calling only the structural `validate_message_xml` function does not establish those envelope-to-XML bindings.

These are pre-submission controls only. They do not authenticate an authority response, prove that a filing was received or accepted, or maintain the authority-side lifecycle state. A receiver must not admit an update or cancellation based only on the sender's assertions about the active plan. The lifecycle operations have their own action types and cannot be substituted for `submit`.

## Reproduce

```powershell
python -m pip install --require-hashes -r conformance/requirements-xsd.txt
./scripts/provision-fixm-ffice-schemas.ps1 -Destination "$env:TEMP/besa-fixm-ffice"
$env:BESA_FIXM_SCHEMA_ROOT = "$env:TEMP/besa-fixm-ffice"
python -B -m unittest conformance.test_fixm_official_xsd conformance.test_ffice_filed_plan
python -B conformance/validate_ffice_filed_plan.py --schema-root "$env:BESA_FIXM_SCHEMA_ROOT" --message-type FILED_FLIGHT_PLAN .\path\to\filed-flight-plan.xml
python -B conformance/validate_ffice_filed_plan.py --schema-root "$env:BESA_FIXM_SCHEMA_ROOT" --message-type FLIGHT_PLAN_UPDATE .\path\to\flight-plan-update.xml
python -B conformance/validate_ffice_filed_plan.py --schema-root "$env:BESA_FIXM_SCHEMA_ROOT" --message-type FLIGHT_CANCELLATION .\path\to\flight-cancellation.xml
```

The fixtures are synthetic. The offline validator rejects DTD/entity declarations, oversized XML, remote or out-of-tree schema imports, changed schema files and malformed or template-mismatched XML. Response fixtures also test status enum and submitted-message correlation. The schema callback must execute against the exact payload supplied to BESA; validating one document and submitting another is not an acceptable integration.

## Explicit limits

The official `SUBMISSION_RESPONSE` and `FILING_STATUS` XSDs and their message-correlation helpers are structurally tested, but BESA does not authenticate authority responses or persist authority-side lifecycle state. No EUROCONTROL NM B2B, national ANSP, eASP or other receiver connection has been exercised. There is no official sandbox account or authority credential in this worktree. No external acceptance/rejection, operational flight clearance, legal applicability, aircraft/operator eligibility, or safety decision is inferred from schema validity or BESA admission. BESA must not be inserted into a safety-critical operational flight execution path without separate aviation safety assurance and authorization.

Authority-response verification and lifecycle state remain external. A signed local receipt means only that the configured BESA receiver admitted the exact local action; it does not prove that the flight plan was transmitted, accepted, safe, or cleared.
