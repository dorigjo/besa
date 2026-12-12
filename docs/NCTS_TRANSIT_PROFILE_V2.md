# NCTS Transit Submission Profile V2

Status: local, receiver-enforced submission-intent profile on draft PR #101. It is not an NCTS connector or an official NCTS payload validator.

The profile composes with the receiver-pinned operation-profile and pre-execution runtimes. It binds a `ncts.transit.submit` operation to a transit declaration reference, NCTS phase (P5/P6), T1/T2/T2F procedure code, holder, declarant, departure and destination customs-office references, guarantee reference, and a canonical digest of the submitted declaration payload. The receiver pins tenant, filing entity, audience, destination and jurisdiction. Existing BESA policy, authenticated authority, configured delegation, expiry and enforced replay checks remain in force. A receiver must require delegation in its action policy when the filing principal acts for a different holder.

The profile requires receiver-verified `transit-guarantee-coverage` and `transit-filing-authority` evidence. Evidence labels and signatures alone do not prove guarantee validity or legal authority; the receiver's `verifyEvidence` callback must resolve and validate those claims against receiver-owned trust. A configured domain validator runs before admission and again inside the protected handler boundary. Exceptions and negative results fail closed.

## Regulatory and technical boundary

The Union Customs Code requires a guarantee unless an exception applies and makes the holder responsible for presentation and compliance obligations. See [Regulation (EU) No 952/2013, Articles 89 and 233](https://eur-lex.europa.eu/eli/reg/2013/952/oj/eng). The Commission's [NCTS overview](https://taxation-customs.ec.europa.eu/online-services/online-services-and-databases-customs/new-computerised-transit-system-ncts_en) describes the electronic transit process and MRN allocation after acceptance. NCTS data and national interfaces are maintained through EU customs data specifications and national systems; the UK [NCTS Trader Interface Specification](https://developer.service.hmrc.gov.uk/guides/ctc-traders-tis/documentation/phase-6-messages-types/IE015.html) is an official national implementation reference, not a universal EU schema.

This library validates a BESA pre-submission intent envelope. It does not validate the complete EUCDM/NCTS national XML or API payload, determine guarantee coverage, determine declarant eligibility, connect to NCTS, receive or authenticate IE028/MRN or rejection messages, manage amendment/cancellation lifecycle, or prove legal applicability. It does not authorize movement of goods. Authority acceptance must be established by the actual customs system through a separately authenticated integration. No official sandbox interoperability is claimed.

## Reproduction

Run `npm run build`, `npm test`, and `npm run test:regulatory:independent`. The independent Python/OpenSSL conformance path checks the profile envelope and frozen synthetic domain vector without importing the TypeScript policy engine. The protected-boundary test uses synthetic keys and evidence fixtures. It checks one allowed local handler invocation and zero invocations for malformed domain payload, evidence rejection, payload mutation and profile substitution. These are local controls, not a customs authority test.
