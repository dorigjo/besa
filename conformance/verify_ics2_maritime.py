"""Independent local-envelope verifier for the BESA ICS2 Maritime profile.

This module does not validate the official ICS2 schemas or authenticate evidence by itself.
"""

import re

try:
    from .verify_regulatory_v2 import digest
except ImportError:
    from verify_regulatory_v2 import digest

ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
EORI = re.compile(r"^[A-Z]{2}[A-Z0-9]{1,15}$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
FIELDS = {"version", "transportMode", "filingMode", "filingLevel", "ensReference",
          "transportContractReference", "consignmentReference", "carrierEori", "filerEori",
          "nextFilerEori", "declarationPayload", "declarationPayloadDigest"}
ATTRS = {"ensReference", "transportContractReference", "consignmentReference", "carrierEori",
         "filerEori", "filingMode", "filingLevel", "nextFilerEori"}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def verify_ics2_maritime(payload, attributes, evidence, request, receiver):
    require(isinstance(payload, dict) and set(payload) == FIELDS and payload.get("version") == 1 and
            payload.get("transportMode") == "maritime", "ICS2_MARITIME_FIELDS_INVALID")
    require(payload["filingMode"] == "partial" and payload["filingLevel"] in ("master", "house"),
            "ICS2_MARITIME_FILING_CLASS_INVALID")
    for field in ("ensReference", "transportContractReference", "consignmentReference"):
        require(isinstance(payload[field], str) and ID.fullmatch(payload[field]), "ICS2_MARITIME_REFERENCE_INVALID")
    for field in ("carrierEori", "filerEori"):
        require(isinstance(payload[field], str) and EORI.fullmatch(payload[field]), "ICS2_MARITIME_EORI_INVALID")
    next_filer = payload["nextFilerEori"]
    require(next_filer is None or (isinstance(next_filer, str) and EORI.fullmatch(next_filer)),
            "ICS2_MARITIME_NEXT_FILER_INVALID")
    require(payload["filerEori"] != next_filer, "ICS2_MARITIME_PARTIAL_FILER_INVALID")
    require(isinstance(payload["declarationPayloadDigest"], str) and
            SHA256.fullmatch(payload["declarationPayloadDigest"]) and
            payload["declarationPayloadDigest"] == digest("besa:request:v1", payload["declarationPayload"]),
            "ICS2_MARITIME_PAYLOAD_DIGEST_MISMATCH")
    require(isinstance(attributes, dict) and set(attributes) == ATTRS and
            all(attributes[key] == ("none" if key == "nextFilerEori" and payload[key] is None else payload[key])
                for key in ATTRS), "ICS2_MARITIME_INTENT_MISMATCH")
    require(isinstance(request, dict) and isinstance(request.get("action"), dict), "ICS2_MARITIME_REQUEST_INVALID")
    action = request["action"]
    require(action.get("tool") == "ics2.maritime.ens" and action.get("operation") == "submit" and
            action.get("resource") == "ens:" + payload["ensReference"], "ICS2_MARITIME_ACTION_MISMATCH")
    context = request.get("context")
    require(isinstance(context, dict) and isinstance(receiver, dict) and
            receiver.get("entityReference") == payload["filerEori"] and
            receiver.get("jurisdiction") == "EU" and receiver.get("audience") == request.get("audience") and
            receiver.get("tenantId") == context.get("tenantId"), "ICS2_MARITIME_RECEIVER_MISMATCH")
    require(isinstance(evidence, list) and len(evidence) == 2, "ICS2_MARITIME_EVIDENCE_INVALID")
    seen = set()
    expected_references = {
        "ens-filing-authority": payload["filerEori"],
        "multiple-filing-arrangement": payload["transportContractReference"],
    }
    for item in evidence:
        require(isinstance(item, dict) and set(item) == {"kind", "issuerId", "reference", "digest"},
                "ICS2_MARITIME_EVIDENCE_INVALID")
        kind = item["kind"]
        issuer = receiver.get("filingAuthorityIssuerId") if kind == "ens-filing-authority" else (
            receiver.get("arrangementIssuerId") if kind == "multiple-filing-arrangement" else None)
        require(kind not in seen and issuer is not None and item["issuerId"] == issuer and
                isinstance(item["reference"], str) and ID.fullmatch(item["reference"]) and
                item["reference"] == expected_references[kind] and
                isinstance(item["digest"], str) and SHA256.fullmatch(item["digest"]),
                "ICS2_MARITIME_EVIDENCE_BINDING_INVALID")
        seen.add(kind)
    require("ens-filing-authority" in seen, "ICS2_MARITIME_FILING_AUTHORITY_REQUIRED")
    require("multiple-filing-arrangement" in seen, "ICS2_MARITIME_ARRANGEMENT_REQUIRED")
    return {"valid": True, "officialSchemaValidated": False,
            "customsAcceptanceVerified": False, "legalApplicabilityVerified": False}
