"""Independent checks for BESA-defined CHED, EPREL and DIWASS intent bindings.

These are not official agency schema validators or interoperability tests.
"""
import hashlib
import json
import re
import unittest
from datetime import datetime

ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
HEX = re.compile(r"^[a-f0-9]{64}$")
UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def request_digest(value):
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True,
                     allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"besa:request:v1\0" + raw).hexdigest()


def valid_ched(payload, attributes, evidence, request):
    keys = {"version", "part", "chedType", "operatorReference", "notificationReference",
            "consignmentReference", "bcpReference", "plannedArrivalAt", "notificationPayload", "notificationDigest"}
    try:
        arrival = datetime.strptime(payload["plannedArrivalAt"], "%Y-%m-%dT%H:%M:%S.%fZ")
        now = datetime.strptime(request["verificationTime"], "%Y-%m-%dT%H:%M:%S.%fZ")
        arrival_valid = arrival.isoformat(timespec="milliseconds") + "Z" == payload["plannedArrivalAt"] and now < arrival
    except (KeyError, TypeError, ValueError):
        arrival_valid = False
    payload_data = payload.get("notificationPayload") if isinstance(payload, dict) else None
    return (isinstance(payload, dict) and set(payload) == keys and payload["version"] == 1 and payload["part"] == "I" and
            payload["chedType"] in {"CHED-A", "CHED-P", "CHED-PP", "CHED-D"} and
            all(ID.fullmatch(payload[k] or "") for k in ("operatorReference", "notificationReference", "consignmentReference", "bcpReference")) and
            arrival_valid and isinstance(payload_data, dict) and payload_data.get("plannedArrivalAt") == payload["plannedArrivalAt"] and
            HEX.fullmatch(payload["notificationDigest"] or "") and request_digest(payload["notificationPayload"]) == payload["notificationDigest"] and
            any(e.get("kind") == "ched-consignment-document" and e.get("reference") == payload["consignmentReference"] and
                e.get("digest") == payload["notificationDigest"] for e in evidence) and
            attributes == {k: payload[k] for k in ("operatorReference", "notificationReference", "consignmentReference", "bcpReference", "chedType", "plannedArrivalAt")} and
            {k: request[k] for k in ("tool", "operation", "resource")} ==
            {"tool": "ched.notification", "operation": "submit", "resource": f"consignment:{payload['consignmentReference']}"})


def valid_eprel(payload, attributes, evidence, request):
    keys = {"version", "operationType", "supplierReference", "modelIdentifier", "modelVersion",
            "technicalDocumentationDigest", "modelPayload", "modelPayloadDigest"}
    return (isinstance(payload, dict) and set(payload) == keys and payload["version"] == 1 and
            payload["operationType"] in {"PREREGISTER_PRODUCT_MODEL", "REGISTER_PRODUCT_MODEL", "UPDATE_PRODUCT_MODEL",
                                          "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET"} and
            all(ID.fullmatch(payload[k] or "") for k in ("supplierReference", "modelIdentifier", "modelVersion")) and
            HEX.fullmatch(payload["technicalDocumentationDigest"] or "") and HEX.fullmatch(payload["modelPayloadDigest"] or "") and
            request_digest(payload["modelPayload"]) == payload["modelPayloadDigest"] and
            any(e.get("kind") == "eprel-product-evidence" and e.get("reference") == payload["modelIdentifier"] and
                e.get("digest") == payload["technicalDocumentationDigest"] for e in evidence) and
            attributes == {k: payload[k] for k in ("supplierReference", "modelIdentifier", "modelVersion", "operationType", "technicalDocumentationDigest")} and
            request == {"tool": "eprel.model", "operation": "register", "resource": f"product-model:{payload['modelIdentifier']}"})


def valid_diwass(payload, attributes, evidence, request):
    keys = {"version", "facilityReference", "movementDocumentReference", "receiptReference",
            "receivedAt", "receiptStatus", "documentDigest", "receiptAttestationDigest"}
    if not isinstance(payload, dict) or set(payload) != keys:
        return False
    try:
        parsed = __import__("datetime").datetime.strptime(payload["receivedAt"], "%Y-%m-%dT%H:%M:%S.%fZ")
        now = __import__("datetime").datetime.strptime(request["verificationTime"], "%Y-%m-%dT%H:%M:%S.%fZ")
        time_valid = parsed.isoformat(timespec="milliseconds") + "Z" == payload["receivedAt"] and parsed <= now
    except (KeyError, TypeError, ValueError):
        time_valid = False
    claim = {key: value for key, value in payload.items() if key != "receiptAttestationDigest"}
    attestation_digest = request_digest(claim)
    return (payload["version"] == 1 and payload["receiptAttestationDigest"] == attestation_digest and
            all(ID.fullmatch(payload[k] or "") for k in ("facilityReference", "movementDocumentReference", "receiptReference")) and
            time_valid and payload["receiptStatus"] in {"received", "partially-received", "not-received"} and
            HEX.fullmatch(payload["documentDigest"] or "") and
            any(e.get("kind") == "diwass-movement-document" and e.get("reference") == payload["movementDocumentReference"] and
                e.get("digest") == payload["documentDigest"] for e in evidence) and
            any(e.get("kind") == "diwass-receipt-attestation" and e.get("reference") == payload["receiptReference"] and
                e.get("digest") == attestation_digest for e in evidence) and
            attributes == {k: payload[k] for k in ("facilityReference", "movementDocumentReference", "receiptReference", "receivedAt", "receiptStatus")} and
            {k: request[k] for k in ("tool", "operation", "resource")} ==
            {"tool": "diwass.receipt", "operation": "confirm", "resource": f"waste-movement:{payload['movementDocumentReference']}"})


class TestTop10DomainProfiles(unittest.TestCase):
    def test_ched_accepts_bound_part_one_only(self):
        arrival = "2026-12-13T10:00:00.000Z"
        data = {"version": 1, "part": "I", "chedType": "CHED-P", "operatorReference": "operator-1",
                "notificationReference": "notice-1", "consignmentReference": "CN-1", "bcpReference": "DE123",
                "plannedArrivalAt": arrival, "notificationPayload": {"synthetic": True, "plannedArrivalAt": arrival}, "notificationDigest": ""}
        data["notificationDigest"] = request_digest(data["notificationPayload"])
        attrs = {k: data[k] for k in ("operatorReference", "notificationReference", "consignmentReference", "bcpReference", "chedType", "plannedArrivalAt")}
        evidence = [{"kind": "ched-consignment-document", "reference": "CN-1", "digest": data["notificationDigest"]}]
        req = {"tool": "ched.notification", "operation": "submit", "resource": "consignment:CN-1",
               "verificationTime": "2026-12-12T10:00:00.000Z"}
        self.assertTrue(valid_ched(data, attrs, evidence, req))
        for field, value in (("part", "II"), ("bcpReference", "FR999"), ("notificationDigest", "f" * 64)):
            changed = dict(data, **{field: value})
            self.assertFalse(valid_ched(changed, attrs, evidence, req))
        self.assertFalse(valid_ched(dict(data, plannedArrivalAt="2026-12-12T10:00:00.000Z"), attrs, evidence, req))
        self.assertFalse(valid_ched(data, attrs, evidence, dict(req, verificationTime="2026-12-13T10:00:00.000Z")))

    def test_eprel_payload_and_document_digest_are_bound(self):
        model = {"synthetic": True, "energyClass": "A"}
        data = {"version": 1, "operationType": "REGISTER_PRODUCT_MODEL", "supplierReference": "supplier-1", "modelIdentifier": "MODEL-1",
                "modelVersion": "1", "technicalDocumentationDigest": "b" * 64, "modelPayload": model,
                "modelPayloadDigest": request_digest(model)}
        attrs = {k: data[k] for k in ("supplierReference", "modelIdentifier", "modelVersion", "operationType", "technicalDocumentationDigest")}
        evidence = [{"kind": "eprel-product-evidence", "reference": "MODEL-1", "digest": "b" * 64}]
        req = {"tool": "eprel.model", "operation": "register", "resource": "product-model:MODEL-1"}
        self.assertTrue(valid_eprel(data, attrs, evidence, req))
        self.assertFalse(valid_eprel(dict(data, modelPayloadDigest="c" * 64), attrs, evidence, req))
        self.assertFalse(valid_eprel(dict(data, operationType="PUBLISH_PRODUCT_MODEL"), attrs, evidence, req))
        self.assertFalse(valid_eprel(data, attrs, evidence, dict(req, resource="product-model:other")))

    def test_diwass_event_time_and_movement_evidence_are_bound(self):
        data = {"version": 1, "facilityReference": "facility-1", "movementDocumentReference": "movement-1",
                "receiptReference": "receipt-1", "receivedAt": "2026-12-12T10:30:00.000Z",
                "receiptStatus": "received", "documentDigest": "d" * 64}
        data["receiptAttestationDigest"] = request_digest(data)
        attrs = {k: data[k] for k in ("facilityReference", "movementDocumentReference", "receiptReference", "receivedAt", "receiptStatus")}
        evidence = [{"kind": "diwass-movement-document", "reference": "movement-1", "digest": "d" * 64},
                    {"kind": "diwass-receipt-attestation", "reference": "receipt-1",
                     "digest": data["receiptAttestationDigest"]}]
        req = {"tool": "diwass.receipt", "operation": "confirm", "resource": "waste-movement:movement-1",
               "verificationTime": "2026-12-12T11:00:00.000Z"}
        self.assertTrue(valid_diwass(data, attrs, evidence, req))
        self.assertFalse(valid_diwass(dict(data, receivedAt="2026-12-12"), attrs, evidence, req))
        self.assertFalse(valid_diwass(data, attrs, evidence, dict(req, verificationTime="2026-12-12T10:29:59.999Z")))
        self.assertFalse(valid_diwass(data, attrs, [{**evidence[0], "digest": "e" * 64}], req))
        self.assertFalse(valid_diwass(data, attrs, evidence, dict(req, resource="waste-movement:other")))
        changed = dict(data, receiptStatus="not-received")
        self.assertFalse(valid_diwass(changed, attrs, evidence, req))


if __name__ == "__main__":
    unittest.main()
