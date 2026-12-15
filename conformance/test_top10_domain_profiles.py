"""Independent checks for BESA-defined CHED, EPREL and DIWASS intent bindings.

These are not official agency schema validators or interoperability tests.
"""
import hashlib
import json
import re
import unittest
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
HEX = re.compile(r"^[a-f0-9]{64}$")
UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def request_digest(value):
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True,
                     allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"besa:request:v1\0" + raw).hexdigest()


def valid_ched(payload, attributes, evidence, request, notice_policy=None):
    keys = {"version", "part", "chedType", "operatorReference", "notificationReference",
            "consignmentReference", "consignmentDocumentDigest", "bcpReference", "plannedArrivalAt",
            "notificationPayload", "notificationDigest"}
    try:
        arrival = datetime.strptime(payload["plannedArrivalAt"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        now = datetime.strptime(request["verificationTime"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        policy_keys = {"policyVersion", "rule", "calendarId", "timeZone", "submissionCutoffLocalTime",
                       "workingWeekdays", "holidays", "minimumWorkingDaysBefore"}
        valid_policy = (isinstance(notice_policy, dict) and set(notice_policy) == policy_keys and
                        isinstance(notice_policy["policyVersion"], str) and
                        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}", notice_policy["policyVersion"]) and
                        notice_policy["rule"] == "EU_2019_1013_ART1_1" and
                        isinstance(notice_policy["calendarId"], str) and ID.fullmatch(notice_policy["calendarId"]) and
                        isinstance(notice_policy["submissionCutoffLocalTime"], str) and
                        re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", notice_policy["submissionCutoffLocalTime"]) and
                        isinstance(notice_policy["workingWeekdays"], list) and
                        1 <= len(notice_policy["workingWeekdays"]) <= 7 and
                        all(isinstance(day, int) and not isinstance(day, bool) and 0 <= day <= 6
                            for day in notice_policy["workingWeekdays"]) and
                        len(set(notice_policy["workingWeekdays"])) == len(notice_policy["workingWeekdays"]) and
                        isinstance(notice_policy["holidays"], list) and len(notice_policy["holidays"]) <= 5000 and
                        all(isinstance(day, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) and
                            datetime.strptime(day, "%Y-%m-%d").date().isoformat() == day
                            for day in notice_policy["holidays"]) and
                        len(set(notice_policy["holidays"])) == len(notice_policy["holidays"]) and
                        isinstance(notice_policy["minimumWorkingDaysBefore"], int) and
                        not isinstance(notice_policy["minimumWorkingDaysBefore"], bool) and
                        1 <= notice_policy["minimumWorkingDaysBefore"] <= 10)
        zone = (timezone.utc if notice_policy["timeZone"] in {"UTC", "Etc/UTC"} else ZoneInfo(notice_policy["timeZone"])) if valid_policy else None
        arrival_valid = (arrival.isoformat(timespec="milliseconds").replace("+00:00", "Z") == payload["plannedArrivalAt"]
                         and now < arrival and valid_policy)
        if arrival_valid:
            workdays = set(notice_policy["workingWeekdays"])
            holidays = set(notice_policy["holidays"])
            current_day = now.astimezone(zone).date()
            arrival_day = arrival.astimezone(zone).date()
            submission_day = current_day
            before_cutoff = now.astimezone(zone).strftime("%H:%M:%S") <= f"{notice_policy['submissionCutoffLocalTime']}:00"
            count = 0
            scanned = 0
            while current_day < arrival_day and scanned < 370 and count < notice_policy["minimumWorkingDaysBefore"]:
                if ((current_day.weekday() + 1) % 7 in workdays and current_day.isoformat() not in holidays and
                        (current_day != submission_day or before_cutoff)):
                    count += 1
                current_day += timedelta(days=1)
                scanned += 1
            arrival_valid = count >= notice_policy["minimumWorkingDaysBefore"]
    except (KeyError, TypeError, ValueError, ZoneInfoNotFoundError):
        arrival_valid = False
    payload_data = payload.get("notificationPayload") if isinstance(payload, dict) else None
    return (isinstance(payload, dict) and set(payload) == keys and payload["version"] == 3 and payload["part"] == "I" and
            payload["chedType"] in {"CHED-A", "CHED-P", "CHED-PP", "CHED-D"} and
            all(ID.fullmatch(payload[k] or "") for k in ("operatorReference", "notificationReference", "consignmentReference", "bcpReference")) and
            arrival_valid and isinstance(payload_data, dict) and payload_data.get("part") == payload["part"] and
            payload_data.get("chedType") == payload["chedType"] and
            payload_data.get("operatorReference") == payload["operatorReference"] and
            payload_data.get("consignmentReference") == payload["consignmentReference"] and
            payload_data.get("bcpReference") == payload["bcpReference"] and
            payload_data.get("plannedArrivalAt") == payload["plannedArrivalAt"] and
            HEX.fullmatch(payload["consignmentDocumentDigest"] or "") and
            HEX.fullmatch(payload["notificationDigest"] or "") and request_digest(payload["notificationPayload"]) == payload["notificationDigest"] and
            any(e.get("kind") == "ched-submission-authority" and
                e.get("reference") == payload["operatorReference"] for e in evidence) and
            any(e.get("kind") == "ched-consignment-document" and e.get("reference") == payload["consignmentReference"] and
                e.get("digest") == payload["consignmentDocumentDigest"] for e in evidence) and
            attributes == {k: payload[k] for k in ("operatorReference", "notificationReference", "consignmentReference",
                "consignmentDocumentDigest", "bcpReference", "chedType", "plannedArrivalAt")} and
            {k: request[k] for k in ("tool", "operation", "resource")} ==
            {"tool": "ched.notification", "operation": "submit", "resource": f"consignment:{payload['consignmentReference']}"})


def valid_eprel(payload, attributes, evidence, request):
    keys = {"version", "operationType", "supplierReference", "modelIdentifier", "modelVersion",
            "technicalDocumentationDigest", "modelPayload", "modelPayloadDigest"}
    if not (isinstance(payload, dict) and set(payload) == keys and payload["version"] == 1 and
            payload["operationType"] in {"PREREGISTER_PRODUCT_MODEL", "REGISTER_PRODUCT_MODEL", "UPDATE_PRODUCT_MODEL",
                                          "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET"} and
            all(ID.fullmatch(payload[k] or "") for k in ("supplierReference", "modelIdentifier", "modelVersion")) and
            HEX.fullmatch(payload["technicalDocumentationDigest"] or "") and HEX.fullmatch(payload["modelPayloadDigest"] or "") and
            request_digest(payload["modelPayload"]) == payload["modelPayloadDigest"]):
        return False
    model = payload["modelPayload"]
    model_version = model.get("MODEL_VERSION") if isinstance(model, dict) else None
    if (not isinstance(model, dict) or model.get("OPERATION_TYPE") != payload["operationType"] or
            not isinstance(model_version, dict) or model_version.get("MODEL_IDENTIFIER") != payload["modelIdentifier"]):
        return False
    creates_model = payload["operationType"] in {"PREREGISTER_PRODUCT_MODEL", "REGISTER_PRODUCT_MODEL"}
    if creates_model and "EPREL_MODEL_REGISTRATION_NUMBER" in model_version:
        return False
    if not creates_model and not re.fullmatch(r"[0-9]+", model_version.get("EPREL_MODEL_REGISTRATION_NUMBER") or ""):
        return False
    if payload["operationType"] == "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET":
        end_date = model_version.get("ON_MARKET_END_DATE")
        try:
            parsed_date = datetime.strptime(end_date[:-1] if isinstance(end_date, str) and end_date.endswith("Z") else end_date,
                                            "%Y-%m-%d")
        except (TypeError, ValueError):
            return False
        if parsed_date.strftime("%Y-%m-%d") != (end_date[:-1] if end_date.endswith("Z") else end_date):
            return False
    reason = model.get("REASON_FOR_CHANGE")
    if reason is not None and (payload["operationType"] != "UPDATE_PRODUCT_MODEL" or reason not in {
            "CORRECT_TYPO", "LABEL_SCALE_RANGE_CHANGE", "CHANGE_REQUESTED_BY_MSA",
            "ADDED_INFORMATION_NO_EFFECT_ON_DECLARATION", "REQUEST_CHANGE_BY_EXTERNAL_BODY"}):
        return False
    comment = model.get("REASON_COMMENT")
    if comment is not None and (payload["operationType"] != "UPDATE_PRODUCT_MODEL" or not isinstance(comment, str) or
            not comment or any(ord(char) < 32 and char not in "\t\n\r" for char in comment) or reason is None):
        return False
    return (any(e.get("kind") == "eprel-supplier-authority" and e.get("reference") == payload["supplierReference"]
                for e in evidence) and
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
            any(e.get("kind") == "diwass-facility-authority" and e.get("reference") == payload["facilityReference"]
                for e in evidence) and
            any(e.get("kind") == "diwass-movement-document" and e.get("reference") == payload["movementDocumentReference"] and
                e.get("digest") == payload["documentDigest"] for e in evidence) and
            any(e.get("kind") == "diwass-receipt-attestation" and e.get("reference") == payload["receiptReference"] and
                e.get("digest") == attestation_digest for e in evidence) and
            attributes == {k: payload[k] for k in ("facilityReference", "movementDocumentReference", "receiptReference", "receivedAt", "receiptStatus")} and
            {k: request[k] for k in ("tool", "operation", "resource")} ==
            {"tool": "diwass.receipt", "operation": "confirm", "resource": f"waste-movement:{payload['movementDocumentReference']}"})


class TestTop10DomainProfiles(unittest.TestCase):
    def test_ched_accepts_bound_part_one_only(self):
        arrival = "2026-12-14T10:00:00.000Z"
        normalized = {"part": "I", "chedType": "CHED-P", "operatorReference": "operator-1",
                     "consignmentReference": "CN-1", "bcpReference": "DE123",
                     "plannedArrivalAt": arrival, "synthetic": True}
        data = {"version": 3, "part": "I", "chedType": "CHED-P", "operatorReference": "operator-1",
                "notificationReference": "notice-1", "consignmentReference": "CN-1", "bcpReference": "DE123",
                "consignmentDocumentDigest": "c" * 64, "plannedArrivalAt": arrival,
                "notificationPayload": normalized, "notificationDigest": ""}
        data["notificationDigest"] = request_digest(data["notificationPayload"])
        attrs = {k: data[k] for k in ("operatorReference", "notificationReference", "consignmentReference",
            "consignmentDocumentDigest", "bcpReference", "chedType", "plannedArrivalAt")}
        evidence = [{"kind": "ched-submission-authority", "reference": data["operatorReference"], "digest": "e" * 64},
                    {"kind": "ched-consignment-document", "reference": "CN-1", "digest": data["consignmentDocumentDigest"]}]
        req = {"tool": "ched.notification", "operation": "submit", "resource": "consignment:CN-1",
               "verificationTime": "2026-12-11T10:00:00.000Z"}
        receiver_policy = {"policyVersion": "authority-notice-2026-01", "rule": "EU_2019_1013_ART1_1",
                           "calendarId": "bcp:DE123:calendar-2026", "timeZone": "UTC",
                           "submissionCutoffLocalTime": "17:00", "workingWeekdays": [1, 2, 3, 4, 5],
                           "holidays": ["2026-12-14"],
                           "minimumWorkingDaysBefore": 1}
        self.assertFalse(valid_ched(data, attrs, evidence, req), "omitted receiver calendar must fail closed")
        self.assertTrue(valid_ched(data, attrs, evidence, req, receiver_policy))
        self.assertTrue(valid_ched(data, attrs, evidence,
                                  dict(req, verificationTime="2026-12-11T17:00:00.000Z"), receiver_policy),
                        "the configured local cutoff instant counts")
        self.assertFalse(valid_ched(data, attrs, evidence,
                                   dict(req, verificationTime="2026-12-11T17:00:01.000Z"), receiver_policy),
                         "a submission after the receiver-pinned local cutoff does not count that day")
        self.assertFalse(valid_ched(data, attrs, evidence,
                                   dict(req, verificationTime="2026-12-14T08:00:00.000Z"), receiver_policy))
        self.assertFalse(valid_ched(data, attrs, evidence,
                                   dict(req, verificationTime="2026-12-12T10:00:00.000Z"), receiver_policy),
                         "weekend plus configured holiday has no working day before arrival")
        self.assertFalse(valid_ched(data, attrs, evidence, req,
                                   {**receiver_policy, "minimumWorkingDaysBefore": 0}))
        self.assertFalse(valid_ched(data, attrs, evidence, req,
                                   {**receiver_policy, "timeZone": "Not/A_Timezone"}))
        self.assertFalse(valid_ched(dict(data, version=2), attrs, evidence, req, receiver_policy))
        substituted_authority = [{**item, "reference": "operator-2"} if item["kind"] == "ched-submission-authority" else item
                                 for item in evidence]
        self.assertFalse(valid_ched(data, attrs, substituted_authority, req, receiver_policy))
        substituted_document = [{**item, "digest": data["notificationDigest"]}
                                if item["kind"] == "ched-consignment-document" else item for item in evidence]
        self.assertNotEqual(data["consignmentDocumentDigest"], data["notificationDigest"])
        self.assertFalse(valid_ched(data, attrs, substituted_document, req, receiver_policy))
        for field, value in (("part", "II"), ("bcpReference", "FR999"), ("notificationDigest", "f" * 64),
                             ("consignmentDocumentDigest", "f" * 64)):
            changed = dict(data, **{field: value})
            self.assertFalse(valid_ched(changed, attrs, evidence, req, receiver_policy))
        self.assertFalse(valid_ched(dict(data, plannedArrivalAt="2026-12-11T10:00:00.000Z"), attrs, evidence, req, receiver_policy))
        self.assertFalse(valid_ched(data, attrs, evidence, dict(req, verificationTime="2026-12-14T10:00:00.000Z"), receiver_policy))
        for field, value in (("operatorReference", "operator-2"), ("consignmentReference", "CN-2"),
                             ("bcpReference", "FR001"), ("chedType", "CHED-A"), ("part", "II")):
            changed_payload = {**normalized, field: value}
            changed = {**data, "notificationPayload": changed_payload,
                       "notificationDigest": request_digest(changed_payload)}
            self.assertFalse(valid_ched(changed, attrs, evidence, req, receiver_policy),
                             f"inner {field} substitution")

    def test_eprel_payload_and_document_digest_are_bound(self):
        model = {"OPERATION_TYPE": "REGISTER_PRODUCT_MODEL", "MODEL_VERSION": {"MODEL_IDENTIFIER": "MODEL-1"}}
        data = {"version": 1, "operationType": "REGISTER_PRODUCT_MODEL", "supplierReference": "supplier-1", "modelIdentifier": "MODEL-1",
                "modelVersion": "1", "technicalDocumentationDigest": "b" * 64, "modelPayload": model,
                "modelPayloadDigest": request_digest(model)}
        attrs = {k: data[k] for k in ("supplierReference", "modelIdentifier", "modelVersion", "operationType", "technicalDocumentationDigest")}
        evidence = [{"kind": "eprel-supplier-authority", "reference": "supplier-1", "digest": "a" * 64},
                    {"kind": "eprel-product-evidence", "reference": "MODEL-1", "digest": "b" * 64}]
        req = {"tool": "eprel.model", "operation": "register", "resource": "product-model:MODEL-1"}
        self.assertTrue(valid_eprel(data, attrs, evidence, req))
        substituted_authority = [{**item, "reference": "supplier-2"} if item["kind"] == "eprel-supplier-authority" else item
                                 for item in evidence]
        self.assertFalse(valid_eprel(data, attrs, substituted_authority, req))
        self.assertFalse(valid_eprel(dict(data, modelPayloadDigest="c" * 64), attrs, evidence, req))
        self.assertFalse(valid_eprel(dict(data, operationType="PUBLISH_PRODUCT_MODEL"), attrs, evidence, req))
        self.assertFalse(valid_eprel(data, attrs, evidence, dict(req, resource="product-model:other")))
        mismatched = {**data, "modelPayload": {**model, "OPERATION_TYPE": "UPDATE_PRODUCT_MODEL"}}
        mismatched["modelPayloadDigest"] = request_digest(mismatched["modelPayload"])
        self.assertFalse(valid_eprel(mismatched, attrs, evidence, req))
        registration_number_on_create = {**data, "modelPayload": {**model, "MODEL_VERSION": {
            "MODEL_IDENTIFIER": "MODEL-1", "EPREL_MODEL_REGISTRATION_NUMBER": "123456789"}}}
        registration_number_on_create["modelPayloadDigest"] = request_digest(registration_number_on_create["modelPayload"])
        self.assertFalse(valid_eprel(registration_number_on_create, attrs, evidence, req))
        update_model = {"OPERATION_TYPE": "UPDATE_PRODUCT_MODEL", "MODEL_VERSION": {
            "EPREL_MODEL_REGISTRATION_NUMBER": "123456789", "MODEL_IDENTIFIER": "MODEL-1"}}
        update_data = {**data, "operationType": "UPDATE_PRODUCT_MODEL", "modelPayload": update_model,
                       "modelPayloadDigest": request_digest(update_model)}
        update_attrs = {**attrs, "operationType": "UPDATE_PRODUCT_MODEL"}
        self.assertTrue(valid_eprel(update_data, update_attrs, evidence, req))
        end_model = {"OPERATION_TYPE": "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET", "MODEL_VERSION": {
            "EPREL_MODEL_REGISTRATION_NUMBER": "123456789", "MODEL_IDENTIFIER": "MODEL-1", "ON_MARKET_END_DATE": "2026-12-01Z"}}
        end_data = {**data, "operationType": "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET", "modelPayload": end_model,
                    "modelPayloadDigest": request_digest(end_model)}
        end_attrs = {**attrs, "operationType": end_data["operationType"]}
        self.assertTrue(valid_eprel(end_data, end_attrs, evidence, req))
        invalid_registration = {**end_data, "modelPayload": {**end_model, "MODEL_VERSION": {
            **end_model["MODEL_VERSION"], "EPREL_MODEL_REGISTRATION_NUMBER": "EPREL-123"}}}
        invalid_registration["modelPayloadDigest"] = request_digest(invalid_registration["modelPayload"])
        self.assertFalse(valid_eprel(invalid_registration, end_attrs, evidence, req))
        bad_end_model = {**end_model, "MODEL_VERSION": {**end_model["MODEL_VERSION"], "ON_MARKET_END_DATE": "2026-02-30"}}
        bad_end_data = {**end_data, "modelPayload": bad_end_model, "modelPayloadDigest": request_digest(bad_end_model)}
        self.assertFalse(valid_eprel(bad_end_data, end_attrs, evidence, req))

    def test_diwass_event_time_and_movement_evidence_are_bound(self):
        data = {"version": 1, "facilityReference": "facility-1", "movementDocumentReference": "movement-1",
                "receiptReference": "receipt-1", "receivedAt": "2026-12-12T10:30:00.000Z",
                "receiptStatus": "received", "documentDigest": "d" * 64}
        data["receiptAttestationDigest"] = request_digest(data)
        attrs = {k: data[k] for k in ("facilityReference", "movementDocumentReference", "receiptReference", "receivedAt", "receiptStatus")}
        evidence = [{"kind": "diwass-facility-authority", "reference": "facility-1", "digest": "a" * 64},
                    {"kind": "diwass-movement-document", "reference": "movement-1", "digest": "d" * 64},
                    {"kind": "diwass-receipt-attestation", "reference": "receipt-1",
                     "digest": data["receiptAttestationDigest"]}]
        req = {"tool": "diwass.receipt", "operation": "confirm", "resource": "waste-movement:movement-1",
               "verificationTime": "2026-12-12T11:00:00.000Z"}
        self.assertTrue(valid_diwass(data, attrs, evidence, req))
        substituted_authority = [{**item, "reference": "facility-2"} if item["kind"] == "diwass-facility-authority" else item
                                 for item in evidence]
        self.assertFalse(valid_diwass(data, attrs, substituted_authority, req))
        self.assertFalse(valid_diwass(dict(data, receivedAt="2026-12-12"), attrs, evidence, req))
        self.assertFalse(valid_diwass(data, attrs, evidence, dict(req, verificationTime="2026-12-12T10:29:59.999Z")))
        self.assertFalse(valid_diwass(data, attrs, [{**evidence[0], "digest": "e" * 64}], req))
        self.assertFalse(valid_diwass(data, attrs, evidence, dict(req, resource="waste-movement:other")))
        changed = dict(data, receiptStatus="not-received")
        self.assertFalse(valid_diwass(changed, attrs, evidence, req))


if __name__ == "__main__":
    unittest.main()
