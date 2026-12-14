"""Offline full-taxonomy validation for the pinned EBA DORA RoI report package."""

from __future__ import annotations

import base64
import contextlib
import csv
from datetime import date
import hashlib
import importlib.metadata
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import zipfile


PINNED_ARELLE = "2.48.1"
PINNED_ARCHIVES = {
    "taxonomy-v4.zip": "2cf8a0fe6aadee36a5bf07403d7bd63a43cab96f98fad8251c31938e8242e2fb",
    "eurofiling-2.2.zip": "fe30f338286a23f8424bf2b05bc128d2e5d5bd7b15b1a0ab4248b29978fa0a6e",
}
PINNED_INNER_PACKAGES = {
    "EBA_XBRL_4.0_Reporting_Frameworks_4.0.0.0.zip": "79a72fc2a0a46fed1d017398489ea3efe171c7bcf96da18866bff33c4b1c37f5",
    "EBA_XBRL_4.0_Dictionary_4.0.0.0.zip": "5ef0d4b07d8cd543e26f7600fe0fe8d3e1559f146b362e34b051e15949253187",
    "EBA_XBRL_4.0_Severity_4.0.0.0.zip": "f08058d7b04c81e22ab04602893a67a5c2c65e2438c3a0d789b5398e9c962b22",
}
MAX_INPUT_BYTES = 700_000
MAX_ENTRIES = 500
MAX_EXPANDED_BYTES = 30_000_000
MAX_ENTRY_BYTES = 8_000_000
EXPECTED_ASSERTION_COUNT = 93
MIN_REFERENCE_DATE = date(2025, 3, 31)


def fail(reason: str, **counts: int) -> int:
    print(json.dumps({"format": "besa-dora-roi-validation-v1", "valid": False,
                      "reasonCode": reason, **counts}, separators=(",", ":")))
    return 1


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def verify_archive(path: Path, expected: str) -> None:
    if not path.is_file() or digest(path) != expected:
        raise ValueError("pinned archive mismatch")


def inspect_report_package(path: Path) -> tuple[str, str]:
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if not entries or len(entries) > MAX_ENTRIES:
            raise ValueError("report package entry count rejected")
        roots: set[str] = set()
        names: set[str] = set()
        expanded = 0
        has_manifest = False
        has_csv = False
        parameters_entry = None
        for entry in entries:
            name = entry.filename
            member = PurePosixPath(name)
            normalized = name[:-1] if entry.is_dir() and name.endswith("/") else name
            member = PurePosixPath(normalized)
            if ("\\" in name or member.is_absolute() or any(part in ("", ".", "..") for part in member.parts)
                    or (len(member.parts) < 1 if entry.is_dir() else len(member.parts) < 2) or normalized in names):
                raise ValueError("report package path rejected")
            names.add(normalized)
            roots.add(member.parts[0])
            if entry.is_dir():
                continue
            expanded += entry.file_size
            if entry.file_size > MAX_ENTRY_BYTES or expanded > MAX_EXPANDED_BYTES:
                raise ValueError("report package expanded size rejected")
            if entry.file_size and entry.compress_size == 0:
                raise ValueError("report package compression rejected")
            if entry.compress_size and entry.file_size / entry.compress_size > 200:
                raise ValueError("report package compression ratio rejected")
            mode = (entry.external_attr >> 16) & 0xFFFF
            if mode and (mode & 0o170000) == 0o120000:
                raise ValueError("report package symlink rejected")
            has_manifest |= member.parts[-2:] == ("META-INF", "reportPackage.json")
            has_csv |= len(member.parts) >= 3 and member.parts[-2] == "reports" and member.suffix.lower() == ".csv"
            if member.parts[-2:] == ("reports", "parameters.csv"):
                parameters_entry = entry
        if len(roots) != 1 or not has_manifest or not has_csv:
            raise ValueError("unsupported DORA report package structure")
        if archive.testzip() is not None:
            raise ValueError("corrupt report package entry")
        root = next(iter(roots))
        match = re.fullmatch(
            r"([A-Z0-9]{20})\.([A-Z]{3})_([A-Z]{2})_DORA[0-9]{6}_DORA_(\d{4}-\d{2}-\d{2})_\d+",
            root)
        if not match:
            raise ValueError("unsupported DORA package identity")
        try:
            reference_date = date.fromisoformat(match.group(4)).isoformat()
        except ValueError as error:
            raise ValueError("invalid DORA reference date") from error
        if date.fromisoformat(reference_date) < MIN_REFERENCE_DATE:
            raise ValueError("DORA reference date predates the pinned module effective date")
        if parameters_entry is None:
            raise ValueError("DORA parameters.csv unavailable")
        try:
            parameters_text = archive.read(parameters_entry).decode("utf-8-sig")
            rows = list(csv.reader(io.StringIO(parameters_text, newline=""), strict=True))
        except (UnicodeDecodeError, csv.Error) as error:
            raise ValueError("DORA parameters.csv invalid") from error
        if not rows or rows[0] != ["name", "value"]:
            raise ValueError("DORA parameters.csv header invalid")
        parameters: dict[str, str] = {}
        for row in rows[1:]:
            if len(row) != 2 or not row[0] or not row[1] or row[0] in parameters:
                raise ValueError("DORA parameters.csv row invalid")
            parameters[row[0]] = row[1]
        entity_id = re.fullmatch(r"(?:rs|r3):([A-Z0-9]{20})\.([A-Z]{3})", parameters.get("entityID", ""))
        if not entity_id or (entity_id.group(1), entity_id.group(2)) != (match.group(1), match.group(2)):
            raise ValueError("DORA reporting entity does not match package identity")
        if parameters.get("refPeriod") != reference_date:
            raise ValueError("DORA reference period does not match package identity")
        return match.group(1), reference_date


def validate_table_headers(report_path: Path, framework_archive: bytes) -> None:
    """Reject unknown table columns before the expensive full taxonomy run."""
    try:
        with zipfile.ZipFile(io.BytesIO(framework_archive)) as framework, zipfile.ZipFile(report_path) as report:
            framework_names = framework.namelist()
            for entry in report.infolist():
                if entry.is_dir() or not entry.filename.lower().endswith(".csv"):
                    continue
                name = PurePosixPath(entry.filename).name
                if name == "parameters.csv":
                    continue
                if name == "FilingIndicators.csv":
                    with report.open(entry) as source:
                        rows = csv.reader(io.TextIOWrapper(source, encoding="utf-8-sig", newline=""), strict=True)
                        if next(rows, None) != ["templateID", "reported"]:
                            raise ValueError("unsupported DORA filing-indicator columns")
                    continue
                if not re.fullmatch(r"b_\d{2}\.\d{2}\.csv", name):
                    raise ValueError("unsupported DORA table name")
                table = name[:-4]
                suffix = f"/tab/{table}/{table}.json"
                candidates = [item for item in framework_names if item.endswith(suffix)]
                if len(candidates) != 1:
                    raise ValueError("DORA table definition unavailable")
                definition = json.loads(framework.read(candidates[0]))
                templates = definition.get("tableTemplates")
                if not isinstance(templates, dict) or not templates:
                    raise ValueError("DORA table definition invalid")
                allowed = {column for template in templates.values()
                           if isinstance(template, dict) and isinstance(template.get("columns"), dict)
                           for column in template["columns"]}
                if not allowed:
                    raise ValueError("DORA table columns unavailable")
                with report.open(entry) as source:
                    reader = csv.reader(io.TextIOWrapper(source, encoding="utf-8-sig", newline=""), strict=True)
                    header = next(reader, None)
                if not header or len(header) != len(set(header)) or any(column not in allowed for column in header):
                    raise ValueError("unsupported DORA table columns")
    except (OSError, UnicodeDecodeError, csv.Error, json.JSONDecodeError, zipfile.BadZipFile) as error:
        raise ValueError("DORA report table structure invalid") from error


def result_payload(value: object) -> bytes:
    if not isinstance(value, dict) or set(value) != {"version", "payloadBase64"} or value["version"] != 1:
        raise ValueError("request shape rejected")
    encoded = value["payloadBase64"]
    if not isinstance(encoded, str) or not encoded or len(encoded) > ((MAX_INPUT_BYTES + 2) // 3) * 4:
        raise ValueError("payload size rejected")
    if not re.fullmatch(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", encoded):
        raise ValueError("payload encoding rejected")
    payload = base64.b64decode(encoded, validate=True)
    if len(payload) > MAX_INPUT_BYTES or base64.b64encode(payload).decode("ascii") != encoded:
        raise ValueError("payload encoding rejected")
    return payload


def main() -> int:
    stage = "runtime"
    try:
        if importlib.metadata.version("arelle-release") != PINNED_ARELLE:
            return fail("DORA_VALIDATOR_VERSION_UNSUPPORTED")
        stage = "configuration"
        schema_root_value = os.environ.get("BESA_DORA_SCHEMA_ROOT", "")
        if not schema_root_value or not Path(schema_root_value).is_absolute():
            return fail("DORA_VALIDATOR_CONFIGURATION_UNAVAILABLE")
        schema_root = Path(schema_root_value)
        for name, expected in PINNED_ARCHIVES.items():
            verify_archive(schema_root / name, expected)
        stage = "input"
        payload = result_payload(json.load(sys.stdin))
        job_value = os.environ.get("BESA_DORA_JOB_DIR", "")
        if not job_value or not Path(job_value).is_absolute() or not Path(job_value).is_dir():
            return fail("DORA_VALIDATOR_CONFIGURATION_UNAVAILABLE")
        with contextlib.nullcontext(Path(job_value)) as temporary_root:
            report_path = temporary_root / "submission.zip"
            report_path.write_bytes(payload)
            entity_reference, reference_date = inspect_report_package(report_path)
            stage = "taxonomy"
            package_paths: list[Path] = []
            framework_archive = None
            with zipfile.ZipFile(schema_root / "taxonomy-v4.zip") as taxonomy:
                for name, expected in PINNED_INNER_PACKAGES.items():
                    candidates = [member for member in taxonomy.namelist()
                                  if member == name or member.endswith("/" + name)]
                    if len(candidates) != 1:
                        raise ValueError("pinned taxonomy member unavailable")
                    content = taxonomy.read(candidates[0])
                    if hashlib.sha256(content).hexdigest() != expected:
                        raise ValueError("pinned taxonomy package mismatch")
                    package_path = temporary_root / name
                    package_path.write_bytes(content)
                    package_paths.append(package_path)
                    if name == "EBA_XBRL_4.0_Reporting_Frameworks_4.0.0.0.zip":
                        framework_archive = content
            if framework_archive is None:
                return fail("DORA_VALIDATOR_CONFIGURATION_UNAVAILABLE")
            try:
                validate_table_headers(report_path, framework_archive)
            except ValueError:
                return fail("OFFICIAL_SCHEMA_PAYLOAD_INVALID")
            package_paths.append(schema_root / "eurofiling-2.2.zip")

            stage = "validator"
            from arelle import CntlrCmdLine

            arguments = ["--file", str(report_path), "--workOffline", "--disablePersistentConfig",
                         "--keepOpen", "--validate", "--logFile", os.devnull]
            for package_path in package_paths:
                arguments.extend(["--packages", str(package_path)])
            controller = None
            model = None
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    controller = CntlrCmdLine.parseAndRun(arguments)
                model = controller.modelManager.modelXbrl if controller else None
                if model is None:
                    return fail("OFFICIAL_SCHEMA_PAYLOAD_INVALID")
                errors = model.errors
                if len(errors) != 1 or not isinstance(errors[0], dict):
                    return fail("OFFICIAL_SCHEMA_PAYLOAD_INVALID")
                assertions = errors[0]
                if len(assertions) != EXPECTED_ASSERTION_COUNT:
                    return fail("OFFICIAL_SCHEMA_VALIDATION_INCOMPLETE", assertionCount=len(assertions))
                totals = [0, 0, 0, 0, 0]
                for counts in assertions.values():
                    if (not isinstance(counts, (tuple, list)) or len(counts) != 5 or
                            any(not isinstance(count, int) or count < 0 for count in counts)):
                        return fail("OFFICIAL_SCHEMA_VALIDATION_INCOMPLETE", assertionCount=len(assertions))
                    totals = [total + count for total, count in zip(totals, counts)]
                satisfied, not_satisfied, ok_messages, warning_messages, error_messages = totals
                if not_satisfied or warning_messages or error_messages or not satisfied:
                    return fail("OFFICIAL_SCHEMA_PAYLOAD_INVALID", assertionCount=len(assertions),
                                satisfied=satisfied, notSatisfied=not_satisfied,
                                warnings=warning_messages, errors=error_messages)
                print(json.dumps({"format": "besa-dora-roi-validation-v1", "valid": True,
                                  "reasonCode": "OFFICIAL_SCHEMA_VALID", "schemaId": "EBA_DORA_ROI_XBRLCSV_4_0",
                                  "schemaVersion": "4.0.0.0", "assertionCount": len(assertions),
                                  "reportingEntityReference": entity_reference, "referenceDate": reference_date,
                                  "satisfied": satisfied, "notSatisfied": not_satisfied,
                                  "warnings": warning_messages, "errors": error_messages}, separators=(",", ":")))
                return 0
            finally:
                if controller:
                    try:
                        if model:
                            controller.modelManager.close(model)
                        controller.close()
                    except Exception:
                        pass
    except Exception:
        reason = {
            "runtime": "DORA_VALIDATOR_VERSION_UNSUPPORTED",
            "configuration": "DORA_VALIDATOR_CONFIGURATION_UNAVAILABLE",
            "input": "OFFICIAL_SCHEMA_PAYLOAD_REJECTED",
            "taxonomy": "DORA_VALIDATOR_CONFIGURATION_UNAVAILABLE",
            "validator": "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE",
        }.get(stage, "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE")
        return fail(reason)


if __name__ == "__main__":
    raise SystemExit(main())
