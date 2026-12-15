"""Focused structural tests for DORA report-package receiver bindings."""

from __future__ import annotations

import importlib.util
from contextlib import contextmanager
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("besa_dora_roi_validator", ROOT / "scripts" / "validate-dora-roi.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("DORA validator module unavailable")
VALIDATOR = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = VALIDATOR
SPEC.loader.exec_module(VALIDATOR)


LEI = "BESA0000000000000054"
ROOT_NAME = f"{LEI}.CON_FR_DORA010100_DORA_2025-03-31_20241213174803429"


@contextmanager
def make_report_package(entity_id: str = f"rs:{LEI}.CON", ref_period: str = "2025-03-31",
                        extra_parameters: str = ""):
    with tempfile.TemporaryDirectory(prefix="besa-dora-package-test-") as temporary:
        root = Path(temporary)
        archive_path = root / "report.zip"
        content = ("name,value\n"
                   f"entityID,{entity_id}\n"
                   f"refPeriod,{ref_period}\n"
                   f"{extra_parameters}")
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(f"{ROOT_NAME}/META-INF/reportPackage.json", "{}")
            archive.writestr(f"{ROOT_NAME}/reports/parameters.csv", content)
            archive.writestr(f"{ROOT_NAME}/reports/b_01.01.csv", "c0010\nsynthetic\n")
        yield archive_path


class DoraPackageBindingTests(unittest.TestCase):
    def test_exact_receiver_entity_and_reference_period_match(self):
        with make_report_package() as path:
            self.assertEqual(VALIDATOR.inspect_report_package(path), (LEI, "2025-03-31"))

    def test_rejects_entity_substitution_and_entity_type_substitution(self):
        for entity_id in ("rs:DUMMYLEI123456789012.CON", f"rs:{LEI}.IND", f"lei:{LEI}.CON"):
            with self.subTest(entity_id=entity_id), make_report_package(entity_id=entity_id) as path:
                with self.assertRaisesRegex(ValueError, "reporting entity does not match"):
                    VALIDATOR.inspect_report_package(path)

    def test_rejects_reference_period_substitution(self):
        with make_report_package(ref_period="2025-12-31") as path:
            with self.assertRaisesRegex(ValueError, "reference period does not match"):
                VALIDATOR.inspect_report_package(path)

    def test_rejects_package_reference_date_before_pinned_module_effective_date(self):
        root_name = f"{LEI}.CON_FR_DORA010100_DORA_2024-12-31_20241213174803429"
        with tempfile.TemporaryDirectory(prefix="besa-dora-effective-date-") as temporary:
            path = Path(temporary) / "report.zip"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(f"{root_name}/META-INF/reportPackage.json", "{}")
                archive.writestr(f"{root_name}/reports/parameters.csv",
                                 f"name,value\nentityID,rs:{LEI}.CON\nrefPeriod,2024-12-31\n")
                archive.writestr(f"{root_name}/reports/b_01.01.csv", "c0010\nsynthetic\n")
            with self.assertRaisesRegex(ValueError, "predates the pinned module effective date"):
                VALIDATOR.inspect_report_package(path)

    def test_rejects_duplicate_or_malformed_parameters(self):
        for extra in ("entityID,rs:OTHER0000000000000000.CON\n", "incomplete\n"):
            with self.subTest(extra=extra), make_report_package(extra_parameters=extra) as path:
                with self.assertRaisesRegex(ValueError, "parameters.csv row invalid"):
                    VALIDATOR.inspect_report_package(path)


if __name__ == "__main__":
    unittest.main()
