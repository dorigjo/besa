# DORA RoI synthetic fixtures

These are synthetic report-package fixtures for the pinned EBA DORA Framework 4.0 validation path. They contain no real reporting-entity data and are not EBA samples or filings.

| File | SHA-256 | Expected result |
| --- | --- | --- |
| `positive.zip` | `bac0857d41e30e3d276fa44c7d0ecb38f697a6b496e3f80000cc0c9f068728d6` | Full pinned taxonomy assertions pass; internal entity ID and 2025-03-31 reference period match the package root. |
| `negative.zip` | `e26af26ece06021ba51f2d7aa7a7fa0d1cefd993268e14264d6bcce8ba653244` | Reject because an XBRL-CSV table header contains an unsupported column. |

The positive fixture was derived from a locally generated synthetic package using the official EBA taxonomy package and then bound consistently to its synthetic package identity. Its reference date is 2025-03-31, the initial RoI reference date identified in [EBA Q&A 2025_7387](https://www.eba.europa.eu/single-rule-book-qa/qna/view/publicId/2025_7387); the receiver binds the envelope to 2025. Its `rs:` entity identifier follows the DORA-specific EBA package guidance, including the [EBA RoI common-issues paper](https://eba.europa.eu/sites/default/files/2025-04/717e7e5f-14ac-45c6-b336-b0aac6a9062a/Observations%20from%20RoI%20reporting%20testing%20-%20common%20issues%20-%20April%202025%20%281%29.pdf#page=19). The negative fixture changes only a table header in that same synthetic package. Official taxonomy archives and authority-issued samples are not redistributed here. The expected positive result is structural/taxonomy validation only; it is not legal-compliance evidence, a competent-authority acknowledgement, or proof of acceptance by any reporting channel.

To run the full integration test, provision the exact EBA `taxonomy-v4.zip` and `eurofiling-2.2.zip` archives in an operator-controlled directory and install Arelle 2.48.1 in an isolated Python environment. Set `BESA_DORA_SCHEMA_ROOT` and `BESA_DORA_ARELLE_PYTHON`; the test uses these fixtures by default. `BESA_DORA_SAMPLE_PATH` and `BESA_DORA_INVALID_SAMPLE_PATH` may override the fixture paths for local diagnostics.
