from __future__ import annotations

import json
import tempfile
import unittest
from typing import Any

from mythic_brain.artex_sync import normalize_artex_finding, run_artex_sync
from mythic_defense.cli import review_finding

# Construct the synthetic token at runtime so secret scanners do not mistake
# a redaction fixture for a credential stored in the repository.
_FAKE_GITHUB_TOKEN = "ghp_" + ("a" * 26) + "123456"


class _FakeArtexClient:
    base_url = "http://127.0.0.1:8787"

    def __init__(self, findings: dict[str, Any] | None = None) -> None:
        self._findings = findings or {
            "items": [
                {
                    "id": "91",
                    "finding_id": "405",
                    "vulnclass": "authentication",
                    "name": "Weak access control",
                    "severity": "high",
                    "summary": "ARTEX recorded a potential authorization issue.",
                    "evidence": json.dumps({"request": "GET /admin", "token": _FAKE_GITHUB_TOKEN}),
                    "status": "confirmed",
                    "report_state": "submitted",
                    "verification_status": "verified",
                    "verification_note": "ARTEX operator verified the finding.",
                    "counterevidence": "No counterevidence recorded.",
                    "confidence_rationale": "Bound request and response evidence.",
                    "poe_level": 3,
                    "traffic_count": 2,
                    "evidence_version": 4,
                    "report_evidence_version": 4,
                    "report_stale": False,
                    "task_id": "77",
                    "task_description": "Private CTF lab task",
                    "assets": [{"id": "12", "type": "endpoint", "label": "192.0.2.10/admin"}],
                    "ts": "2026-12-17T10:00:00Z",
                }
            ],
            "total": 1,
            "retrieved": 1,
            "complete": True,
            "limit": 2000,
        }

    def findings(self) -> dict[str, Any]:
        return self._findings

    def tasks(self) -> dict[str, Any]:
        return {
            "tasks": [
                {
                    "id": "77",
                    "name": "Private CTF lab task",
                    "status": "done",
                    "company_ids": [4],
                    "target_gate": True,
                    "turbo": False,
                }
            ],
            "active": "",
        }


class ArtexSyncTests(unittest.TestCase):
    def test_external_verified_state_is_not_promoted_to_mythic_verification(self) -> None:
        item = _FakeArtexClient().findings()["items"][0]
        finding = normalize_artex_finding(item, scanner_version="v0.7.2")

        self.assertEqual(finding["verification_status"], "not_verified")
        self.assertEqual(finding["human_review_status"], "pending")
        self.assertEqual(finding["external_source"]["verification_status"], "verified")
        self.assertEqual(finding["external_source"]["status"], "confirmed")
        self.assertNotIn("task_name", finding["external_source"])
        self.assertIn("schema placeholder", finding["confidence_note"])

    def test_sync_writes_a_mythic_review_package_with_source_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, report_dir, report = run_artex_sync(
                _FakeArtexClient(), output_root=directory
            )

            self.assertEqual(code, 0)
            self.assertEqual(report["analysis_mode"], "external_source_import")
            self.assertEqual(report["source"]["findings_imported"], 1)
            finding = report["findings"][0]
            self.assertEqual(finding["verification_status"], "not_verified")
            self.assertEqual(finding["human_review_status"], "pending")
            self.assertEqual(finding["external_source"]["verification_status"], "verified")
            self.assertEqual(finding["external_source"]["task_name"], "Private CTF lab task")
            self.assertEqual(finding["evidence"]["source_id"], "ARTEX:405")

            raw_path = report_dir / "raw" / "artex-snapshot.redacted.json"
            raw_text = raw_path.read_text(encoding="utf-8")
            self.assertIn("ARTEX", raw_text)
            self.assertNotIn(_FAKE_GITHUB_TOKEN, raw_text)
            self.assertTrue(report["scanners"][0]["artifact_sha256"])
            self.assertTrue((report_dir / "report.md").is_file())

            reviewed_path = review_finding(
                str(report_dir / "report.json"),
                finding["finding_id"],
                "accepted",
                "reproduced",
                "Independently reproduced inside the local fixture.",
            )
            updated = json.loads((reviewed_path / "report.json").read_text(encoding="utf-8"))
            updated_finding = updated["findings"][0]
            self.assertEqual(updated_finding["human_review_status"], "accepted")
            self.assertEqual(updated_finding["verification_status"], "reproduced")
            self.assertEqual(updated_finding["external_source"]["verification_status"], "verified")
            self.assertEqual(len(updated["review_history"]), 1)

    def test_incomplete_source_snapshot_is_marked_partial(self) -> None:
        source = _FakeArtexClient().findings()
        source.update({"total": 2501, "retrieved": 1, "complete": False})
        with tempfile.TemporaryDirectory() as directory:
            code, _report_dir, report = run_artex_sync(
                _FakeArtexClient(source), output_root=directory
            )
        self.assertEqual(code, 2)
        self.assertEqual(report["scanners"][0]["status"], "partial")
        self.assertFalse(report["source"]["findings_complete"])

    def test_duplicate_external_finding_ids_are_imported_once_and_warned(self) -> None:
        base = _FakeArtexClient().findings()
        base["items"] = base["items"] * 2
        base["total"] = 2
        base["retrieved"] = 2
        with tempfile.TemporaryDirectory() as directory:
            code, _report_dir, report = run_artex_sync(
                _FakeArtexClient(base), output_root=directory
            )
        self.assertEqual(code, 2)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(len(report["import_warnings"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
