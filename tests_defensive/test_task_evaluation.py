from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mythic_brain.artex_evidence import EvidenceLedger
from mythic_brain.task_evaluation import _review_metrics, build_task_evaluation_report
from tests_defensive.test_artex_evidence import _bundle


class TaskEvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.ledger = EvidenceLedger(Path(self.temp.name) / "task-evaluation.sqlite3")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _ingest(self, *, activity: list[dict], may_have_more: bool = False) -> None:
        bundle = copy.deepcopy(_bundle(activity=activity, cursor=activity[-1]["seq"]))
        bundle["completeness"]["activity"].update({
            "retrieved": len(activity),
            "limit": 500,
            "may_have_more": may_have_more,
            "cursor": activity[-1]["seq"],
        })
        bundle["task"]["planning"] = {
            "state": "needs_attention",
            "reason": "provider failure",
            "failures": 3,
        }
        bundle["outcome"].update({
            "findings": {"total": 2, "confirmed": 1, "open": 0, "false_positive": 1, "duplicate": 0},
            "retests": {"reproduced": 1, "fixed": 1, "inconclusive": 0},
            "tokens": {"input_tokens": 120, "output_tokens": 60},
            "tool_calls": 3,
            "skill_misses": 1,
            "wall_seconds": 42,
        })
        self.ledger.ingest_bundle(bundle)

    def test_pairs_tool_calls_and_measures_planner_errors_without_scoring_usefulness(self) -> None:
        activity = [
            {"seq": 1, "worker": "planner", "kind": "result", "is_error": True, "summary": "provider error"},
            {"seq": 2, "worker": "planner", "kind": "result", "is_error": True, "summary": "provider error"},
            {"seq": 3, "worker": "planner", "kind": "result", "is_error": True, "summary": "provider error"},
            {"seq": 4, "worker": "work#1", "kind": "tool_use", "tool": "Browser", "tool_use_id": "call-1", "is_error": False},
            {"seq": 5, "worker": "work#1", "kind": "tool_result", "tool": "Browser", "tool_use_id": "call-1", "is_error": False},
            {"seq": 6, "worker": "work#1", "kind": "tool_use", "tool": "Browser", "tool_use_id": "call-2", "is_error": False},
            {"seq": 7, "worker": "work#1", "kind": "tool_result", "tool": "Browser", "tool_use_id": "call-2", "is_error": True},
            {"seq": 8, "worker": "work#1", "kind": "tool_use", "tool": "Fetch", "tool_use_id": "call-3", "is_error": False},
        ]
        self._ingest(activity=activity)

        report = build_task_evaluation_report(self.ledger)
        self.assertEqual(report["status"], "evaluation_data_available")
        self.assertEqual(report["tasks_evaluated"], 1)
        self.assertEqual(report["planner_reliability"]["rounds_observed"], 3)
        self.assertEqual(report["planner_reliability"]["error_rounds"], 3)
        self.assertEqual(report["planner_reliability"]["error_categories"]["provider_or_model"], 3)
        self.assertEqual(report["task_reports"][0]["planner"]["consecutive_failures_snapshot"], 3)
        browser = report["tool_reliability"]["by_tool"]["Browser"]
        self.assertEqual(browser["calls"], 2)
        self.assertEqual(browser["succeeded"], 1)
        self.assertEqual(browser["failed"], 1)
        self.assertEqual(browser["success_rate"], 0.5)
        self.assertEqual(report["task_reports"][0]["tools"]["by_tool"]["Fetch"]["unpaired"], 1)
        self.assertEqual(len(report["learning_candidates"]), 1)
        self.assertFalse(report["learning_policy"]["automatic_adoption"])
        self.assertIn("not a measure of usefulness", report["tool_reliability"]["interpretation"])
        persisted = self.ledger.save_task_evaluation(report)
        duplicate = self.ledger.save_task_evaluation(report)
        latest = self.ledger.latest_task_evaluation()
        self.assertEqual(latest["evaluation_run_id"], persisted["evaluation_run_id"])
        self.assertEqual(latest["input_sha256"], report["input_sha256"])
        self.assertTrue(persisted["created"])
        self.assertFalse(duplicate["created"])
        self.assertEqual(duplicate["evaluation_run_id"], persisted["evaluation_run_id"])
        with self.ledger._connection() as connection:
            with self.assertRaises(Exception):
                connection.execute(
                    "UPDATE task_evaluation_runs SET task_count=99 WHERE run_id=?",
                    (persisted["evaluation_run_id"],),
                )

    def test_incomplete_activity_stream_is_excluded(self) -> None:
        activity = [{"seq": 1, "worker": "work#1", "kind": "result", "is_error": False}]
        self._ingest(activity=activity, may_have_more=True)
        report = build_task_evaluation_report(self.ledger)
        self.assertEqual(report["status"], "insufficient_data")
        self.assertEqual(report["tasks_evaluated"], 0)
        self.assertEqual(report["tasks_excluded"]["incomplete_activity_stream"], 1)

    def test_limits_reject_boolean_and_unbounded_values(self) -> None:
        with self.assertRaises(ValueError):
            self.ledger.task_evaluation_inputs(max_tasks=True)
        with self.assertRaises(ValueError):
            self.ledger.task_evaluation_inputs(max_activity_events=2_000_001)

    def test_review_metrics_keep_local_and_remote_decisions_separate(self) -> None:
        review = _review_metrics([
            {
                "status": "rejected_in_artex",
                "events": [
                    {"event_type": "draft_created"},
                    {"event_type": "local_approved"},
                    {"event_type": "delivery_reconciled"},
                    {"event_type": "remote_review_reconciled"},
                ],
            },
            {
                "status": "pending_human_review",
                "events": [{"event_type": "draft_created"}, {"event_type": "local_rejected"}],
            },
        ])
        self.assertEqual(review["local_approved"], 1)
        self.assertEqual(review["local_rejected"], 1)
        self.assertEqual(review["remote_rejected"], 1)
        self.assertEqual(review["pending_remote_review"], 0)

    def test_mythic_finding_reviews_are_append_only_and_joined_to_task_evaluation(self) -> None:
        activity = [{"seq": 1, "worker": "work#1", "kind": "result", "is_error": False}]
        self._ingest(activity=activity)
        values = {
            "task_id": "77",
            "scan_id": "ARTEX-20261219T100000Z-ab12cd34",
            "finding_id": "MYTHIC-F-501",
            "external_finding_id": "501",
            "previous_review_status": "pending",
            "review_status": "accepted",
            "previous_verification_status": "not_verified",
            "verification_status": "reproduced",
            "reviewed_at": "2026-12-19T10:00:00Z",
            "report_sha256": "a" * 64,
        }
        first = self.ledger.record_finding_review(**values)
        duplicate = self.ledger.record_finding_review(**values)
        self.assertTrue(first["created"])
        self.assertFalse(duplicate["created"])

        unlinked = self.ledger.record_finding_review(
            **{**values, "task_id": None, "scan_id": "MYTHIC-LOCAL-1", "finding_id": "LOCAL-F-1"}
        )
        self.assertTrue(unlinked["created"])
        report = build_task_evaluation_report(self.ledger)
        task_reviews = report["task_reports"][0]["mythic_finding_reviews"]
        self.assertEqual(task_reviews["accepted"], 1)
        self.assertEqual(task_reviews["reproduced"], 1)
        self.assertEqual(report["mythic_finding_review_outcomes"]["unlinked_review_events"], 1)
        self.assertEqual(report["mythic_finding_review_outcomes"]["accepted"], 1)

    def test_review_cli_writes_a_finding_review_event_to_the_evidence_ledger(self) -> None:
        from mythic_defense import SCHEMA_VERSION
        import mythic

        local_app_data = Path(self.temp.name)
        ledger_path = local_app_data / "evidence-ledger" / "evidence.sqlite3"
        ledger = EvidenceLedger(ledger_path)
        self.ledger = ledger
        activity = [{"seq": 1, "worker": "work#1", "kind": "result", "is_error": False}]
        ledger.ingest_bundle(copy.deepcopy(_bundle(activity=activity, cursor=1)))

        report_dir = local_app_data / "reports" / "ARTEX-review-test"
        report_dir.mkdir(parents=True)
        finding = {
            "finding_id": "MYTHIC-F-501",
            "title": "Imported ARTEX finding",
            "description": "A test finding record.",
            "severity": "high",
            "confidence": 0.5,
            "scanner": "artex",
            "scanner_version": "v0.7.2",
            "evidence": {"path": None, "line_start": None, "line_end": None, "message": "source evidence"},
            "verification_status": "not_verified",
            "human_review_status": "pending",
            "external_source": {"task_id": "77", "finding_id": "501"},
        }
        report = {
            "schema_version": SCHEMA_VERSION,
            "scan_id": "ARTEX-20261219T100000Z-ab12cd34",
            "generated_at": "2026-12-19T10:00:00Z",
            "project_label": "ARTEX findings import",
            "analysis_mode": "external_source_import",
            "summary": {"finding_count": 1, "severity_counts": {"high": 1}, "scanner_count": 1, "scanner_errors": 0},
            "scanners": [{"scanner": "ARTEX", "status": "completed", "version": "v0.7.2", "findings": [finding]}],
            "findings": [finding],
            "review_history": [],
        }
        report_path = report_dir / "report.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        (report_dir / "findings.json").write_text(
            json.dumps({"schema_version": SCHEMA_VERSION, "scan_id": report["scan_id"], "findings": [finding]}),
            encoding="utf-8",
        )

        with patch.dict(os.environ, {"MYTHIC_DATA_DIR": str(local_app_data)}), patch.object(
            sys, "argv", ["mythic.py", "review", "--report", str(report_path),
                          "--finding-id", "MYTHIC-F-501", "--status", "accepted",
                          "--verification", "reproduced"]
        ):
            mythic.main()

        evaluation = build_task_evaluation_report(EvidenceLedger(ledger_path))
        self.assertEqual(evaluation["mythic_finding_review_outcomes"]["accepted"], 1)
        self.assertEqual(evaluation["task_reports"][0]["mythic_finding_reviews"]["reproduced"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
