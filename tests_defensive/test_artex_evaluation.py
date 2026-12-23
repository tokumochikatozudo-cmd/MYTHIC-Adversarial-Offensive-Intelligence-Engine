from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from mythic_brain.artex_evaluation import build_lesson_evaluation_report
from mythic_brain.artex_evidence import ArtexEvidenceError, EvidenceLedger
from tests_defensive.test_artex_evidence import _bundle


NOW = datetime(2026, 12, 18, 1, 10, tzinfo=UTC)
LESSON_HASH = "a" * 64
PROMPT_HASH = "b" * 64


def _task_context(company_id: int, category_id: int, profile_id: int, profile_context_complete: bool = True, objective: str = "standard objective", scope_shape: str = "company scope: one root domain") -> dict:
    profile_hash = hashlib.sha256(f"profile-config-{profile_id}".encode()).hexdigest()
    profile_chain = [{
        "profile_id": profile_id,
        "position": 0,
        "status": "ready",
        "profile_sha256": profile_hash,
        "profile_context_complete": profile_context_complete,
    }]
    model_input = {
        "profile_chain": profile_chain,
        "legacy_profile_id": profile_id,
        "active_profile_id": profile_id,
        "llm_rotate": False,
        "task_mode": "standard",
        "profile_context_complete": profile_context_complete,
    }
    model_hash = hashlib.sha256(
        json.dumps(model_input, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    snapshot = {
        "category_id": category_id,
        "company_ids": [company_id] if company_id else [],
        "llm_profile_id": profile_id,
        "active_llm_profile_id": profile_id,
        "llm_profile_ids": [profile_id],
        "llm_chain_revision": 1,
        "llm_rotate": False,
        "profile_chain": profile_chain,
        "model_profile_sha256": model_hash,
        "profile_context_complete": profile_context_complete,
        "task_objective_sha256": hashlib.sha256(objective.encode()).hexdigest(),
        "task_scope_shape_sha256": hashlib.sha256(scope_shape.encode()).hexdigest(),
        "task_mode": "standard",
        "coverage_enabled": True,
        "coverage_profile": "",
        "coverage_risk_classes": [],
        "turbo": False,
        "timeout_seconds": 0,
    }
    snapshot["task_context_sha256"] = hashlib.sha256(
        json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return snapshot


def _ingest_usage_task(
    ledger: EvidenceLedger,
    task_id: int,
    mode: str,
    *,
    status: str = "done",
    adoption_status: str = "active",
    lesson_status: str = "adopted",
    current_hash: str = LESSON_HASH,
    company_id: int = 29,
    category_id: int = 4,
    profile_id: int = 11,
    refreshed_at: str = "2026-12-18T01:00:00Z",
    include_prompt: bool | None = None,
    mixed_mode: bool = False,
    usage_has_more: bool = False,
    profile_context_complete: bool = True,
    objective: str = "standard objective",
    scope_shape: str = "company scope: one root domain",
    tamper_task_context_hash: bool = False,
) -> None:
    bundle = copy.deepcopy(_bundle())
    task_key = str(task_id)
    bundle["task_id"] = task_key
    bundle["task"].update({
        "id": task_key,
        "status": status,
        "category_id": category_id,
        "company_ids": [company_id] if company_id else [],
        "llm_profile_id": profile_id,
        "llm_profile_ids": [profile_id],
        "active_llm_profile_id": profile_id,
        "llm_rotate": False,
        "task_mode": "standard",
    })
    bundle["outcome"] = {
        "task_id": task_id,
        "status": status,
        "company_id": company_id,
        "category_id": category_id,
        "findings": {
            "total": 4,
            "confirmed": 2,
            "open": 1,
            "false_positive": 1,
            "duplicate": 0,
        },
        "retests": {"reproduced": 2, "fixed": 3, "inconclusive": 1},
        "tokens": {"input_tokens": 1200, "output_tokens": 400},
        "tool_calls": 8,
        "skill_misses": 1,
        "wall_seconds": 90,
    }

    lesson_snapshot = {
        "lesson_id": 17,
        "kind": "positive",
        "cue": "Evidence review",
        "action": "Keep each claim attached to its reviewed evidence.",
        "category_id": category_id,
        "company_id": company_id,
        "origin_task_id": 0,
        "scope_kind": "company",
        "status": "adopted",
        "adoption_id": 501,
        "evidence_support": 3,
        "lesson_sha256": LESSON_HASH,
    }
    task_context = _task_context(
        company_id, category_id, profile_id, profile_context_complete, objective, scope_shape
    )
    selection_id = task_id * 10 + 1
    exposure_id = task_id * 10 + 2
    usage_items = [{
        "id": selection_id,
        "task_id": task_id,
        "event_type": "selected",
        "mode": mode,
        "task_context": task_context,
        "lesson_snapshot": [lesson_snapshot],
        "created_at": "2026-12-18T00:59:00Z",
    }]
    if include_prompt is None:
        include_prompt = mode == "inject"
    if include_prompt and mode == "inject":
        usage_items.append({
            "id": exposure_id,
            "task_id": task_id,
            "event_type": "prompt_included",
            "mode": "inject",
            "task_context": task_context,
            "consumer_role": "planner" if task_id % 2 else "worker",
            "selection_event_id": selection_id,
            "lesson_snapshot": [lesson_snapshot],
            "prompt_block_sha256": PROMPT_HASH,
            "prompt_block_chars": 360,
            "created_at": "2026-12-18T00:59:01Z",
        })
    if mixed_mode:
        usage_items.append({
            "id": task_id * 10 + 3,
            "task_id": task_id,
            "event_type": "selected",
            "mode": "shadow" if mode == "inject" else "inject",
            "task_context": task_context,
            "lesson_snapshot": [lesson_snapshot],
            "created_at": "2026-12-18T01:00:00Z",
        })
    usage_cursor = usage_items[-1]["id"]
    usage_limit = len(usage_items) if usage_has_more else 250
    captured_at = refreshed_at
    current_state = {
        "adoption_id": 501,
        "lesson_id": 17,
        "adoption_status": adoption_status,
        "adopted_at": "2026-12-17T10:00:00Z",
        "revoked_at": "2026-12-18T00:30:00Z" if adoption_status == "revoked" else "",
        "revocation_note": "operator re-review" if adoption_status == "revoked" else "",
        "lesson_status": lesson_status,
        "current_lesson_sha256": current_hash,
        "kind": "positive",
        "scope_kind": "company",
        "category_id": category_id,
        "company_id": company_id,
        "origin_task_id": 0,
    }
    bundle["lesson_usage"] = {
        "items": usage_items,
        "cursor": usage_cursor,
        "since": 0,
        "limit": usage_limit,
        "has_more": usage_has_more,
        "current_states": [current_state],
        "current_states_truncated": False,
        "current_states_captured_at": captured_at,
    }
    if tamper_task_context_hash:
        # Alter the event snapshot after its hash was computed.
        task_context["llm_rotate"] = not task_context["llm_rotate"]
    bundle["completeness"]["lesson_usage"].update({
        "retrieved": len(usage_items),
        "limit": usage_limit,
        "may_have_more": usage_has_more,
        "cursor": usage_cursor,
        "current_states_retrieved": 1,
        "current_states_truncated": False,
        "current_states_captured_at": captured_at,
    })
    ledger.ingest_bundle(bundle)


class LessonEvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.ledger = EvidenceLedger(Path(self.temp.name) / "evaluation.sqlite3")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_matched_exposure_and_shadow_cohort_reports_descriptive_deltas(self) -> None:
        for offset in range(5):
            _ingest_usage_task(self.ledger, 100 + offset, "inject")
            _ingest_usage_task(self.ledger, 200 + offset, "shadow")

        report = build_lesson_evaluation_report(self.ledger, min_per_group=5, now=NOW)
        self.assertEqual(report["status"], "descriptive_data_available")
        self.assertEqual(report["descriptive_cohorts_available"], 1)
        self.assertEqual(len(report["lessons"]), 1)
        lesson = report["lessons"][0]
        self.assertEqual(lesson["usage_counts"]["prompt_exposed_tasks"], 5)
        self.assertEqual(lesson["usage_counts"]["shadow_selected_tasks"], 5)
        comparison = lesson["cohorts"][0]["comparison"]
        self.assertEqual(comparison["status"], "descriptive_comparison_available")
        self.assertEqual(comparison["exposed"]["n"], 5)
        self.assertEqual(comparison["shadow"]["n"], 5)
        done_interval = comparison["exposed"]["metrics"]["done_rate_wilson_95"]
        self.assertLessEqual(done_interval["lower"], comparison["exposed"]["metrics"]["done_rate"])
        self.assertGreaterEqual(done_interval["upper"], comparison["exposed"]["metrics"]["done_rate"])
        self.assertIn("done_rate", comparison["exposed_minus_shadow"])
        self.assertIn("no causal effect", report["interpretation"])

    def test_low_sample_stale_revoked_changed_and_mixed_observations_are_excluded(self) -> None:
        for offset in range(4):
            _ingest_usage_task(self.ledger, 300 + offset, "inject")
        for offset in range(5):
            _ingest_usage_task(self.ledger, 400 + offset, "shadow")
        _ingest_usage_task(self.ledger, 500, "inject", adoption_status="revoked", lesson_status="candidate")
        _ingest_usage_task(self.ledger, 501, "inject", current_hash="c" * 64)
        _ingest_usage_task(self.ledger, 502, "inject", mixed_mode=True)
        _ingest_usage_task(
            self.ledger, 503, "inject", refreshed_at="2026-12-16T00:00:00Z"
        )
        _ingest_usage_task(self.ledger, 504, "inject", include_prompt=False)
        _ingest_usage_task(self.ledger, 505, "inject", usage_has_more=True)

        report = build_lesson_evaluation_report(self.ledger, min_per_group=5, now=NOW)
        self.assertEqual(report["status"], "insufficient_data")
        lesson = report["lessons"][0]
        comparison = lesson["cohorts"][0]["comparison"]
        self.assertEqual(comparison["status"], "insufficient_data")
        self.assertEqual(comparison["exposed_n"], 4)
        self.assertEqual(comparison["shadow_n"], 5)
        self.assertEqual(lesson["invalidation_reasons"]["revoked"], 1)
        self.assertEqual(lesson["invalidation_reasons"]["lesson_content_or_scope_changed"], 1)
        self.assertEqual(lesson["usage_counts"]["mixed_mode_tasks"], 1)
        self.assertEqual(lesson["usage_counts"]["selected_without_prompt_inclusion"], 1)
        self.assertGreaterEqual(report["exclusions"].get("stale_current_adoption_state", 0), 1)
        self.assertGreaterEqual(report["exclusions"].get("incomplete_lesson_usage_stream", 0), 1)

    def test_model_profile_or_company_mismatch_splits_cohorts(self) -> None:
        for offset in range(5):
            _ingest_usage_task(self.ledger, 600 + offset, "inject", profile_id=11)
            _ingest_usage_task(self.ledger, 700 + offset, "shadow", profile_id=12)
        report = build_lesson_evaluation_report(self.ledger, min_per_group=5, now=NOW)
        self.assertEqual(report["status"], "insufficient_data")
        self.assertEqual(report["descriptive_cohorts_available"], 0)
        self.assertEqual(len(report["lessons"][0]["cohorts"]), 2)
        self.assertTrue(all(
            cohort["comparison"]["status"] == "insufficient_data"
            for cohort in report["lessons"][0]["cohorts"]
        ))

    def test_objective_and_scope_shape_fingerprints_split_workloads(self) -> None:
        for offset in range(5):
            _ingest_usage_task(
                self.ledger, 1400 + offset, "inject",
                objective="inventory a single root domain",
                scope_shape="root_domain:1",
            )
            _ingest_usage_task(
                self.ledger, 1500 + offset, "shadow",
                objective="inventory a single root domain",
                scope_shape="root_domain:5",
            )
        report = build_lesson_evaluation_report(self.ledger, min_per_group=5, now=NOW)
        self.assertEqual(report["status"], "insufficient_data")
        self.assertEqual(report["descriptive_cohorts_available"], 0)
        self.assertEqual(len(report["lessons"][0]["cohorts"]), 2)
        self.assertTrue(all(
            cohort["comparison"]["status"] == "insufficient_data"
            for cohort in report["lessons"][0]["cohorts"]
        ))

    def test_incomplete_model_profile_context_never_enters_a_comparison(self) -> None:
        for offset in range(5):
            _ingest_usage_task(
                self.ledger, 1200 + offset, "inject", profile_context_complete=False
            )
            _ingest_usage_task(
                self.ledger, 1300 + offset, "shadow", profile_context_complete=False
            )
        report = build_lesson_evaluation_report(self.ledger, min_per_group=5, now=NOW)
        self.assertEqual(report["status"], "insufficient_data")
        self.assertEqual(report["descriptive_cohorts_available"], 0)
        self.assertGreaterEqual(report["exclusions"].get("ambiguous_scope_or_model_profile", 0), 10)

    def test_task_scoped_lesson_never_claims_a_cross_task_control(self) -> None:
        for offset in range(5):
            _ingest_usage_task(self.ledger, 800 + offset, "inject")
            _ingest_usage_task(self.ledger, 900 + offset, "shadow")
        # Rebuild selected snapshots/state as task-scoped evidence in a separate ledger.
        with tempfile.TemporaryDirectory() as temp:
            ledger = EvidenceLedger(Path(temp) / "task-scope.sqlite3")
            for offset in range(5):
                bundle = copy.deepcopy(_bundle())
                task_id = 1000 + offset
                bundle["task_id"] = str(task_id)
                bundle["task"].update({
                    "id": str(task_id), "status": "done", "company_ids": [], "category_id": 4,
                    "llm_profile_id": 11, "llm_profile_ids": [11],
                    "active_llm_profile_id": 11, "llm_rotate": False, "task_mode": "standard",
                })
                bundle["outcome"].update({"task_id": task_id, "status": "done", "company_id": 0, "category_id": 4,
                    "findings": {"total": 1, "confirmed": 1, "open": 0, "false_positive": 0, "duplicate": 0},
                    "retests": {"reproduced": 1, "fixed": 1, "inconclusive": 0},
                    "tokens": {"input_tokens": 100, "output_tokens": 50},
                    "tool_calls": 2, "skill_misses": 0, "wall_seconds": 30})
                adoption_id = 701 + offset
                snap = {
                    "lesson_id": 17, "kind": "positive", "cue": "task only", "action": "Keep scope narrow.",
                    "category_id": 0, "company_id": 0, "origin_task_id": task_id, "scope_kind": "task",
                    "status": "adopted", "adoption_id": adoption_id, "evidence_support": 1, "lesson_sha256": LESSON_HASH,
                }
                task_context = _task_context(0, 4, 11)
                selected_id = task_id * 10 + 1
                state = {"adoption_id": adoption_id, "lesson_id": 17, "adoption_status": "active", "adopted_at": "2026-12-17T10:00:00Z",
                    "lesson_status": "adopted", "current_lesson_sha256": LESSON_HASH, "kind": "positive", "scope_kind": "task",
                    "category_id": 0, "company_id": 0, "origin_task_id": task_id}
                prompt = {"id": selected_id + 1, "task_id": task_id, "event_type": "prompt_included", "mode": "inject",
                    "task_context": task_context, "consumer_role": "planner", "selection_event_id": selected_id, "lesson_snapshot": [snap],
                    "prompt_block_sha256": PROMPT_HASH, "prompt_block_chars": 200, "created_at": "2026-12-18T01:00:00Z"}
                selection = {"id": selected_id, "task_id": task_id, "event_type": "selected", "mode": "inject",
                    "task_context": task_context, "lesson_snapshot": [snap], "created_at": "2026-12-18T00:59:00Z"}
                bundle["lesson_usage"] = {"items": [selection, prompt], "cursor": selected_id + 1, "since": 0, "limit": 250,
                    "has_more": False, "current_states": [state], "current_states_truncated": False,
                    "current_states_captured_at": "2026-12-18T01:00:00Z"}
                bundle["completeness"]["lesson_usage"].update({"retrieved": 2, "cursor": selected_id + 1,
                    "current_states_retrieved": 1, "current_states_captured_at": "2026-12-18T01:00:00Z"})
                ledger.ingest_bundle(bundle)
            report = build_lesson_evaluation_report(ledger, min_per_group=1, now=NOW)
            self.assertEqual(report["status"], "insufficient_data")
            self.assertEqual(report["exclusions"]["task_scoped_no_cross_task_control"], 5)

    def test_usage_ingestion_rejects_tampered_task_context_fingerprint(self) -> None:
        with self.assertRaises(ArtexEvidenceError):
            _ingest_usage_task(
                self.ledger, 1100, "inject", tamper_task_context_hash=True
            )
        inputs = self.ledger.lesson_evaluation_inputs()
        self.assertEqual(inputs["task_count"], 0)
        self.assertEqual(inputs["usage_event_count"], 0)

    def test_empty_ledger_and_invalid_limits_fail_safely(self) -> None:
        report = build_lesson_evaluation_report(self.ledger, now=NOW)
        self.assertEqual(report["status"], "insufficient_data")
        self.assertEqual(report["lessons"], [])
        with self.assertRaises(ValueError):
            build_lesson_evaluation_report(self.ledger, min_per_group=True, now=NOW)
        with self.assertRaises(ValueError):
            build_lesson_evaluation_report(self.ledger, max_age_hours=0, now=NOW)


if __name__ == "__main__":
    unittest.main(verbosity=2)
