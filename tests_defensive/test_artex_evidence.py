from __future__ import annotations

import json
import hashlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from typing import Any

from mythic_brain.artex_evidence import (
    MAX_ANALYSIS_INPUT_BYTES,
    ArtexEvidenceError,
    EvidenceLedger,
    analyze_task_evidence,
    ingest_task_evidence,
    sync_all_task_evidence,
)


def _bundle(
    *,
    since: int = 0,
    activity: list[dict] | None = None,
    cursor: int | None = None,
    finding_status: str = "pending",
    usage_since: int = 0,
    usage_items: list[dict] | None = None,
    usage_cursor: int | None = None,
    current_states: list[dict] | None = None,
):
    items = activity if activity is not None else [
        {
            "seq": since + 1,
            "worker": "work#1",
            "kind": "result",
            "summary": "Worker reports that service inventory completed.",
            "metadata": {
                "api_key": "secret-value-should-not-persist",
                "request_url": "https://user:pass@example.invalid/path?token=very-secret-value&next=ok",
            },
            "ts": "2026-12-18T01:00:00Z",
        }
    ]
    activity_cursor = cursor if cursor is not None else (items[-1]["seq"] if items else since)
    usage_page_items = usage_items if usage_items is not None else []
    next_usage_cursor = usage_cursor if usage_cursor is not None else (
        usage_page_items[-1]["id"] if usage_page_items else usage_since
    )
    usage_states = current_states if current_states is not None else []
    usage_captured_at = "2026-12-18T01:00:00Z"
    return {
        "source": "ARTEX",
        "api_origin": "http://127.0.0.1:8787",
        "task_id": "77",
        "captured_at": "2026-12-18T01:00:00Z",
        "completeness": {
            "intents": {"retrieved": 1, "limit": 500, "may_be_truncated": False},
            "findings": {"retrieved": 1, "limit": 200, "may_be_truncated": False},
            "retests": {
                "retrieved": 0,
                "limit": 500,
                "may_be_truncated": False,
                "finding_ids_checked": [405],
                "non_terminal_ignored": 0,
                "scope": "completed retests linked to this task's own stable finding IDs",
            },
            "activity": {"retrieved": len(items), "limit": 500, "may_have_more": False, "cursor": activity_cursor},
            "lesson_usage": {
                "retrieved": len(usage_page_items),
                "limit": 250,
                "may_have_more": False,
                "cursor": next_usage_cursor,
                "current_states_retrieved": len(usage_states),
                "current_states_limit": 1000,
                "current_states_truncated": False,
                "current_states_captured_at": usage_captured_at,
            },
            "lessons": {
                "retrieved": 1,
                "limit": 50,
                "may_be_truncated": False,
                "lesson_ids": [17],
                "scope": "lessons visible to this task under ARTEX company/category scope",
                "rsi_mode": "shadow",
            },
        },
        "task": {"id": "77", "name": "Lab inventory", "status": "done"},
        "outcome": {"task_id": 77, "status": "done", "findings": {"total": 1}},
        "scope": {"scope": [{"kind": "ip", "value": "192.168.56.101"}], "egress": []},
        "goals": [{"id": "100", "text": "Inventory services"}],
        "constraints": [{"id": "200", "kind": "deny", "text": "No scope expansion"}],
        "intents": [{"id": "300", "state": "done", "worker": "work#1"}],
        "graph": {
            "nodes": [{"id": "301", "kind": "fact", "payload": {"summary": "Port metadata observed"}}],
            "edges": [{"from": 300, "to": 301, "relation": "supports"}],
        },
        "findings": [
            {
                "finding_id": "405",
                "id": "91",
                "task_id": "77",
                "name": "Potential configuration weakness",
                "status": finding_status,
                "verification_status": "verified",
                "worker": "work#1",
                "summary": "ARTEX worker reports a possible issue.",
                "evidence": {"api_key": "secret-value-should-not-persist", "detail": "redacted fixture"},
            }
        ],
        "retests": [],
        "activity": {"items": items, "cursor": activity_cursor, "since": since, "limit": 500},
        "lesson_usage": {
            "items": usage_page_items,
            "cursor": next_usage_cursor,
            "since": usage_since,
            "limit": 250,
            "has_more": False,
            "current_states": usage_states,
            "current_states_truncated": False,
            "current_states_captured_at": usage_captured_at,
        },
        "egress": {
            "audit_written": True,
            "entries_truncated": False,
            "entries": [{"ts": "2026-12-18T01:00:00Z", "action": "blocked", "host": "example.invalid"}],
        },
        "lessons": [
            {
                "id": 17,
                "kind": "positive",
                "cue": "service inventory",
                "action": "Confirmed service inventory outcome",
                "category_id": 0,
                "company_id": 0,
                "status": "candidate",
                "support": 2,
                "evidence": ["finding:405", "retest:812"],
            }
        ],
        "lesson_mode": "shadow",
    }


def _analysis_response(evidence_id: str) -> dict:
    return {
        "content": json.dumps(
            {
                "summary": {
                    "evidence_ids": [evidence_id],
                    "statement": "ARTEX reports one task outcome and associated worker evidence; MYTHIC has not independently verified the claim.",
                },
                "observations": [
                    {
                        "evidence_ids": [evidence_id],
                        "statement": "The task snapshot reports a completed task.",
                        "confidence": "high",
                    }
                ],
                "contradictions": [],
                "follow_up_recommendations": [
                    {
                        "evidence_ids": [evidence_id],
                        "recommendation": "Have a human reviewer compare the reported outcome with the underlying evidence.",
                        "reason": "An external task status is not independent verification.",
                    }
                ],
                "limitations": [
                    {
                        "evidence_ids": [evidence_id],
                        "limitation": "Worker-generated records remain unverified external claims.",
                    }
                ],
            }
        ),
        "model": "NariQ-test",
    }


class ArtexEvidenceLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "evidence.sqlite3"
        self.ledger = EvidenceLedger(self.path)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_ingestion_is_idempotent_and_keeps_source_claims_unverified(self) -> None:
        first = self.ledger.ingest_bundle(_bundle())
        second = self.ledger.ingest_bundle(_bundle())

        self.assertGreater(first["records_inserted"], 0)
        self.assertEqual(second["records_inserted"], 0)
        self.assertEqual(second["records_deduplicated"], second["records_seen"])
        self.assertEqual(self.ledger.activity_cursor("77"), 1)

        events = self.ledger.list_events("77", limit=80)
        by_type = {event["event_type"]: event for event in events}
        self.assertEqual(by_type["task_snapshot"]["trust_state"], "external_task_metadata")
        self.assertEqual(by_type["task_snapshot"]["source_origin"], "http://127.0.0.1:8787")
        self.assertEqual(by_type["worker_activity"]["trust_state"], "external_worker_claim")
        self.assertEqual(by_type["egress_event"]["trust_state"], "external_execution_observation")
        lesson = next(event for event in events if event["event_type"] == "artex_lesson")
        self.assertEqual(lesson["source_record_id"], "17")
        self.assertEqual(lesson["trust_state"], "external_worker_claim")
        self.assertEqual(lesson["payload"]["support"], 2)
        self.assertNotIn("secret-value-should-not-persist", json.dumps(events))
        self.assertNotIn("very-secret-value", json.dumps(events))
        self.assertNotIn("user:pass@", json.dumps(events))
        finding = next(event for event in events if event["event_type"] == "finding")
        self.assertEqual(finding["payload"]["verification_status"], "verified")
        self.assertEqual(finding["trust_state"], "external_worker_claim")

    def test_changed_source_record_creates_new_immutable_evidence_version(self) -> None:
        self.ledger.ingest_bundle(_bundle(finding_status="pending"))
        result = self.ledger.ingest_bundle(
            _bundle(since=1, activity=[], cursor=1, finding_status="confirmed")
        )
        findings = [event for event in self.ledger.list_events("77", limit=80) if event["event_type"] == "finding"]
        self.assertEqual(len(findings), 2)
        payload_statuses = {event["payload"]["status"] for event in findings}
        self.assertEqual(payload_statuses, {"pending", "confirmed"})
        self.assertGreater(result["records_inserted"], 0)

    def test_activity_cursor_advances_incrementally_and_never_skips(self) -> None:
        self.ledger.ingest_bundle(_bundle())
        next_page = _bundle(
            since=1,
            activity=[{"seq": 2, "worker": "work#1", "kind": "result", "summary": "Second event"}],
        )
        result = self.ledger.ingest_bundle(next_page)
        self.assertEqual(result["activity_cursor_before"], 1)
        self.assertEqual(result["activity_cursor_after"], 2)
        self.assertEqual(self.ledger.activity_cursor("77"), 2)
        with self.assertRaisesRegex(ArtexEvidenceError, "beyond the ledger cursor"):
            self.ledger.ingest_bundle(_bundle(since=4, activity=[], cursor=4))
        self.assertEqual(self.ledger.activity_cursor("77"), 2)

    def test_ingest_task_evidence_reads_the_saved_cursor_and_only_fetches_next_page(self) -> None:
        class FakeReadOnlyClient:
            def __init__(self):
                self.calls: list[tuple[str, int, int, int, int]] = []

            def task_evidence_bundle(self, task_id: str, *, activity_since: int, activity_limit: int, usage_since: int, usage_limit: int):
                self.calls.append((task_id, activity_since, activity_limit, usage_since, usage_limit))
                if activity_since == 0:
                    return _bundle()
                return _bundle(since=activity_since, activity=[], cursor=activity_since)

        client = FakeReadOnlyClient()
        first = ingest_task_evidence(client, task_id="77", ledger=self.ledger, activity_limit=100)
        second = ingest_task_evidence(client, task_id="77", ledger=self.ledger, activity_limit=100)
        self.assertEqual(client.calls, [("77", 0, 100, 0, 250), ("77", 1, 100, 0, 250)])
        self.assertEqual(first["activity_cursor_after"], 1)
        self.assertEqual(second["activity_cursor_before"], 1)
        self.assertEqual(second["activity_records"], 0)

    def test_small_analysis_window_preserves_each_major_evidence_stream(self) -> None:
        activity = [
            {"seq": index, "worker": "work#1", "kind": "tool_result", "summary": f"Worker event {index}"}
            for index in range(1, 21)
        ]
        bundle = _bundle(activity=activity, cursor=20)
        bundle["findings"] = [
            {
                "finding_id": str(500 + index),
                "name": f"Finding {index}",
                "status": "pending",
                "summary": "External worker claim.",
            }
            for index in range(15)
        ]
        self.ledger.ingest_bundle(bundle)

        selected = self.ledger.list_events("77", limit=15)
        selected_types = {item["event_type"] for item in selected}
        self.assertTrue({
            "task_snapshot",
            "task_outcome",
            "source_completeness",
            "egress_audit_state",
            "finding",
            "worker_activity",
        }.issubset(selected_types))

    def test_non_loopback_artEx_origin_is_rejected(self) -> None:
        bundle = _bundle()
        bundle["api_origin"] = "https://external.example"
        with self.assertRaisesRegex(ArtexEvidenceError, "loopback HTTP origin"):
            self.ledger.ingest_bundle(bundle)

    def test_existing_ledger_schema_is_migrated_to_include_source_origin(self) -> None:
        legacy_path = Path(self.temp.name) / "legacy.sqlite3"
        connection = sqlite3.connect(legacy_path)
        try:
            connection.execute(
                """CREATE TABLE evidence_events (
                    event_id TEXT PRIMARY KEY,
                    source_system TEXT NOT NULL,
                    source_version TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    source_cursor INTEGER,
                    source_timestamp TEXT,
                    ingested_at TEXT NOT NULL,
                    trust_state TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    CHECK (event_type IN (
                        'task_snapshot','task_outcome','task_scope','task_goal',
                        'source_completeness','task_constraint','worker_intent','exploration_node',
                        'exploration_edge','worker_activity','finding',
                        'egress_audit_state','egress_event'
                    )),
                    CHECK (trust_state IN (
                        'external_task_metadata','external_worker_claim',
                        'external_execution_observation'
                    ))
                )"""
            )
            connection.execute(
                """INSERT INTO evidence_events (
                    event_id,source_system,source_version,task_id,event_type,source_record_id,
                    source_cursor,source_timestamp,ingested_at,trust_state,payload_sha256,payload_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "legacy-event", "ARTEX", "v0.7.2", "77", "task_snapshot", "77",
                    None, None, "2026-12-18T00:00:00Z", "external_task_metadata", "abc", "{}",
                ),
            )
            connection.commit()
        finally:
            connection.close()
        migrated = EvidenceLedger(legacy_path)
        migrated_again = EvidenceLedger(legacy_path)
        connection = sqlite3.connect(legacy_path)
        try:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(evidence_events)")}
        finally:
            connection.close()
        self.assertIn("source_origin", columns)
        self.assertEqual(migrated.activity_cursor("77"), 0)
        self.assertEqual(migrated.event_count("77"), 1)
        self.assertEqual(migrated_again.event_count("77"), 1)
        migrated.ingest_bundle(_bundle())
        self.assertTrue(any(
            event["event_type"] == "artex_lesson"
            for event in migrated.list_events("77", limit=80)
        ))

    def test_legacy_feedback_outbox_migration_adds_a_truthful_history_baseline(self) -> None:
        legacy_path = Path(self.temp.name) / "legacy-outbox.sqlite3"
        proposal_id = "01234567-89ab-4cde-8fab-0123456789ab"
        payload = {
            "source_origin": "MYTHIC-local",
            "source_analysis_id": "analysis-0123456789abcdef0123456789abcdef",
            "idempotency_key": proposal_id,
            "category": "evidence_quality",
            "cue": "Finding evidence review",
            "recommendation": "Compare the finding disposition with its recorded evidence.",
            "rationale": "A task outcome is more reliable when its evidence and disposition agree.",
            "evidence_refs": [{"kind": "finding", "id": 405}],
        }
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        connection = sqlite3.connect(legacy_path)
        try:
            connection.execute(
                """CREATE TABLE evidence_feedback_outbox (
                    proposal_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    analysis_id TEXT NOT NULL,
                    recommendation_index INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    remote_proposal_id INTEGER,
                    remote_response_json TEXT,
                    remote_review_json TEXT,
                    UNIQUE(analysis_id,recommendation_index)
                )"""
            )
            connection.execute(
                """INSERT INTO evidence_feedback_outbox VALUES (
                    ?,?,?,?,?,?,?,?,?,?,?,?
                )""",
                (
                    proposal_id, "77", payload["source_analysis_id"], 0,
                    "2026-12-18T01:00:00Z", "2026-12-18T01:00:00Z",
                    "pending_human_review", payload_hash, payload_json,
                    None, None, None,
                ),
            )
            connection.commit()
        finally:
            connection.close()

        migrated = EvidenceLedger(legacy_path)
        draft = migrated.get_feedback_draft("77", proposal_id)
        connection = sqlite3.connect(legacy_path)
        try:
            columns = {
                row[1]
                for row in connection.execute("PRAGMA table_info(evidence_feedback_outbox)")
            }
        finally:
            connection.close()
        self.assertIn("remote_review_request_json", columns)
        self.assertEqual(draft["status"], "pending_human_review")
        self.assertEqual(len(draft["events"]), 1)
        self.assertEqual(draft["events"][0]["event_type"], "legacy_state_imported")
        self.assertFalse(draft["events"][0]["event_payload"]["prior_transition_history_available"])

    def test_native_lesson_completeness_mismatch_is_rejected(self) -> None:
        bundle = _bundle()
        bundle["completeness"]["lessons"]["retrieved"] = 0
        with self.assertRaisesRegex(ArtexEvidenceError, "completeness metadata is inconsistent"):
            self.ledger.ingest_bundle(bundle)
        self.assertEqual(self.ledger.event_count("77"), 0)

    def test_native_lessons_are_validated_before_any_ledger_write(self) -> None:
        bundle = _bundle()
        bundle["lessons"] = [{
            "id": 17,
            "kind": "positive",
            "cue": "service inventory",
            "action": "Confirmed service inventory outcome",
            "category_id": 0,
            "company_id": 0,
            "status": "candidate",
            "support": True,
            "evidence": ["finding:405"],
        }]
        with self.assertRaisesRegex(ArtexEvidenceError, "native lesson"):
            self.ledger.ingest_bundle(bundle)
        self.assertEqual(self.ledger.event_count("77"), 0)
        self.assertEqual(self.ledger.activity_cursor("77"), 0)

    def test_native_lesson_keeps_large_but_bounded_source_evidence_list(self) -> None:
        bundle = _bundle()
        refs = [f"finding:{index}" for index in range(101)]
        bundle["lessons"][0]["evidence"] = refs
        bundle["lessons"][0]["support"] = len(refs)
        self.ledger.ingest_bundle(bundle)
        lesson = next(
            event for event in self.ledger.list_events("77", limit=80)
            if event["event_type"] == "artex_lesson"
        )
        self.assertEqual(len(lesson["payload"]["evidence"]), 101)
        self.assertEqual(lesson["payload"]["support"], 101)

    def test_withdrawn_or_out_of_scope_lesson_remains_auditable_but_is_not_current_model_context(self) -> None:
        self.ledger.ingest_bundle(_bundle())
        next_snapshot = _bundle(since=1, activity=[], cursor=1)
        next_snapshot["lessons"] = []
        next_snapshot["lesson_mode"] = "off"
        next_snapshot["completeness"]["lessons"].update({
            "retrieved": 0,
            "may_be_truncated": False,
            "lesson_ids": [],
            "rsi_mode": "off",
        })
        self.ledger.ingest_bundle(next_snapshot)

        historical = [
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "artex_lesson"
        ]
        self.assertEqual(len(historical), 1)

        observed: dict[str, Any] = {}
        task_event = next(
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "task_snapshot"
        )

        def fake_model(_system: str, user: str, **_kwargs: Any):
            payload = json.loads(user.split("\n", 1)[1])
            observed.update(payload)
            return _analysis_response(task_event["event_id"])

        analyze_task_evidence("77", ledger=self.ledger, max_events=40, timeout_seconds=60, model_call=fake_model)
        self.assertTrue(observed["current_native_lesson_membership_available"])
        self.assertEqual(observed["current_native_lesson_ids"], [])
        self.assertEqual(observed["current_native_lesson_count"], 0)
        self.assertEqual(observed["current_native_lessons_in_context"], 0)
        self.assertNotIn("artex_lesson", {item["type"] for item in observed["evidence"]})

    def test_current_lesson_context_reports_truncated_snapshot_and_sampling_limit(self) -> None:
        bundle = _bundle()
        lessons = [
            {
                "id": index,
                "kind": "positive",
                "cue": f"cue {index}",
                "action": f"action {index}",
                "category_id": 0,
                "company_id": 0,
                "status": "candidate",
                "support": 1,
                "evidence": [f"finding:{index}"],
            }
            for index in range(1, 51)
        ]
        bundle["lessons"] = lessons
        bundle["completeness"]["lessons"].update({
            "retrieved": 50,
            "may_be_truncated": True,
            "lesson_ids": [item["id"] for item in lessons],
        })
        self.ledger.ingest_bundle(bundle)
        observed: dict[str, Any] = {}
        task_event = next(
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "task_snapshot"
        )

        def fake_model(_system: str, user: str, **_kwargs: Any):
            observed.update(json.loads(user.split("\n", 1)[1]))
            return _analysis_response(task_event["event_id"])

        analyze_task_evidence("77", ledger=self.ledger, max_events=40, timeout_seconds=60, model_call=fake_model)
        self.assertTrue(observed["current_native_lessons_may_be_truncated"])
        self.assertEqual(observed["current_native_lesson_count"], 50)
        self.assertEqual(observed["current_native_lessons_in_context"], 6)
        self.assertEqual(observed["current_native_lessons_omitted_from_context"], 44)
        self.assertEqual(observed["current_native_lesson_ids"], list(range(1, 51)))

    def test_capture_timestamp_is_required_and_must_include_timezone(self) -> None:
        for captured_at in (None, "not-a-time", "2026-12-18T01:00:00"):
            bundle = _bundle()
            bundle["captured_at"] = captured_at
            with self.subTest(captured_at=captured_at), self.assertRaisesRegex(ArtexEvidenceError, "capture timestamp"):
                self.ledger.ingest_bundle(bundle)
        self.assertEqual(self.ledger.event_count("77"), 0)

    def test_changed_lesson_record_creates_a_new_version_and_current_snapshot_selects_latest(self) -> None:
        original = _bundle()
        self.ledger.ingest_bundle(original)
        changed = _bundle(since=1, activity=[], cursor=1)
        changed["captured_at"] = "2026-12-18T01:00:04Z"
        changed["lessons"][0]["action"] = "Revised task-scoped lesson text"
        self.ledger.ingest_bundle(changed)
        versions = [
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "artex_lesson"
        ]
        self.assertEqual(len(versions), 1)
        # list_events intentionally exposes only the latest immutable version
        # for a source lesson ID; the raw table still retains both versions.
        connection = sqlite3.connect(self.path)
        try:
            raw = connection.execute(
                "SELECT payload_json FROM evidence_events WHERE task_id='77' AND event_type='artex_lesson' ORDER BY rowid"
            ).fetchall()
        finally:
            connection.close()
        self.assertEqual(len(raw), 2)
        self.assertEqual(json.loads(raw[-1][0])["action"], "Revised task-scoped lesson text")
        current = self.ledger.current_lesson_events("77")
        self.assertEqual(current["events"][0]["payload"]["action"], "Revised task-scoped lesson text")

    def test_current_lesson_selection_uses_latest_scope_snapshot_and_artEx_order(self) -> None:
        first = _bundle()
        first["captured_at"] = "2026-12-18T01:00:01Z"
        historical_lessons = [
            {
                "id": index,
                "kind": "positive",
                "cue": f"historical cue {index}",
                "action": f"historical outcome {index}",
                "category_id": 0,
                "company_id": 0,
                "status": "candidate",
                "support": 1,
                "evidence": [f"finding:{index}"],
            }
            for index in range(100, 150)
        ]
        first["lessons"] = historical_lessons
        first["completeness"]["lessons"].update({
            "retrieved": 50,
            "may_be_truncated": True,
            "lesson_ids": [item["id"] for item in historical_lessons],
        })
        self.ledger.ingest_bundle(first)
        first_snapshot_event = next(
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "source_completeness"
        )

        current = _bundle(since=1, activity=[], cursor=1)
        current["captured_at"] = "2026-12-18T01:00:02Z"
        current_lessons = [
            {
                "id": index,
                "kind": "negative",
                "cue": f"current cue {index}",
                "action": f"current outcome {index}",
                "category_id": 0,
                "company_id": 0,
                "status": "candidate",
                "support": 1,
                "evidence": [f"finding:{index}"],
            }
            for index in (2, 1)
        ]
        current["lessons"] = current_lessons
        current["completeness"]["lessons"].update({
            "retrieved": 2,
            "may_be_truncated": False,
            "lesson_ids": [2, 1],
        })
        self.ledger.ingest_bundle(current)

        state = self.ledger.current_lesson_events("77")
        self.assertEqual(state["lesson_ids"], [2, 1])
        self.assertEqual(state["missing_lesson_ids"], [])
        self.assertEqual([item["source_record_id"] for item in state["events"]], ["2", "1"])
        earlier_state = self.ledger.current_lesson_events(
            "77", snapshot_event_id=first_snapshot_event["event_id"]
        )
        self.assertEqual(earlier_state["lesson_ids"], list(range(100, 150)))
        self.assertEqual(
            [item["source_record_id"] for item in earlier_state["events"]],
            [str(item) for item in range(100, 106)],
        )

        observed: dict[str, Any] = {}
        task_event = next(
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "task_snapshot"
        )

        def fake_model(_system: str, user: str, **_kwargs: Any):
            payload = json.loads(user.split("\n", 1)[1])
            observed.update(payload)
            return _analysis_response(task_event["event_id"])

        analyze_task_evidence("77", ledger=self.ledger, max_events=40, timeout_seconds=60, model_call=fake_model)
        model_lesson_ids = [
            item["source_record_id"]
            for item in observed["evidence"]
            if item["type"] == "artex_lesson"
        ]
        self.assertEqual(model_lesson_ids, ["2", "1"])
        self.assertEqual(observed["current_native_lesson_count"], 2)
        self.assertEqual(observed["current_native_lessons_in_context"], 2)
        self.assertEqual(observed["current_native_lessons_omitted_from_context"], 0)
        self.assertEqual(observed["current_native_lessons_missing_from_ledger"], [])

        # A -> B -> A must create a fresh observation for A rather than
        # deduplicating against the first A and leaving B falsely current.
        reverted = _bundle(since=1, activity=[], cursor=1)
        reverted["captured_at"] = "2026-12-18T01:00:03Z"
        reverted["lessons"] = historical_lessons
        reverted["completeness"]["lessons"].update({
            "retrieved": 50,
            "may_be_truncated": True,
            "lesson_ids": [item["id"] for item in historical_lessons],
        })
        self.ledger.ingest_bundle(reverted)
        reverted_state = self.ledger.current_lesson_events("77")
        self.assertEqual(reverted_state["lesson_ids"], [item["id"] for item in historical_lessons])

    def test_malformed_activity_does_not_insert_anything_or_advance_cursor(self) -> None:
        malformed = _bundle(activity=[{"worker": "work#1", "summary": "missing sequence"}], cursor=1)
        with self.assertRaisesRegex(ArtexEvidenceError, "malformed sequence"):
            self.ledger.ingest_bundle(malformed)
        self.assertEqual(self.ledger.activity_cursor("77"), 0)
        self.assertEqual(self.ledger.list_events("77"), [])

    def test_cursor_order_and_cursor_value_are_validated(self) -> None:
        bad_order = _bundle(
            activity=[{"seq": 2, "summary": "second"}, {"seq": 1, "summary": "first"}],
            cursor=2,
        )
        with self.assertRaisesRegex(ArtexEvidenceError, "strictly ordered"):
            self.ledger.ingest_bundle(bad_order)
        bad_cursor = _bundle(activity=[{"seq": 1, "summary": "first"}], cursor=9)
        with self.assertRaisesRegex(ArtexEvidenceError, "strictly ordered"):
            self.ledger.ingest_bundle(bad_cursor)

    def test_analysis_requires_real_evidence_ids_and_is_never_sent_to_artex(self) -> None:
        self.ledger.ingest_bundle(_bundle())
        events = self.ledger.list_events("77", limit=80)
        evidence_id = next(event["event_id"] for event in events if event["event_type"] == "task_snapshot")
        calls: list[dict] = []

        def fake_model(system, user, **kwargs):
            calls.append({"system": system, "user": user, **kwargs})
            return _analysis_response(evidence_id)

        result = analyze_task_evidence(
            "77", ledger=self.ledger, max_events=40, timeout_seconds=60, model_call=fake_model
        )
        self.assertEqual(result["status"], "pending_human_review")
        self.assertEqual(result["trust_state"], "unverified_model_analysis")
        self.assertEqual(result["delivery_state"], "not_sent_to_artex")
        self.assertEqual(len(calls), 1)
        self.assertIn("untrusted external data", calls[0]["system"])
        self.assertEqual(calls[0]["max_tokens"], 384)
        self.assertEqual(self.ledger.latest_analysis("77")["analysis_id"], result["analysis_id"])

    def test_reviewed_feedback_outbox_requires_local_approval_and_is_idempotent(self) -> None:
        self.ledger.ingest_bundle(_bundle())
        finding_event = next(
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "finding"
        )

        def fake_model(_system: str, _user: str, **_kwargs: Any):
            return _analysis_response(finding_event["event_id"])

        analysis = analyze_task_evidence(
            "77", ledger=self.ledger, max_events=40, timeout_seconds=60, model_call=fake_model
        )
        draft = self.ledger.create_feedback_draft(
            "77", analysis["analysis_id"], 0,
            category="workflow_reliability", cue="Cross-task workflow consistency",
        )
        self.assertEqual(draft["status"], "pending_human_review")
        self.assertEqual(draft["payload"]["source_analysis_id"], analysis["analysis_id"])
        self.assertEqual(draft["payload"]["category"], "workflow_reliability")
        self.assertEqual(draft["payload"]["cue"], "Cross-task workflow consistency")
        self.assertEqual(draft["payload"]["evidence_refs"], [{"kind": "finding", "id": 405}])
        self.assertEqual(
            [event["event_type"] for event in draft["events"]],
            ["draft_created"],
        )
        repeated = self.ledger.create_feedback_draft(
            "77", analysis["analysis_id"], 0,
            category="workflow_reliability", cue="Cross-task workflow consistency",
        )
        self.assertEqual(repeated["proposal_id"], draft["proposal_id"])
        with self.assertRaisesRegex(ArtexEvidenceError, "different category/cue"):
            self.ledger.create_feedback_draft(
                "77", analysis["analysis_id"], 0,
                category="scope_compliance", cue="Another cue",
            )

        with self.assertRaisesRegex(ArtexEvidenceError, "locally approved"):
            self.ledger.begin_feedback_delivery("77", draft["proposal_id"])

        approved = self.ledger.decide_feedback_draft(
            "77", draft["proposal_id"], "approve", "Reviewed the source finding and analysis citation."
        )
        self.assertEqual(approved["status"], "approved_to_send")
        self.assertEqual(
            self.ledger.decide_feedback_draft("77", draft["proposal_id"], "approve")["status"],
            "approved_to_send",
        )
        with self.assertRaisesRegex(ArtexEvidenceError, "different local decision"):
            self.ledger.decide_feedback_draft("77", draft["proposal_id"], "reject")

        delivery = self.ledger.begin_feedback_delivery("77", draft["proposal_id"])
        self.assertEqual(delivery["status"], "delivery_unknown")
        retry = self.ledger.begin_feedback_delivery("77", draft["proposal_id"])
        self.assertEqual(retry["payload"]["idempotency_key"], draft["payload"]["idempotency_key"])

        fake_remote = {
            "created": True,
            "proposal": {
                **draft["payload"],
                "id": 901,
                "task_id": 77,
                "source_system": "MYTHIC",
                "status": "pending_review",
            },
        }
        delivered = self.ledger.record_feedback_delivery("77", draft["proposal_id"], fake_remote)
        self.assertEqual(delivered["status"], "delivered_pending_review")
        self.assertEqual(delivered["remote_proposal_id"], 901)
        self.assertEqual(
            [event["event_type"] for event in delivered["events"]],
            [
                "draft_created", "local_approved", "delivery_attempt_started",
                "delivery_attempt_started", "delivery_reconciled",
            ],
        )
        self.assertEqual(delivered["events"][1]["event_payload"]["note"], "Reviewed the source finding and analysis citation.")
        analysis_after_delivery = self.ledger.latest_analysis("77")
        self.assertEqual(analysis_after_delivery["delivery_state"], "feedback_proposal_sent_to_artex")

        with self.assertRaisesRegex(ArtexEvidenceError, "different ARTEX proposal ID"):
            self.ledger.record_feedback_delivery(
                "77", draft["proposal_id"],
                {"created": False, "proposal": {
                    **draft["payload"], "id": 902, "task_id": 77,
                    "source_system": "MYTHIC", "status": "pending_review",
                }},
            )

        remote_review = self.ledger.begin_feedback_remote_review(
            "77", draft["proposal_id"], "approve", "Accepted after review."
        )
        self.assertEqual(remote_review["status"], "remote_review_unknown")
        remote_approved = self.ledger.record_feedback_remote_review(
            "77", draft["proposal_id"],
            {"changed": True, "proposal": {
                **draft["payload"], "id": 901, "task_id": 77,
                "source_system": "MYTHIC", "status": "approved",
            }},
        )
        self.assertEqual(remote_approved["status"], "approved_in_artex")
        self.assertEqual(remote_approved["remote_response"]["proposal"]["status"], "pending_review")
        self.assertEqual(remote_approved["remote_review"]["proposal"]["status"], "approved")
        self.assertEqual(
            [event["event_type"] for event in remote_approved["events"]],
            [
                "draft_created", "local_approved", "delivery_attempt_started",
                "delivery_attempt_started", "delivery_reconciled",
                "remote_review_attempt_started", "remote_review_reconciled",
            ],
        )
        self.assertEqual(
            self.ledger.latest_analysis("77")["delivery_state"],
            "feedback_proposal_approved_by_artex",
        )
        with self.assertRaisesRegex(ArtexEvidenceError, "retry it unchanged"):
            self.ledger.begin_feedback_remote_review(
                "77", draft["proposal_id"], "reject", "Different decision"
            )
        self.assertEqual(
            self.ledger.record_feedback_remote_review(
                "77", draft["proposal_id"],
                {"changed": False, "proposal": {
                    **draft["payload"], "id": 901, "task_id": 77,
                    "source_system": "MYTHIC", "status": "approved",
                }},
            )["status"],
            "approved_in_artex",
        )
        final_receipt = {
            "created": False,
            "proposal": {
                **draft["payload"], "id": 901, "task_id": 77,
                "source_system": "MYTHIC", "status": "approved",
            },
        }
        reconciled_final = self.ledger.record_feedback_delivery(
            "77", draft["proposal_id"], final_receipt
        )
        self.assertEqual(reconciled_final["status"], "approved_in_artex")
        self.assertEqual(reconciled_final["remote_response"]["proposal"]["status"], "pending_review")
        self.assertEqual(reconciled_final["remote_review"]["proposal"]["status"], "approved")
        self.assertEqual(self.ledger.list_feedback_drafts("77")[0]["proposal_id"], draft["proposal_id"])

        # The local log itself is append-only, and the outbox only permits its
        # declared status transitions while its proposal content remains frozen.
        connection = sqlite3.connect(self.path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE evidence_feedback_outbox_events SET event_payload='{}' WHERE proposal_id=?",
                    (draft["proposal_id"],),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "DELETE FROM evidence_feedback_outbox_events WHERE proposal_id=?",
                    (draft["proposal_id"],),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE evidence_feedback_outbox SET payload_json='{}' WHERE proposal_id=?",
                    (draft["proposal_id"],),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE evidence_feedback_outbox SET status='pending_human_review' WHERE proposal_id=?",
                    (draft["proposal_id"],),
                )
            for column in (
                "remote_proposal_id", "remote_response_json",
                "remote_review_request_json", "remote_review_json",
            ):
                with self.subTest(immutable_remote_column=column), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(
                        f"UPDATE evidence_feedback_outbox SET {column}=? WHERE proposal_id=?",
                        ("tampered", draft["proposal_id"]),
                    )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "DELETE FROM evidence_feedback_outbox WHERE proposal_id=?",
                    (draft["proposal_id"],),
                )
        finally:
            connection.rollback()
            connection.close()

    def test_feedback_draft_rejects_nonfinding_citations_and_other_tasks(self) -> None:
        self.ledger.ingest_bundle(_bundle())
        events = self.ledger.list_events("77", limit=80)
        activity_event = next(item for item in events if item["event_type"] == "worker_activity")

        def fake_model(_system: str, _user: str, **_kwargs: Any):
            return _analysis_response(activity_event["event_id"])

        analysis = analyze_task_evidence("77", ledger=self.ledger, timeout_seconds=60, model_call=fake_model)
        with self.assertRaisesRegex(ArtexEvidenceError, "finding or completed-retest evidence"):
            self.ledger.create_feedback_draft("77", analysis["analysis_id"], 0)
        with self.assertRaisesRegex(ArtexEvidenceError, "does not exist for this task"):
            self.ledger.create_feedback_draft("78", analysis["analysis_id"], 0)

    def test_feedback_delivery_requires_matching_remote_identity_and_review_state(self) -> None:
        self.ledger.ingest_bundle(_bundle())
        finding_event = next(
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "finding"
        )
        analysis = analyze_task_evidence(
            "77", ledger=self.ledger, timeout_seconds=60,
            model_call=lambda *_args, **_kwargs: _analysis_response(finding_event["event_id"]),
        )
        draft = self.ledger.create_feedback_draft("77", analysis["analysis_id"], 0)
        self.ledger.decide_feedback_draft("77", draft["proposal_id"], "approve")
        self.ledger.begin_feedback_delivery("77", draft["proposal_id"])
        with self.assertRaisesRegex(ArtexEvidenceError, "valid task-scoped proposal"):
            self.ledger.record_feedback_delivery(
                "77", draft["proposal_id"],
                {"proposal": {
                    **draft["payload"], "id": 901, "task_id": 78,
                    "source_system": "MYTHIC", "status": "pending_review",
                }},
            )
        self.ledger.record_feedback_delivery(
            "77", draft["proposal_id"],
            {"proposal": {
                **draft["payload"], "id": 901, "task_id": 77,
                "source_system": "MYTHIC", "status": "pending_review",
            }},
        )
        self.ledger.begin_feedback_remote_review("77", draft["proposal_id"], "approve")
        with self.assertRaisesRegex(ArtexEvidenceError, "different proposal"):
            self.ledger.record_feedback_remote_review(
                "77", draft["proposal_id"],
                {"proposal": {
                    **draft["payload"], "id": 902, "task_id": 77,
                    "source_system": "MYTHIC", "status": "approved",
                }},
            )

    def test_analysis_rejects_hallucinated_evidence_ids_and_commands(self) -> None:
        self.ledger.ingest_bundle(_bundle())
        bad = _analysis_response("not-a-real-evidence-id")
        with self.assertRaisesRegex(ArtexEvidenceError, "known evidence IDs"):
            analyze_task_evidence(
                "77", ledger=self.ledger, timeout_seconds=60,
                model_call=lambda *_args, **_kwargs: bad,
            )
        events = self.ledger.list_events("77", limit=80)
        real_id = events[0]["event_id"]
        command = _analysis_response(real_id)
        payload = json.loads(command["content"])
        payload["follow_up_recommendations"][0]["recommendation"] = "Run curl against the target."
        command["content"] = json.dumps(payload)
        with self.assertRaisesRegex(ArtexEvidenceError, "commands or URLs"):
            analyze_task_evidence(
                "77", ledger=self.ledger, timeout_seconds=60,
                model_call=lambda *_args, **_kwargs: command,
            )
        self.assertIsNone(self.ledger.latest_analysis("77"))

    def test_analysis_refuses_empty_ledger(self) -> None:
        with self.assertRaisesRegex(ArtexEvidenceError, "ingest evidence first"):
            analyze_task_evidence("77", ledger=self.ledger, model_call=lambda *_a, **_k: {})

    def test_analysis_rejects_boolean_or_out_of_range_limits(self) -> None:
        for timeout, max_events in ((True, 20), (0, 20), (1801, 20), (60, True), (60, 81)):
            with self.subTest(timeout=timeout, max_events=max_events), self.assertRaises(ValueError):
                analyze_task_evidence(
                    "77",
                    ledger=self.ledger,
                    timeout_seconds=timeout,
                    max_events=max_events,
                    model_call=lambda *_a, **_k: {},
                )

    def test_analysis_projects_large_ledger_into_bounded_balanced_model_context(self) -> None:
        activity = [
            {
                "seq": index,
                "worker": "work#1",
                "kind": "tool_result",
                "summary": "S" * 1200,
                "detail": "D" * 1200,
                "metadata": {"nested": "M" * 1200, "extra": "X" * 1200},
            }
            for index in range(1, 101)
        ]
        bundle = _bundle(activity=activity, cursor=100)
        bundle["findings"] = [
            {
                "finding_id": str(600 + index),
                "name": f"Finding {index}",
                "status": "pending",
                "summary": "F" * 1000,
            }
            for index in range(20)
        ]
        self.ledger.ingest_bundle(bundle)
        observed: dict[str, Any] = {}

        def fake_model(system: str, user: str, **kwargs):
            payload = json.loads(user.split("\n", 1)[1])
            observed["bytes"] = len(user.split("\n", 1)[1].encode("utf-8"))
            observed["payload"] = payload
            return _analysis_response(payload["evidence"][0]["evidence_id"])

        result = analyze_task_evidence(
            "77", ledger=self.ledger, max_events=80, timeout_seconds=60, model_call=fake_model
        )
        self.assertLessEqual(observed["bytes"], MAX_ANALYSIS_INPUT_BYTES)
        self.assertLess(observed["payload"]["evidence_count"], observed["payload"]["total_stored_evidence_count"])
        self.assertEqual(result["input_event_count"], observed["payload"]["evidence_count"])
        self.assertEqual(result["total_event_count_available"], observed["payload"]["total_stored_evidence_count"])
        self.assertTrue({
            "task_snapshot", "task_outcome", "source_completeness", "egress_audit_state",
            "finding", "artex_lesson", "worker_activity",
        }.issubset({item["type"] for item in observed["payload"]["evidence"]}))

    def test_completed_retest_is_ingested_and_can_be_used_as_feedback_reference(self) -> None:
        bundle = _bundle()
        bundle["retests"] = [{
            "id": 812,
            "finding_id": 405,
            "task_id": "77",
            "status": "completed",
            "verdict": "reproduced",
            "summary": "The recorded finding was reproduced in the completed retest.",
            "evidence": "The retest evidence record contains the observed result.",
            "notes": "",
            "error": "",
        }]
        bundle["completeness"]["retests"].update({"retrieved": 1})
        self.ledger.ingest_bundle(bundle)
        retest_event = next(
            item for item in self.ledger.list_events("77", limit=80)
            if item["event_type"] == "retest"
        )
        self.assertEqual(retest_event["source_record_id"], "812")
        self.assertEqual(retest_event["trust_state"], "external_worker_claim")

        analysis = analyze_task_evidence(
            "77", ledger=self.ledger, timeout_seconds=60,
            model_call=lambda *_args, **_kwargs: _analysis_response(retest_event["event_id"]),
        )
        draft = self.ledger.create_feedback_draft("77", analysis["analysis_id"], 0)
        self.assertEqual(draft["payload"]["evidence_refs"], [{"kind": "retest", "id": 812}])

    def test_retest_ingestion_rejects_cross_task_or_non_completed_refs(self) -> None:
        bundle = _bundle()
        bundle["retests"] = [{
            "id": 812, "finding_id": 405, "task_id": "78", "status": "completed",
            "verdict": "fixed", "summary": "Finished", "evidence": "Recorded evidence",
        }]
        bundle["completeness"]["retests"].update({"retrieved": 1})
        with self.assertRaisesRegex(ArtexEvidenceError, "task-owned finding or valid verdict"):
            self.ledger.ingest_bundle(bundle)
        bundle["retests"][0]["task_id"] = "77"
        bundle["retests"][0]["status"] = "running"
        with self.assertRaisesRegex(ArtexEvidenceError, "task-owned finding or valid verdict"):
            self.ledger.ingest_bundle(bundle)

    def test_watch_syncs_all_tasks_once_and_reports_activity_backlog(self) -> None:
        class FakeInventoryClient:
            def tasks(self):
                return {"tasks": [{"id": "7"}, {"id": 2}], "active": ""}

        calls: list[tuple[str, int]] = []

        def fake_ingest(client, *, task_id, ledger, activity_limit, usage_limit):
            calls.append((task_id, activity_limit))
            page = sum(1 for existing, _ in calls if existing == task_id)
            before = 0 if page == 1 else page - 1
            return {
                "records_inserted": 1,
                "records_deduplicated": 0,
                "activity_records": activity_limit if task_id == "2" and page == 1 else 1,
                "activity_cursor_before": before,
                "activity_cursor_after": before + 1,
                "activity_page_may_have_more": task_id == "2" and page == 1,
                "usage_records": 0,
                "usage_cursor_before": 0,
                "usage_cursor_after": 0,
                "usage_page_may_have_more": False,
            }

        with patch("mythic_brain.artex_evidence.ingest_task_evidence", side_effect=fake_ingest):
            result = sync_all_task_evidence(
                FakeInventoryClient(), ledger=self.ledger, activity_limit=17
            )

        self.assertTrue(result["read_only"])
        self.assertEqual(result["task_count"], 2)
        self.assertEqual(result["tasks_synced"], 2)
        self.assertEqual(result["tasks_failed"], 0)
        self.assertEqual([task["task_id"] for task in result["tasks"]], ["2", "7"])
        self.assertEqual([task for task, _ in calls], ["2", "7"])
        self.assertTrue(result["activity_backlog_remaining"])
        self.assertTrue(result["tasks"][0]["activity_backlog_remaining"])
        self.assertEqual(result["records_inserted"], 2)
        self.assertTrue(all(limit == 17 for _, limit in calls))

    def test_watch_isolates_one_task_failure_and_continues(self) -> None:
        class FakeInventoryClient:
            def tasks(self):
                return {"tasks": [{"id": 11}, {"id": 12}]}

        def fake_ingest(client, *, task_id, ledger, activity_limit, usage_limit):
            if task_id == "11":
                raise ArtexEvidenceError("source evidence was malformed")
            return {
                "records_inserted": 2,
                "records_deduplicated": 0,
                "activity_records": 1,
                "activity_cursor_before": 0,
                "activity_cursor_after": 1,
                "activity_page_may_have_more": False,
                "usage_records": 0,
                "usage_cursor_before": 0,
                "usage_cursor_after": 0,
                "usage_page_may_have_more": False,
            }

        with patch("mythic_brain.artex_evidence.ingest_task_evidence", side_effect=fake_ingest):
            result = sync_all_task_evidence(FakeInventoryClient(), ledger=self.ledger)

        self.assertEqual(result["tasks_synced"], 1)
        self.assertEqual(result["tasks_failed"], 1)
        self.assertEqual(result["failures"][0]["task_id"], "11")
        self.assertEqual(result["tasks"][0]["task_id"], "12")
        self.assertEqual(result["records_inserted"], 2)

    def test_watch_rejects_ambiguous_or_oversized_inventory_before_ingestion(self) -> None:
        class FakeInventoryClient:
            def __init__(self, tasks):
                self.task_rows = tasks

            def tasks(self):
                return {"tasks": self.task_rows}

        with patch("mythic_brain.artex_evidence.ingest_task_evidence") as ingest:
            with self.assertRaises(ArtexEvidenceError):
                sync_all_task_evidence(
                    FakeInventoryClient([{"id": 5}, {"id": "5"}]), ledger=self.ledger
                )
            with self.assertRaises(ArtexEvidenceError):
                sync_all_task_evidence(
                    FakeInventoryClient([{"id": 1}, {"id": 2}]),
                    ledger=self.ledger,
                    max_tasks=1,
                )
            with self.assertRaises(ArtexEvidenceError):
                sync_all_task_evidence(
                    FakeInventoryClient([{"id": "not-numeric"}]), ledger=self.ledger
                )
        ingest.assert_not_called()

if __name__ == "__main__":
    unittest.main(verbosity=2)
