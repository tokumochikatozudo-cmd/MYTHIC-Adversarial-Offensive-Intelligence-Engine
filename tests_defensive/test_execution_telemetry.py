from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest

from mythic_brain.execution_telemetry import (
    TelemetryError,
    TelemetryLedger,
    persist_telemetry_summary,
    record_boundary_event,
    summarize_trusted_telemetry,
    telemetry_context,
)


def test_concurrent_telemetry_ledger_initialization_serializes_wal_setup(tmp_path):
    path = tmp_path / "telemetry.sqlite3"
    with ThreadPoolExecutor(max_workers=8) as executor:
        ledgers = list(executor.map(lambda _index: TelemetryLedger(path), range(24)))

    assert len(ledgers) == 24
    db = sqlite3.connect(path)
    try:
        assert db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert db.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='telemetry_events'"
        ).fetchone()[0] == 1
    finally:
        db.close()

def _event(**overrides):
    return {
        "boundary": "nariq_inference",
        "provider": "nariq",
        "operation": "chat_completion",
        "outcome": "success",
        "duration_ms": 125,
        "request_bytes": 500,
        "response_bytes": 120,
        **overrides,
    }


def test_telemetry_ledger_appends_and_verifies_global_hash_chain(tmp_path):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    first = record_boundary_event(**_event(), ledger=ledger)
    second = record_boundary_event(**_event(duration_ms=250), ledger=ledger)
    assert first["sequence"] == 1
    assert second["sequence"] == 2
    assert second["previous_sha256"] == first["event_sha256"]
    assert [item["event_sha256"] for item in ledger.read_verified()] == [
        first["event_sha256"],
        second["event_sha256"],
    ]


def test_telemetry_records_context_identity_without_prompt_or_response_content(
    tmp_path,
):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    with telemetry_context(
        plan_id="plan-" + "a" * 32, task_class_id="service_inventory"
    ):
        record = record_boundary_event(**_event(), ledger=ledger)
    assert record["identity"] == {
        "plan_id": "plan-" + "a" * 32,
        "task_class_id": "service_inventory",
    }
    assert "secret user prompt" not in json.dumps(record).lower()
    assert "content" not in record


def test_telemetry_chain_detects_tampered_event(tmp_path):
    path = tmp_path / "telemetry.sqlite3"
    ledger = TelemetryLedger(path)
    record_boundary_event(**_event(), ledger=ledger)
    db = sqlite3.connect(path)
    db.execute("DROP TRIGGER telemetry_no_update")
    db.execute(
        "UPDATE telemetry_events SET event_json=?", (json.dumps({"forged": True}),)
    )
    db.commit()
    db.close()
    with pytest.raises(TelemetryError, match="hash chain"):
        ledger.read_verified()


def test_telemetry_storage_rejects_update_and_delete(tmp_path):
    path = tmp_path / "telemetry.sqlite3"
    ledger = TelemetryLedger(path)
    record_boundary_event(**_event(), ledger=ledger)
    db = sqlite3.connect(path)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("UPDATE telemetry_events SET event_json='{}'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("DELETE FROM telemetry_events")
    db.close()


def test_telemetry_rejects_unknown_boundary_and_invalid_numeric_types(tmp_path):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    with pytest.raises(TelemetryError, match="boundary"):
        record_boundary_event(
            **_event(boundary="model_says_it_was_fast"), ledger=ledger
        )
    with pytest.raises(TelemetryError, match="duration_ms"):
        record_boundary_event(**_event(duration_ms=True), ledger=ledger)


def _verified_events(tmp_path, boundary, durations):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    provider = {
        "openmythos_route": "OpenMythos",
        "nariq_inference": "nariq",
        "local_model_inference": "ollama",
        "artex_http": "ARTEX",
        "workflow_step": "evidence_provenance_validation",
        "completion_verifier": "MYTHIC",
    }[boundary]
    identity = (
        {"plan_id": "plan-" + "a" * 32}
        if boundary in {"openmythos_route", "nariq_inference", "local_model_inference"}
        else {
            "workflow_id": "wf-" + "b" * 32,
            "plan_id": "plan-" + "a" * 32,
        }
    )
    for duration in durations:
        record_boundary_event(
            boundary=boundary,
            provider=provider,
            operation="test-op",
            outcome="success",
            duration_ms=duration,
            identity=identity,
            ledger=ledger,
        )
    return ledger.read_verified()


def test_summary_requires_five_successes_before_adaptive_sample_gate(tmp_path):
    events = _verified_events(tmp_path, "nariq_inference", (100, 200, 300, 400))
    summary = summarize_trusted_telemetry(events)
    assert summary["boundaries"]["nariq_inference"]["observations"] == 4
    assert (
        summary["boundaries"]["nariq_inference"]["minimum_observation_gate_met"]
        is False
    )
    assert summary["adaptive_decision_eligible"] is False


def test_summary_marks_boundary_sufficient_only_after_minimum_real_events(tmp_path):
    events = _verified_events(tmp_path, "artex_http", (100, 200, 300, 400, 500))
    summary = summarize_trusted_telemetry(events)
    assert summary["boundaries"]["artex_http"]["median_success_duration_ms"] == 300
    assert summary["boundaries"]["artex_http"]["minimum_observation_gate_met"] is True
    assert summary["adaptive_decision_eligible"] is False


def test_summary_rejects_model_or_operator_fabricated_measurement_objects():
    with pytest.raises(TelemetryError, match="complete verified ledger sequence"):
        summarize_trusted_telemetry(
            [{"boundary": "nariq_inference", "outcome": "success", "duration_ms": 1}]
        )


def test_summary_excludes_unregistered_event_providers(tmp_path):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    record_boundary_event(
        boundary="nariq_inference",
        provider="test-injected-model",
        operation="chat_completion",
        outcome="success",
        duration_ms=1,
        ledger=ledger,
    )
    summary = summarize_trusted_telemetry(ledger.read_verified())
    assert summary["trusted_event_count"] == 0
    assert summary["ignored_untrusted_source_events"] == 1
    assert summary["boundaries"]["nariq_inference"]["observations"] == 0


def test_summary_excludes_provider_events_not_bound_to_a_plan_or_workflow(tmp_path):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    record_boundary_event(
        boundary="nariq_inference",
        provider="nariq",
        operation="chat_completion",
        outcome="error",
        duration_ms=90000,
        ledger=ledger,
    )
    summary = summarize_trusted_telemetry(ledger.read_verified())
    assert summary["boundaries"]["nariq_inference"]["observations"] == 0
    assert summary["ignored_unbound_events"] == 1


def test_workflow_metrics_require_both_workflow_and_plan_binding(tmp_path):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    record_boundary_event(
        boundary="workflow_step",
        provider="evidence_provenance_validation",
        operation="preflight",
        outcome="success",
        duration_ms=100,
        identity={"workflow_id": "wf-" + "b" * 32},
        ledger=ledger,
    )
    summary = summarize_trusted_telemetry(ledger.read_verified())
    assert summary["boundaries"]["workflow_step"]["observations"] == 0
    assert summary["ignored_unbound_events"] == 1


def test_summary_excludes_legacy_zero_millisecond_mock_timings(tmp_path):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    first = record_boundary_event(
        boundary="artex_http",
        provider="ARTEX",
        operation="GET:/api/tasks/{id}",
        outcome="success",
        duration_ms=10,
        identity={"workflow_id": "wf-" + "b" * 32, "plan_id": "plan-" + "a" * 32},
        ledger=ledger,
    )
    legacy = {
        key: value
        for key, value in first.items()
        if key not in {"sequence", "previous_sha256", "event_sha256"}
    }
    legacy["event_id"] = "tev-" + "f" * 32
    legacy["duration_ms"] = 0
    ledger.append(legacy)
    summary = summarize_trusted_telemetry(ledger.read_verified())
    assert summary["boundaries"]["artex_http"]["observations"] == 1
    assert summary["ignored_invalid_measurement_events"] == 1


def test_workflow_scoped_summary_verifies_global_chain_and_preserves_content_addressed_artifact(
    tmp_path,
):
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    for workflow_id, duration in (
        ("wf-" + "a" * 32, 125),
        ("wf-" + "b" * 32, 250),
    ):
        record_boundary_event(
            boundary="ctf_protocol_session",
            provider="HTB-crypto_blessed-v2",
            operation="single_challenge_protocol_session",
            outcome="success",
            duration_ms=duration,
            identity={
                "workflow_id": workflow_id,
                "plan_id": "plan-" + "c" * 32,
                "task_id": "crypto_blessed",
                "task_class_id": "ctf_crypto_blessed",
            },
            ledger=ledger,
        )
    summary = summarize_trusted_telemetry(
        ledger.read_verified(), workflow_id="wf-" + "b" * 32
    )
    assert summary["event_count"] == 2
    assert summary["selected_event_count"] == 1
    assert summary["workflow_id"] == "wf-" + "b" * 32
    assert (
        summary["boundaries"]["ctf_protocol_session"]["median_success_duration_ms"]
        == 250
    )
    digest = persist_telemetry_summary(summary, ledger_path=ledger.path)
    artifact = tmp_path / "artifacts" / "sha256" / f"{digest}.json"
    assert artifact.is_file()
    assert json.loads(artifact.read_text(encoding="utf-8")) == summary


def test_nariq_client_emits_boundary_measurement_without_persisting_prompt(tmp_path):
    from mythic_brain import ollama_client

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return json.dumps(
                {
                    "choices": [{"message": {"content": '{"ok":true}'}}],
                    "usage": {"prompt_tokens": 7, "completion_tokens": 3},
                }
            ).encode()

    with (
        patch(
            "mythic_brain.execution_telemetry.default_telemetry_path",
            return_value=tmp_path / "telemetry.sqlite3",
        ),
        patch.object(ollama_client, "configured_provider", return_value="nariq"),
        patch.object(
            ollama_client,
            "configured_base_url",
            return_value="http://127.0.0.1:8080/v1",
        ),
        patch.object(ollama_client, "configured_model", return_value="NariQ-test"),
        patch.object(ollama_client, "_local_urlopen", return_value=Response()),
    ):
        result = ollama_client.chat_local_model(
            "private system prompt", "secret user prompt"
        )
    assert result["prompt_tokens"] == 7
    events = TelemetryLedger(tmp_path / "telemetry.sqlite3").read_verified()
    assert len(events) == 1
    assert events[0]["boundary"] == "nariq_inference"
    assert events[0]["outcome"] == "success"
    assert events[0]["prompt_tokens"] == 7
    assert "secret user prompt" not in json.dumps(events)


def test_artex_client_emits_http_boundary_measurement_without_request_body(tmp_path):
    from mythic_brain.artex_adapter import ArtexClient

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _maximum):
            return b'{"id":123,"status":"running"}'

    with patch(
        "mythic_brain.execution_telemetry.default_telemetry_path",
        return_value=tmp_path / "telemetry.sqlite3",
    ):
        client = ArtexClient(token="test-token", credential_profile="operator")
        client._opener = type(
            "Opener", (), {"open": lambda *_args, **_kwargs: Response()}
        )()
        result = client._request("GET", "/api/tasks/123", authenticated=False)
    assert result["id"] == 123
    events = TelemetryLedger(tmp_path / "telemetry.sqlite3").read_verified()
    assert len(events) == 1
    assert events[0]["boundary"] == "artex_http"
    assert events[0]["identity"]["task_id"] == "123"
    assert events[0]["http_status"] == 200
