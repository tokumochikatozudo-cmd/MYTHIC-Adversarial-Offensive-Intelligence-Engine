from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from mythic_brain import ctf_crypto_blessed as ctf
from mythic_brain.execution_telemetry import (
    TelemetryLedger,
    record_boundary_event,
    summarize_trusted_telemetry,
    telemetry_context,
)

TEST_HOST = "93.184.216.34"
TEST_PORT = 49152


def _bind_test_runtime(monkeypatch, tmp_path: Path, *, execution: dict | None):
    monkeypatch.setattr(ctf, "_root", lambda: tmp_path / "ctf")
    local_app_data = tmp_path / "local-app-data"
    runtime_python = ctf._solver_python(
        local_app_data / "MYTHIC" / "ctf-runtime"
    )
    runtime_python.parent.mkdir(parents=True)
    runtime_python.write_bytes(b"isolated test interpreter placeholder\n")
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr(
        ctf,
        "_intake_artifacts",
        lambda _intake_id: (
            {"intake_id": "test-intake"},
            b"archive-test",
            b"source-test",
        ),
    )
    monkeypatch.setattr(
        ctf,
        "load_plan",
        lambda _plan_id: {
            "plan_id": "20261220T143253Z-984e40c8b5",
            "intake_id": "test-intake",
            "status": "needs_operator_review",
            "execution_authorized": False,
            "integrity_sha256": "f" * 64,
        },
    )
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    monkeypatch.setattr(ctf, "TelemetryLedger", lambda: ledger)

    def capture_telemetry(**kwargs):
        return record_boundary_event(**kwargs, ledger=ledger)

    monkeypatch.setattr(ctf, "record_boundary_event", capture_telemetry)
    if execution is None:
        completed = SimpleNamespace(
            returncode=1,
            stdout="",
            stderr=json.dumps(
                {
                    "error": "SolverFailure",
                    "message": "connect: TimeoutError: timed out",
                    "metrics": {
                        "duration_ms": 1500,
                        "request_bytes": 0,
                        "response_bytes": 0,
                        "connection_established": False,
                        "failed_stage": "connect",
                    },
                }
            ),
        )
    else:
        completed = SimpleNamespace(
            returncode=0,
            stdout=json.dumps(execution),
            stderr="",
        )
    monkeypatch.setattr(ctf.subprocess, "run", lambda *args, **kwargs: completed)
    return ledger


def _success_result() -> dict:
    return {
        "schema_version": 1,
        "challenge_id": "crypto_blessed",
        "host": TEST_HOST,
        "port": TEST_PORT,
        "flag": "HTB{TEST_ONLY}",
        "duration_ms": 1500,
        "request_bytes": 1200,
        "response_bytes": 900,
        "verified_rounds": 64,
        "registered_robot_count_before_join": 4,
        "protocol_steps": [
            "create",
            "list",
            "join",
            "verify_64_rounds",
            "unveil_secrets",
        ],
        "server_result_sha256": "a" * 64,
    }


def test_solver_interpreter_path_matches_host_virtualenv_layout(tmp_path):
    expected = (
        Path(".venv") / "Scripts" / "python.exe"
        if ctf.os.name == "nt"
        else Path(".venv") / "bin" / "python"
    )
    assert ctf._solver_python(tmp_path) == tmp_path / expected


def test_explicit_confirmation_is_required():
    with pytest.raises(ctf.CTFWorkflowError, match="explicit authorization"):
        ctf.run_crypto_blessed(
            "unused",
            planning_preview_id="test-plan",
            confirm_authorized_instance=False,
            host=TEST_HOST,
            port=TEST_PORT,
        )


@pytest.mark.parametrize(
    ("host", "port"),
    [("localhost", TEST_PORT), ("127.0.0.1", TEST_PORT), (TEST_HOST, 0)],
)
def test_endpoint_must_be_one_public_literal_ipv4(host, port):
    with pytest.raises(ctf.CTFWorkflowError, match="CTF endpoint"):
        ctf.run_crypto_blessed(
            "unused",
            planning_preview_id="test-plan",
            confirm_authorized_instance=True,
            host=host,
            port=port,
        )


def test_successful_workflow_persists_and_verifies_flag(monkeypatch, tmp_path):
    ledger = _bind_test_runtime(monkeypatch, tmp_path, execution=_success_result())
    report = ctf.run_crypto_blessed(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        host=TEST_HOST,
        port=TEST_PORT,
    )
    assert report["status"] == "completed_verified"
    assert report["flag"] == "HTB{TEST_ONLY}"
    verified = ctf.verify_crypto_blessed_run(report["run_id"])
    assert verified["status"] == "completed_verified"
    assert verified["event_chain_valid"] is True
    assert verified["flag_format_valid"] is True
    assert verified["upstream_preview_bound"] is True
    telemetry = ledger.read_verified()
    assert len(telemetry) == 1
    assert telemetry[0]["outcome"] == "success"
    assert telemetry[0]["identity"]["workflow_id"] == report["workflow_id"]


def test_orchestrated_run_binds_outer_workflow_before_solver_process(
    monkeypatch, tmp_path
):
    ledger = _bind_test_runtime(monkeypatch, tmp_path, execution=_success_result())
    workflow_id = "wf-" + "7" * 32
    bindings = []
    original_run = ctf.subprocess.run

    def assert_bound_before_solver(*args, **kwargs):
        assert len(bindings) == 1
        assert bindings[0]["endpoint"] == {
            "host": TEST_HOST,
            "port": TEST_PORT,
            "protocol": "TCP",
        }
        return original_run(*args, **kwargs)

    monkeypatch.setattr(ctf.subprocess, "run", assert_bound_before_solver)
    report = ctf.run_crypto_blessed(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        orchestration_workflow_id=workflow_id,
        on_run_created=bindings.append,
        host=TEST_HOST,
        port=TEST_PORT,
    )
    assert report["workflow_id"] == workflow_id
    assert bindings[0]["run_id"] == report["run_id"]
    assert (
        ctf.verify_crypto_blessed_run(report["run_id"])["status"]
        == "completed_verified"
    )
    assert ledger.read_verified()[0]["identity"]["workflow_id"] == workflow_id


def test_uncertain_workflow_is_preserved_without_success_artifacts(
    monkeypatch, tmp_path
):
    _bind_test_runtime(monkeypatch, tmp_path, execution=None)
    report = ctf.run_crypto_blessed(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        host=TEST_HOST,
        port=TEST_PORT,
    )
    assert report["status"] == "uncertain"
    run_dir = Path(report["run_directory"])
    assert not (run_dir / "flag.txt").exists()
    assert not (run_dir / "execution.json").exists()
    verified = ctf.verify_crypto_blessed_run(report["run_id"])
    assert verified["status"] == "uncertain"
    assert verified["no_replay"] is True
    assert verified["flag_retrieved"] is False
    assert verified["telemetry_qualified"] is True
    assert verified["upstream_preview_bound"] is True


def test_workflow_event_chain_tampering_is_detected(monkeypatch, tmp_path):
    _bind_test_runtime(monkeypatch, tmp_path, execution=_success_result())
    report = ctf.run_crypto_blessed(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        host=TEST_HOST,
        port=TEST_PORT,
    )
    events_path = Path(report["run_directory"]) / "events.jsonl"
    content = events_path.read_text(encoding="utf-8")
    events_path.write_text(
        content.replace(
            '"event_type":"completion_verified"',
            '"event_type":"completion_verified_tampered"',
        ),
        encoding="utf-8",
    )
    with pytest.raises(ctf.CTFWorkflowError, match="hash chain"):
        ctf.verify_crypto_blessed_run(report["run_id"])


def test_solver_snapshot_tampering_is_detected(monkeypatch, tmp_path):
    _bind_test_runtime(monkeypatch, tmp_path, execution=_success_result())
    report = ctf.run_crypto_blessed(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        host=TEST_HOST,
        port=TEST_PORT,
    )
    solver_snapshot = Path(report["run_directory"]) / "solver.py"
    solver_snapshot.write_bytes(solver_snapshot.read_bytes() + b"\n# tampered\n")
    with pytest.raises(ctf.CTFWorkflowError, match="solver snapshot"):
        ctf.verify_crypto_blessed_run(report["run_id"])


def test_unmeasured_legacy_ctf_provider_is_not_benchmark_trusted(tmp_path):
    ledger = TelemetryLedger(tmp_path / "legacy.sqlite3")
    with telemetry_context(
        plan_id="legacy-plan",
        workflow_id="legacy-workflow",
        task_id="crypto_blessed",
        task_class_id="ctf_crypto_blessed",
    ):
        record_boundary_event(
            boundary="ctf_protocol_session",
            provider="HTB-crypto_blessed",
            operation="legacy_unmeasured_attempt",
            outcome="error",
            duration_ms=1200,
            request_bytes=0,
            response_bytes=0,
            ledger=ledger,
        )
    summary = summarize_trusted_telemetry(ledger.read_verified())
    assert summary["boundaries"]["ctf_protocol_session"]["observations"] == 0
    assert summary["ignored_untrusted_source_events"] == 1
