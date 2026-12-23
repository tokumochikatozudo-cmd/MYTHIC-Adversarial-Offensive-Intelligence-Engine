from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from mythic_brain import ctf_dynamic_paths as ctf
from mythic_brain.execution_telemetry import TelemetryLedger, record_boundary_event


def _brute(rows: int, cols: int, values: list[int]) -> int:
    def visit(r: int, c: int) -> int:
        value = values[r * cols + c]
        if r == rows - 1 and c == cols - 1:
            return value
        options = []
        if r + 1 < rows:
            options.append(visit(r + 1, c))
        if c + 1 < cols:
            options.append(visit(r, c + 1))
        return value + min(options)

    return visit(0, 0)


@pytest.mark.parametrize(
    ("rows", "cols", "values"),
    [
        (2, 2, [1, 50, 50, 1]),
        (2, 3, [2, 5, 1, 9, 2, 3]),
        (4, 3, [2, 5, 1, 9, 2, 3, 9, 1, 3, 11, 7, 4]),
        (5, 7, [((i * 13) % 50) + 1 for i in range(35)]),
    ],
)
def test_minimum_path_sum_matches_independent_bruteforce(rows, cols, values):
    assert ctf  # module import is part of the workflow's test boundary
    from scripts.ctf_dynamic_paths_solver import minimum_path_sum

    assert minimum_path_sum(rows, cols, values) == _brute(rows, cols, values)


def test_solver_rejects_bad_grid_shapes_and_values():
    from scripts.ctf_dynamic_paths_solver import ProtocolError, minimum_path_sum

    with pytest.raises(ProtocolError):
        minimum_path_sum(2, 2, [1, 2, 3])
    with pytest.raises(ProtocolError):
        minimum_path_sum(2, 2, [1, 2, 3, 51])
    with pytest.raises(ProtocolError):
        minimum_path_sum(101, 2, [1] * 202)


def _bind_test_runtime(monkeypatch, tmp_path: Path, *, success: bool):
    monkeypatch.setattr(ctf, "_root", lambda: tmp_path / "ctf")
    statement = b"HTB Dynamic Paths challenge statement\n"
    statement_sha = hashlib.sha256(statement).hexdigest()
    preview = {
        "plan_id": "20261220T144556Z-8fb48f387e",
        "intake_id": "test-intake",
        "status": "proposed_for_human_review",
        "execution_authorized": False,
        "integrity_sha256": "f" * 64,
    }
    intake = {
        "artifacts": [
            {"relative_path": "challenge_statement.md", "sha256": statement_sha}
        ]
    }
    monkeypatch.setattr(
        ctf,
        "_verified_inputs",
        lambda *_args: (intake, preview, statement, statement_sha),
    )
    monkeypatch.setattr(ctf, "load_plan", lambda _id: preview)
    monkeypatch.setattr(ctf, "load_intake", lambda _id: intake)
    ledger = TelemetryLedger(tmp_path / "telemetry.sqlite3")
    monkeypatch.setattr(ctf, "TelemetryLedger", lambda: ledger)

    def capture(**kwargs):
        return record_boundary_event(**kwargs, ledger=ledger)

    monkeypatch.setattr(ctf, "record_boundary_event", capture)
    server_data = (
        "\n".join(f"Test {number}/100" for number in range(1, 101))
        + "\nAll tests passed! HTB{TEST_ONLY}\n"
    ).encode()
    client_data = ("1\n" * 100).encode()
    transcript = (
        b"< SERVER "
        + str(len(server_data)).encode()
        + b" >\n"
        + server_data
        + b"< CLIENT "
        + str(len(client_data)).encode()
        + b" >\n"
        + client_data
    )
    transcript_sha = hashlib.sha256(transcript).hexdigest()
    if success:
        execution = {
            "challenge_id": "dynamic_paths",
            "host": "93.184.216.34",
            "port": 49152,
            "flag": "HTB{TEST_ONLY}",
            "duration_ms": 1200,
            "request_bytes": 400,
            "response_bytes": 18000,
            "completed_rounds": 100,
            "total_rounds": 100,
            "transcript_sha256": transcript_sha,
        }
        completed = SimpleNamespace(
            returncode=0, stdout=json.dumps(execution), stderr=""
        )
    else:
        completed = SimpleNamespace(
            returncode=1,
            stdout="",
            stderr=json.dumps(
                {
                    "error": "SolverFailure",
                    "message": "round_7: timeout",
                    "metrics": {
                        "duration_ms": 1200,
                        "request_bytes": 25,
                        "response_bytes": 500,
                        "connection_established": True,
                        "failed_stage": "round_7",
                        "completed_rounds": 6,
                    },
                }
            ),
        )

    def fake_run(command, **_kwargs):
        if success:
            transcript_path = Path(command[command.index("--transcript-path") + 1])
            transcript_path.write_bytes(transcript)
        return completed

    monkeypatch.setattr(ctf.subprocess, "run", fake_run)
    return ledger


def test_endpoint_and_explicit_confirmation_are_required():
    with pytest.raises(ctf.DynamicPathsError, match="explicit confirmation"):
        ctf.run_dynamic_paths(
            "x",
            planning_preview_id="y",
            confirm_authorized_instance=False,
            host="93.184.216.34",
            port=49152,
        )
    with pytest.raises(ctf.DynamicPathsError, match="valid TCP port"):
        ctf._validate_endpoint("93.184.216.34", 0)


def test_successful_run_is_persisted_and_independently_verified(monkeypatch, tmp_path):
    ledger = _bind_test_runtime(monkeypatch, tmp_path, success=True)
    report = ctf.run_dynamic_paths(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        host="93.184.216.34",
        port=49152,
    )
    assert report["status"] == "completed_verified"
    assert report["flag"] == "HTB{TEST_ONLY}"
    verified = ctf.verify_dynamic_paths_run(report["run_id"])
    assert verified["status"] == "completed_verified"
    assert verified["rounds"] == "100/100"
    assert verified["event_chain_valid"] is True
    assert ledger.read_verified()[0]["identity"]["task_class_id"] == "ctf_dynamic_paths"


def test_uncertain_run_is_closed_without_replay_or_success_artifacts(
    monkeypatch, tmp_path
):
    _bind_test_runtime(monkeypatch, tmp_path, success=False)
    report = ctf.run_dynamic_paths(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        host="93.184.216.34",
        port=49152,
    )
    assert report["status"] == "uncertain"
    run_dir = Path(report["run_directory"])
    assert not (run_dir / "flag.txt").exists()
    assert not (run_dir / "execution.json").exists()
    verified = ctf.verify_dynamic_paths_run(report["run_id"])
    assert verified["no_replay"] is True
    assert verified["flag_retrieved"] is False


def test_transcript_tampering_is_detected(monkeypatch, tmp_path):
    _bind_test_runtime(monkeypatch, tmp_path, success=True)
    report = ctf.run_dynamic_paths(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        host="93.184.216.34",
        port=49152,
    )
    transcript = Path(report["run_directory"]) / "transcript.bin"
    transcript.write_bytes(transcript.read_bytes() + b"tamper")
    with pytest.raises(ctf.DynamicPathsError, match="transcript"):
        ctf.verify_dynamic_paths_run(report["run_id"])


def test_orchestrated_run_binds_telemetry_to_supervisor_workflow(monkeypatch, tmp_path):
    ledger = _bind_test_runtime(monkeypatch, tmp_path, success=True)
    workflow_id = "wf-" + "9" * 32
    report = ctf.run_dynamic_paths(
        "test-intake",
        planning_preview_id="test-plan",
        confirm_authorized_instance=True,
        orchestration_workflow_id=workflow_id,
        host="93.184.216.34",
        port=49152,
    )
    event = ledger.read_verified()[0]
    assert report["orchestration_workflow_id"] == workflow_id
    assert event["identity"]["workflow_id"] == workflow_id
    assert ctf.verify_dynamic_paths_run(report["run_id"])["status"] == (
        "completed_verified"
    )
