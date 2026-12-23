from __future__ import annotations

import json
from pathlib import Path

import pytest

from mythic_brain import ctf_crypto_blessed as crypto_adapter
from mythic_brain import ctf_crypto_workflow as crypto_workflow
from mythic_brain.workflow_supervisor import WorkflowSupervisor

TEST_HOST = "93.184.216.34"
TEST_PORT = 49152


def _setup(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        crypto_workflow,
        "_intake_artifacts",
        lambda _intake: (
            {"intake_id": "intake-test"},
            b"archive-fixture",
            b"source-fixture",
        ),
    )
    monkeypatch.setattr(
        crypto_workflow,
        "load_plan",
        lambda _plan: {
            "intake_id": "intake-test",
            "status": "needs_operator_review",
            "execution_authorized": False,
            "integrity_sha256": "a" * 64,
        },
    )
    store = WorkflowSupervisor(tmp_path / "workflows.sqlite3")
    workflow = crypto_workflow.create_crypto_blessed_workflow(
        "intake-test",
        planning_preview_id="plan-test",
        host=TEST_HOST,
        port=TEST_PORT,
        supervisor=store,
    )
    return store, workflow


def test_crypto_workflow_creation_is_durable_and_non_networking(monkeypatch, tmp_path):
    store, workflow = _setup(monkeypatch, tmp_path)
    assert workflow["task_class"] == "ctf_crypto_blessed_execution"
    assert workflow["state"] == "awaiting_approval"
    assert [step["step_id"] for step in workflow["steps"]] == [
        "preflight",
        "execute",
        "verify",
    ]
    assert workflow["steps"][1]["effect"] == "remote_mutation"
    assert workflow["steps"][1]["idempotent"] is False
    assert workflow["steps"][1]["max_attempts"] == 1
    scope = store.task_contract(workflow["workflow_id"])["scope"]
    assert scope["endpoint"] == {
        "host": TEST_HOST,
        "port": TEST_PORT,
        "protocol": "TCP",
    }
    assert scope["automatic_retry"] is False
    assert not any(
        event["event_type"] == "ctf_run_bound"
        for event in store.events(workflow["workflow_id"])
    )


def test_crypto_workflow_runs_through_shared_supervisor_and_verifies(
    monkeypatch, tmp_path
):
    store, workflow = _setup(monkeypatch, tmp_path)
    run_id = "ctf-" + "1" * 32
    run_dir = tmp_path / "preserved" / run_id
    run_dir.mkdir(parents=True)
    report_digest = "b" * 64
    (run_dir / "report.json").write_text(
        json.dumps(
            {"workflow_id": workflow["workflow_id"], "report_sha256": report_digest}
        ),
        encoding="utf-8",
    )

    def fake_run(_intake, *, on_run_created, orchestration_workflow_id, **_kwargs):
        assert orchestration_workflow_id == workflow["workflow_id"]
        on_run_created(
            {
                "run_id": run_id,
                "plan_sha256": "c" * 64,
                "endpoint": {
                    "host": TEST_HOST,
                    "port": TEST_PORT,
                    "protocol": "TCP",
                },
            }
        )
        return {
            "run_id": run_id,
            "workflow_id": workflow["workflow_id"],
            "status": "completed_verified",
            "report_sha256": report_digest,
            "run_directory": str(run_dir),
            "flag": "HTB{TEST_FIXTURE}",
        }

    monkeypatch.setattr(crypto_workflow, "run_crypto_blessed", fake_run)
    monkeypatch.setattr(
        crypto_workflow,
        "verify_crypto_blessed_run",
        lambda _run: {
            "status": "completed_verified",
            "event_chain_valid": True,
            "artifacts_valid": True,
            "run_directory": str(run_dir),
        },
    )
    result = crypto_workflow.run_crypto_blessed_workflow(
        workflow["workflow_id"],
        workflow_approval_code=workflow["approval_code"],
        confirm_authorized_instance=True,
        supervisor=store,
    )
    assert result["status"] == "completed"
    assert result["flag"] == "HTB{TEST_FIXTURE}"
    assert store.ctf_run_binding(workflow["workflow_id"])["run_id"] == run_id
    assert [item["source_component"] for item in result["component_handoffs"]] == [
        "intake",
        "crypto_blessed_adapter",
        "completion_verifier",
    ]
    assert result["component_handoffs"][-1]["trust_state"] == "independently_verified"
    assert [item["state"] for item in result["workflow"]["steps"]] == [
        "succeeded",
        "succeeded",
        "succeeded",
    ]


def test_crypto_remote_uncertainty_is_never_replayed(monkeypatch, tmp_path):
    store, workflow = _setup(monkeypatch, tmp_path)
    calls = 0
    run_id = "ctf-" + "2" * 32

    def uncertain_run(_intake, *, on_run_created, **_kwargs):
        nonlocal calls
        calls += 1
        on_run_created(
            {
                "run_id": run_id,
                "plan_sha256": "d" * 64,
                "endpoint": {
                    "host": TEST_HOST,
                    "port": TEST_PORT,
                    "protocol": "TCP",
                },
            }
        )
        return {"run_id": run_id, "status": "uncertain", "report_sha256": "e" * 64}

    monkeypatch.setattr(crypto_workflow, "run_crypto_blessed", uncertain_run)
    first = crypto_workflow.run_crypto_blessed_workflow(
        workflow["workflow_id"],
        workflow_approval_code=workflow["approval_code"],
        confirm_authorized_instance=True,
        supervisor=store,
    )
    second = crypto_workflow.run_crypto_blessed_workflow(
        workflow["workflow_id"],
        workflow_approval_code=workflow["approval_code"],
        confirm_authorized_instance=True,
        supervisor=store,
    )
    assert calls == 1
    assert first["status"] == "needs_reconciliation"
    assert second["status"] == "needs_reconciliation"


def test_crypto_workflow_requires_exact_approval_and_confirmation(
    monkeypatch, tmp_path
):
    store, workflow = _setup(monkeypatch, tmp_path)
    with pytest.raises(crypto_workflow.CryptoWorkflowError, match="approval code"):
        crypto_workflow.run_crypto_blessed_workflow(
            workflow["workflow_id"],
            workflow_approval_code="wrong",
            confirm_authorized_instance=True,
            supervisor=store,
        )
    with pytest.raises(
        crypto_workflow.CryptoWorkflowError, match="explicit confirmation"
    ):
        crypto_workflow.run_crypto_blessed_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            confirm_authorized_instance=False,
            supervisor=store,
        )


def test_workflow_persists_and_hands_off_source_bound_telemetry(monkeypatch, tmp_path):
    from mythic_brain import execution_telemetry

    store, workflow = _setup(monkeypatch, tmp_path)
    telemetry_path = tmp_path / "telemetry.sqlite3"
    monkeypatch.setattr(
        execution_telemetry, "default_telemetry_path", lambda: telemetry_path
    )
    run_id = "ctf-" + "3" * 32
    run_dir = tmp_path / "telemetry-run"
    run_dir.mkdir()
    report_digest = "f" * 64
    (run_dir / "report.json").write_text(
        json.dumps(
            {"workflow_id": workflow["workflow_id"], "report_sha256": report_digest}
        ),
        encoding="utf-8",
    )

    def fake_run(_intake, *, on_run_created, orchestration_workflow_id, **_kwargs):
        execution_telemetry.record_boundary_event(
            boundary="ctf_protocol_session",
            provider=crypto_adapter.TELEMETRY_PROVIDER,
            operation="single_challenge_protocol_session",
            outcome="success",
            duration_ms=250,
            identity={
                "workflow_id": orchestration_workflow_id,
                "plan_id": "plan-" + "1" * 32,
                "task_id": "crypto_blessed",
                "task_class_id": "ctf_crypto_blessed",
            },
        )
        on_run_created(
            {
                "run_id": run_id,
                "plan_sha256": "9" * 64,
                "endpoint": {
                    "host": TEST_HOST,
                    "port": TEST_PORT,
                    "protocol": "TCP",
                },
            }
        )
        return {
            "run_id": run_id,
            "workflow_id": orchestration_workflow_id,
            "status": "completed_verified",
            "report_sha256": report_digest,
            "run_directory": str(run_dir),
        }

    monkeypatch.setattr(crypto_workflow, "run_crypto_blessed", fake_run)
    monkeypatch.setattr(
        crypto_workflow,
        "verify_crypto_blessed_run",
        lambda _run: {
            "status": "completed_verified",
            "event_chain_valid": True,
            "artifacts_valid": True,
            "run_directory": str(run_dir),
        },
    )
    result = crypto_workflow.run_crypto_blessed_workflow(
        workflow["workflow_id"],
        workflow_approval_code=workflow["approval_code"],
        confirm_authorized_instance=True,
        supervisor=store,
    )
    assert result["telemetry_status"] == "source_bound_summary_preserved"
    assert result["telemetry_summary"]["selected_event_count"] == 1
    assert any(
        item["source_component"] == "execution_telemetry"
        and item["destination_component"] == "evidence_ledger"
        and item["trust_state"] == "measurement_source_bound"
        for item in result["component_handoffs"]
    )
    digest = result["telemetry_artifact_sha256"]
    assert (tmp_path / "artifacts" / "sha256" / f"{digest}.json").is_file()
