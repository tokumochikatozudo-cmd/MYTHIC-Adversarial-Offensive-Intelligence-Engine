from __future__ import annotations

import json
from pathlib import Path

import pytest

from mythic_brain import ctf_workflow
from mythic_brain.workflow_supervisor import WorkflowError, WorkflowSupervisor

TEST_HOST = "93.184.216.34"
TEST_PORT = 49152


def _fixture_inputs(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        ctf_workflow,
        "_verified_inputs",
        lambda _intake, _preview: (
            {"intake_id": "intake-01"},
            {"integrity_sha256": "a" * 64, "execution_authorized": False},
            b"HTB Dynamic Paths challenge statement",
            "b" * 64,
        ),
    )


def _create(monkeypatch, tmp_path: Path):
    _fixture_inputs(monkeypatch, tmp_path)
    store = WorkflowSupervisor(tmp_path / "workflow.sqlite3")
    workflow = ctf_workflow.create_ctf_execution_workflow(
        "intake-01",
        planning_preview_id="preview-01",
        supervisor=store,
        host=TEST_HOST,
        port=TEST_PORT,
    )
    return store, workflow


def test_create_only_persists_approved_three_stage_dag_without_network(
    monkeypatch, tmp_path
):
    store, workflow = _create(monkeypatch, tmp_path)
    assert workflow["state"] == "awaiting_approval"
    assert [step["step_id"] for step in workflow["steps"]] == [
        "preflight",
        "execute",
        "verify",
    ]
    assert workflow["steps"][1]["effect"] == "remote_mutation"
    assert workflow["steps"][1]["idempotent"] is False
    assert workflow["steps"][1]["max_attempts"] == 1
    assert store.get_workflow(workflow["workflow_id"])["event_chain_valid"] is True


def test_spawned_endpoint_is_dynamic_but_immutable_after_approval(
    monkeypatch, tmp_path
):
    store, first = _create(monkeypatch, tmp_path)
    second = ctf_workflow.create_ctf_execution_workflow(
        "intake-01",
        planning_preview_id="preview-01",
        host="93.184.216.34",
        port=49153,
        supervisor=store,
    )
    first_contract = store.task_contract(first["workflow_id"])
    second_contract = store.task_contract(second["workflow_id"])
    assert first_contract["scope"]["endpoint"] == {
        "host": TEST_HOST,
        "port": TEST_PORT,
        "protocol": "TCP",
    }
    assert second_contract["scope"]["endpoint"] == {
        "host": TEST_HOST,
        "port": 49153,
        "protocol": "TCP",
    }
    assert first["approval_code"] != second["approval_code"]


def test_unapproved_or_unconfirmed_workflow_never_claims_remote_step(
    monkeypatch, tmp_path
):
    store, workflow = _create(monkeypatch, tmp_path)
    with pytest.raises(
        ctf_workflow.CTFWorkflowRuntimeError, match="explicit confirmation"
    ):
        ctf_workflow.run_ctf_execution_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            confirm_authorized_instance=False,
            supervisor=store,
        )
    assert store.get_workflow(workflow["workflow_id"])["state"] == "awaiting_approval"


def test_complete_unified_workflow_uses_existing_adapter_and_verifier(
    monkeypatch, tmp_path
):
    store, workflow = _create(monkeypatch, tmp_path)
    run_id = "dp-" + "1" * 32
    report_digest = "c" * 64
    run_dir = tmp_path / "preserved-run"
    run_dir.mkdir()
    (run_dir / "report.json").write_text(
        json.dumps(
            {
                "report_sha256": report_digest,
                "run_id": run_id,
                "orchestration_workflow_id": workflow["workflow_id"],
                "endpoint": {"host": TEST_HOST, "port": TEST_PORT},
            }
        ),
        encoding="utf-8",
    )
    calls = {"execute": 0, "verify": 0}

    def fake_run(*_args, on_run_created=None, **_kwargs):
        calls["execute"] += 1
        on_run_created(
            {
                "run_id": run_id,
                "plan_sha256": "d" * 64,
                "endpoint": {"host": TEST_HOST, "port": TEST_PORT, "protocol": "TCP"},
            }
        )
        return {
            "run_id": run_id,
            "status": "completed_verified",
            "report_sha256": report_digest,
            "endpoint": {"host": TEST_HOST, "port": TEST_PORT},
            "flag": "HTB{TEST_ONLY}",
        }

    def fake_verify(_run_id):
        calls["verify"] += 1
        return {
            "run_id": run_id,
            "status": "completed_verified",
            "event_chain_valid": True,
            "artifacts_valid": True,
            "run_directory": str(run_dir),
        }

    monkeypatch.setattr(ctf_workflow, "run_dynamic_paths", fake_run)
    monkeypatch.setattr(ctf_workflow, "verify_dynamic_paths_run", fake_verify)
    result = ctf_workflow.run_ctf_execution_workflow(
        workflow["workflow_id"],
        workflow_approval_code=workflow["approval_code"],
        confirm_authorized_instance=True,
        supervisor=store,
    )
    assert result["status"] == "completed"
    assert result["flag"] == "HTB{TEST_ONLY}"
    assert calls == {"execute": 1, "verify": 1}
    final = store.get_workflow(workflow["workflow_id"])
    assert [step["state"] for step in final["steps"]] == [
        "succeeded",
        "succeeded",
        "succeeded",
    ]
    assert store.ctf_run_binding(workflow["workflow_id"])["run_id"] == run_id
    assert final["event_chain_valid"] is True


def test_dynamic_paths_rejects_preserved_report_bound_to_another_workflow(
    monkeypatch, tmp_path
):
    store, workflow = _create(monkeypatch, tmp_path)
    run_id = "dp-" + "2" * 32
    report_digest = "e" * 64
    run_dir = tmp_path / "mismatched-run"
    run_dir.mkdir()
    (run_dir / "report.json").write_text(
        json.dumps(
            {
                "report_sha256": report_digest,
                "run_id": run_id,
                "orchestration_workflow_id": "wf-" + "f" * 32,
                "endpoint": {"host": TEST_HOST, "port": TEST_PORT},
            }
        ),
        encoding="utf-8",
    )

    def fake_run(*_args, on_run_created=None, **_kwargs):
        on_run_created(
            {
                "run_id": run_id,
                "plan_sha256": "d" * 64,
                "endpoint": {"host": TEST_HOST, "port": TEST_PORT, "protocol": "TCP"},
            }
        )
        return {
            "run_id": run_id,
            "status": "completed_verified",
            "report_sha256": report_digest,
            "endpoint": {"host": TEST_HOST, "port": TEST_PORT},
        }

    monkeypatch.setattr(ctf_workflow, "run_dynamic_paths", fake_run)
    monkeypatch.setattr(
        ctf_workflow,
        "verify_dynamic_paths_run",
        lambda _run_id: {
            "run_id": run_id,
            "status": "completed_verified",
            "event_chain_valid": True,
            "artifacts_valid": True,
            "run_directory": str(run_dir),
        },
    )
    with pytest.raises(
        ctf_workflow.CTFWorkflowRuntimeError,
        match="not bound to this workflow",
    ):
        ctf_workflow.run_ctf_execution_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            confirm_authorized_instance=True,
            supervisor=store,
        )
    final = store.get_workflow(workflow["workflow_id"])
    assert final["state"] != "completed"
    verify_step = next(item for item in final["steps"] if item["step_id"] == "verify")
    assert verify_step["state"] == "pending"
    assert verify_step["attempt_count"] == 1
    assert not any(
        item["trust_state"] == "independently_verified"
        for item in store.component_handoffs(workflow["workflow_id"])
    )


def test_uncertain_remote_result_is_never_replayed(monkeypatch, tmp_path):
    store, workflow = _create(monkeypatch, tmp_path)
    run_id = "dp-" + "2" * 32
    calls = {"execute": 0}

    def uncertain(*_args, on_run_created=None, **_kwargs):
        calls["execute"] += 1
        on_run_created(
            {
                "run_id": run_id,
                "plan_sha256": "e" * 64,
                "endpoint": {"host": TEST_HOST, "port": TEST_PORT, "protocol": "TCP"},
            }
        )
        return {"run_id": run_id, "status": "uncertain", "failure": {"kind": "timeout"}}

    monkeypatch.setattr(ctf_workflow, "run_dynamic_paths", uncertain)
    result = ctf_workflow.run_ctf_execution_workflow(
        workflow["workflow_id"],
        workflow_approval_code=workflow["approval_code"],
        confirm_authorized_instance=True,
        supervisor=store,
    )
    assert result["status"] == "needs_reconciliation"
    assert calls["execute"] == 1
    assert store.ctf_run_binding(workflow["workflow_id"])["run_id"] == run_id
    blocked = ctf_workflow.run_ctf_execution_workflow(
        workflow["workflow_id"],
        workflow_approval_code=workflow["approval_code"],
        confirm_authorized_instance=True,
        supervisor=store,
    )
    assert blocked["status"] == "needs_reconciliation"
    assert calls["execute"] == 1
    with pytest.raises(WorkflowError, match="non-mutating"):
        store.resolve_interrupted(
            workflow["workflow_id"],
            "execute",
            outcome="retry",
            operator_confirmed=True,
            note="Do not replay a possibly completed remote CTF session",
        )
    run_dir = tmp_path / "preserved-uncertain-run"
    run_dir.mkdir()
    (run_dir / "plan.json").write_text(
        json.dumps(
            {
                "plan_sha256": "e" * 64,
                "orchestration_workflow_id": workflow["workflow_id"],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "report.json").write_text(
        json.dumps(
            {
                "report_sha256": "f" * 64,
                "orchestration_workflow_id": workflow["workflow_id"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        ctf_workflow,
        "verify_dynamic_paths_run",
        lambda _run_id: {
            "status": "completed_verified",
            "event_chain_valid": True,
            "artifacts_valid": True,
            "run_directory": str(run_dir),
        },
    )
    reconciled = ctf_workflow.reconcile_ctf_execution(
        workflow["workflow_id"],
        operator_confirmed=True,
        note="Preserved run was independently reverified; no session replay occurred",
        supervisor=store,
    )
    assert reconciled["workflow"]["steps"][1]["state"] == "succeeded"
    assert reconciled["workflow"]["steps"][2]["state"] == "pending"


def test_supervisor_rejects_mutated_or_reordered_ctf_dag(monkeypatch, tmp_path):
    _fixture_inputs(monkeypatch, tmp_path)
    store = WorkflowSupervisor(tmp_path / "workflow.sqlite3")
    from mythic_brain.task_registry import create_task_envelope

    contract = create_task_envelope(
        "ctf_dynamic_paths_execution",
        inputs={
            "challenge_id": "dynamic_paths",
            "intake_id": "intake-01",
            "planning_preview_id": "preview-01",
            "host": TEST_HOST,
            "port": str(TEST_PORT),
        },
    )
    malformed = [dict(item) for item in ctf_workflow.CTF_STEPS]
    malformed[1]["max_attempts"] = 2
    with pytest.raises(WorkflowError, match="at-most-once"):
        store.create_workflow(contract, malformed)


def test_recovery_retries_only_interrupted_local_ctf_preflight(monkeypatch, tmp_path):
    from mythic_brain.workflow_runtime import recover_execution_workflow

    store, workflow = _create(monkeypatch, tmp_path)
    store.approve_workflow(
        workflow["workflow_id"],
        workflow["approval_code"],
        confirm_authorized_lab=True,
    )
    store.claim_step(workflow["workflow_id"], "preflight")
    recovered = recover_execution_workflow(
        workflow["workflow_id"],
        confirm_previous_process_stopped=True,
        supervisor=store,
    )
    assert recovered["steps"][0]["state"] == "pending"
    assert recovered["steps"][1]["state"] == "pending"
    assert recovered["state"] in {"ready", "running"}
    assert store.ctf_run_binding(workflow["workflow_id"]) is None


def test_remote_ctf_reconciliation_requires_matching_pre_network_run_binding(
    monkeypatch, tmp_path
):
    store, workflow = _create(monkeypatch, tmp_path)
    workflow_id = workflow["workflow_id"]
    store.approve_workflow(
        workflow_id, workflow["approval_code"], confirm_authorized_lab=True
    )
    preflight = store.claim_step(workflow_id, "preflight")
    preflight_digest = "a" * 64
    store.complete_step(
        workflow_id,
        "preflight",
        preflight["lease_token"],
        output_sha256=preflight_digest,
        receipt={
            "schema_version": 1,
            "adapter_id": "ctf_dynamic_paths_preflight",
            "adapter_version": 1,
            "output_sha256": preflight_digest,
            "output_ref": f"sha256:{preflight_digest}",
        },
    )
    execution = store.claim_step(workflow_id, "execute")
    run_id = "dp-" + "3" * 32
    endpoint = {"host": TEST_HOST, "port": TEST_PORT, "protocol": "TCP"}
    store.record_ctf_run_binding(
        workflow_id,
        "execute",
        execution["lease_token"],
        run_id=run_id,
        plan_sha256="b" * 64,
        endpoint=endpoint,
    )
    store.recover_interrupted(workflow_id, confirm_process_stopped=True)
    report_digest = "c" * 64
    receipt = {
        "schema_version": 1,
        "adapter_id": "ctf_dynamic_paths_session",
        "adapter_version": 1,
        "workflow_id": workflow_id,
        "run_id": run_id,
        "challenge_id": "dynamic_paths",
        "endpoint": endpoint,
        "status": "completed_verified",
        "report_sha256": report_digest,
        "output_sha256": report_digest,
    }
    reconciled = store.resolve_interrupted(
        workflow_id,
        "execute",
        outcome="succeeded",
        operator_confirmed=True,
        note="Independent run verification confirmed the preserved session result",
        evidence_sha256=report_digest,
        receipt=receipt,
    )
    assert reconciled["steps"][1]["state"] == "succeeded"
    assert reconciled["steps"][2]["state"] == "pending"
