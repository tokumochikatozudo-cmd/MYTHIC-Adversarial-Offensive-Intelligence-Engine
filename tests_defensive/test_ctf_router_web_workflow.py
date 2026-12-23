from __future__ import annotations

from mythic_brain import ctf_router_web_workflow as workflow_module
from mythic_brain.workflow_supervisor import WorkflowSupervisor


def _preflight(_intake_id, _preview_id):
    return {"intake_id": "intake-test", "artifact_count": 4}


def _analysis(_intake_id, *, planning_preview_id):
    assert planning_preview_id == "preview-test"
    return {
        "status": "analysis_preserved",
        "run_id": "rweb-" + "1" * 32,
        "report_sha256": "a" * 64,
        "report_path": "fixture-report.json",
        "files_inspected": 3,
        "finding_count": 1,
        "network_access": False,
    }


def _verify(run_id):
    assert run_id == "rweb-" + "1" * 32
    return {
        "status": "verified_static_analysis",
        "run_id": run_id,
        "report_sha256": "a" * 64,
        "source_artifacts_valid": True,
        "event_chain_valid": True,
        "network_access": False,
        "remote_challenge_solved": False,
    }


def test_router_web_workflow_uses_supervisor_and_independent_handoffs(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(workflow_module, "preflight_router_web_firmware", _preflight)
    monkeypatch.setattr(workflow_module, "analyze_router_web_firmware", _analysis)
    monkeypatch.setattr(workflow_module, "verify_router_web_firmware_analysis", _verify)
    store = WorkflowSupervisor(tmp_path / "workflow.sqlite3")
    created = workflow_module.create_router_web_firmware_workflow(
        "intake-test",
        planning_preview_id="preview-test",
        supervisor=store,
    )
    assert created["state"] == "awaiting_approval"
    assert created["network_access"] is False
    assert [step["step_id"] for step in created["steps"]] == [
        "preflight",
        "analyze",
        "verify",
    ]

    result = workflow_module.run_router_web_firmware_workflow(
        created["workflow_id"],
        workflow_approval_code=created["approval_code"],
        confirm_authorized_instance=False,
        supervisor=store,
    )
    assert result["status"] == "completed"
    assert result["remote_challenge_solved"] is False
    assert result["analysis_run_id"] == "rweb-" + "1" * 32
    assert result["analysis_report_sha256"] == "a" * 64
    assert [item["source_component"] for item in result["component_handoffs"]] == [
        "intake",
        "router_web_firmware_adapter",
        "completion_verifier",
    ]
    assert store.get_workflow(created["workflow_id"])["event_chain_valid"] is True


def test_router_web_workflow_rejects_remote_confirmation(monkeypatch, tmp_path):
    monkeypatch.setattr(workflow_module, "preflight_router_web_firmware", _preflight)
    store = WorkflowSupervisor(tmp_path / "workflow.sqlite3")
    created = workflow_module.create_router_web_firmware_workflow(
        "intake-test",
        planning_preview_id="preview-test",
        supervisor=store,
    )
    try:
        workflow_module.run_router_web_firmware_workflow(
            created["workflow_id"],
            workflow_approval_code=created["approval_code"],
            confirm_authorized_instance=True,
            supervisor=store,
        )
    except workflow_module.RouterWebWorkflowError as exc:
        assert "local-only" in str(exc)
    else:
        raise AssertionError("remote-instance confirmation must be rejected")

