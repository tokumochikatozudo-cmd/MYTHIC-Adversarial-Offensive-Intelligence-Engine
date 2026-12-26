from __future__ import annotations

import pytest

from mythic_brain import adapter_dispatch


def test_static_adapter_catalog_covers_all_executable_task_classes():
    catalog = adapter_dispatch.adapter_catalog()
    by_id = {item["task_class_id"]: item for item in catalog["adapters"]}
    assert set(by_id) == {
        "service_inventory",
        "ctf_dynamic_paths_execution",
        "ctf_crypto_blessed_execution",
        "ctf_router_web_firmware_analysis",
        "ctf_tunnelmadness_execution",
        "ctf_static_artifact_review",
        "python_project_static_review",
    }
    assert catalog["dispatch_policy"] == "static_allowlist_only"
    assert catalog["model_output_can_select_or_authorize_adapters"] is False
    assert {
        item["component_id"] for item in catalog["shared_component_interfaces"]
    } == {
        "openmythos",
        "nariq",
        "mythic_orchestrator",
        "intake",
        "dynamic_paths_adapter",
        "crypto_blessed_adapter",
        "router_web_firmware_adapter",
        "tunnelmadness_adapter",
        "ctf_static_artifact_adapter",
        "python_source_review_adapter",
        "artex_adapter",
        "evidence_ledger",
        "execution_telemetry",
        "completion_verifier",
        "verified_learning",
    }
    assert all(
        item["may_authorize_or_expand_scope"] is False
        for item in catalog["shared_component_interfaces"]
    )
    assert (
        by_id["ctf_crypto_blessed_execution"]["execution_kind"] == "ctf_crypto_workflow"
    )
    assert by_id["ctf_dynamic_paths_execution"]["validation_status"] == (
        "unit_and_regression_tested_no_live_target_validation"
    )
    assert by_id["ctf_crypto_blessed_execution"]["validation_status"] == (
        "unit_and_regression_tested_no_live_target_validation"
    )
    assert by_id["ctf_router_web_firmware_analysis"]["execution_kind"] == (
        "ctf_firmware_analysis_workflow"
    )
    assert by_id["ctf_router_web_firmware_analysis"]["scope_kind"] == (
        "verified_local_intake"
    )
    assert by_id["ctf_tunnelmadness_execution"]["execution_kind"] == (
        "ctf_tunnelmadness_workflow"
    )
    assert by_id["ctf_tunnelmadness_execution"]["scope_kind"] == (
        "operator_spawned_ctf_instance"
    )
    assert by_id["ctf_static_artifact_review"]["execution_kind"] == (
        "ctf_static_artifact_workflow"
    )
    assert by_id["ctf_static_artifact_review"]["scope_kind"] == (
        "ctf_local_artifacts"
    )
    assert by_id["python_project_static_review"]["execution_kind"] == (
        "python_project_review_workflow"
    )
    assert by_id["python_project_static_review"]["scope_kind"] == (
        "python_local_sources"
    )
    python_caps = by_id["python_project_static_review"]["capability_contracts"]
    assert len(python_caps) == 3
    assert all(
        item["network_access"] is False and item["target_mutation"] is False
        for item in python_caps
    )
    static_caps = by_id["ctf_static_artifact_review"]["capability_contracts"]
    assert all(
        item["network_access"] is False and item["target_mutation"] is False
        for item in static_caps
    )
    handoff_contract = catalog["component_handoff_contract"]
    assert set(handoff_contract["registered_components"]) == {
        item["component_id"] for item in catalog["shared_component_interfaces"]
    }
    assert (
        handoff_contract["verified_handoffs_require_independent_verifier_receipt"]
        is True
    )


def test_adapter_validation_status_must_match_task_class_evidence(monkeypatch):
    from dataclasses import replace

    original = adapter_dispatch.ADAPTER_BINDINGS["ctf_dynamic_paths_execution"]
    monkeypatch.setitem(
        adapter_dispatch.ADAPTER_BINDINGS,
        "ctf_dynamic_paths_execution",
        replace(
            original,
            validation_status="live_challenge_completed_and_independently_verified",
        ),
    )
    with pytest.raises(
        adapter_dispatch.AdapterDispatchError, match="validation status"
    ):
        adapter_dispatch.validate_adapter_bindings()


@pytest.mark.parametrize(
    "task_class_id", ["unknown", "ctf_artifact_analysis", "bug_bounty_scope_review"]
)
def test_unregistered_or_contract_only_task_classes_cannot_be_dispatched(task_class_id):
    with pytest.raises(
        adapter_dispatch.AdapterDispatchError, match="no executable adapter"
    ):
        adapter_dispatch.create_universal_workflow(
            task_class_id, intake_id="x", planning_preview_id="y"
        )


def test_ctf_adapter_requires_intake_and_preview_not_artex_plan():
    with pytest.raises(
        adapter_dispatch.AdapterDispatchError, match="requires intake_id"
    ):
        adapter_dispatch.create_universal_workflow(
            "ctf_crypto_blessed_execution", plan_id="plan-x"
        )


def test_universal_creation_routes_artex_and_dynamic_paths(monkeypatch):
    from mythic_brain import ctf_workflow, workflow_dispatch

    sentinel_store = object()
    monkeypatch.setattr(
        workflow_dispatch,
        "create_execution_workflow",
        lambda plan_id, supervisor: {
            "task_class": "service_inventory",
            "plan_id": plan_id,
            "supervisor": supervisor,
        },
    )
    artex = adapter_dispatch.create_universal_workflow(
        "service_inventory", plan_id="plan-test", supervisor=sentinel_store
    )
    assert artex["plan_id"] == "plan-test"
    assert artex["supervisor"] is sentinel_store

    monkeypatch.setattr(
        ctf_workflow,
        "create_ctf_execution_workflow",
        lambda intake_id, *, planning_preview_id, host, port, supervisor: {
            "task_class": "ctf_dynamic_paths_execution",
            "intake_id": intake_id,
            "planning_preview_id": planning_preview_id,
            "host": host,
            "port": port,
            "supervisor": supervisor,
        },
    )
    dynamic = adapter_dispatch.create_universal_workflow(
        "ctf_dynamic_paths_execution",
        intake_id="intake-test",
        planning_preview_id="preview-test",
        host="93.184.216.34",
        port=49152,
        supervisor=sentinel_store,
    )
    assert dynamic["task_class"] == "ctf_dynamic_paths_execution"
    assert dynamic["supervisor"] is sentinel_store


def test_common_runtime_entrypoint_routes_crypto_by_persisted_task_class(monkeypatch):
    from mythic_brain import ctf_crypto_workflow, workflow_runtime

    class Store:
        @staticmethod
        def get_workflow(_workflow_id):
            return {"task_class": "ctf_crypto_blessed_execution"}

    expected = {"status": "test-routed", "workflow": {"state": "completed"}}
    monkeypatch.setattr(
        ctf_crypto_workflow,
        "run_crypto_blessed_workflow",
        lambda *_args, **_kwargs: expected,
    )
    result = workflow_runtime.run_execution_workflow(
        "wf-" + "1" * 32,
        workflow_approval_code="approved-in-test",
        confirm_authorized_instance=True,
        supervisor=Store(),
    )
    assert result is expected


def test_common_runtime_entrypoint_routes_router_web_as_local_only(monkeypatch):
    from mythic_brain import ctf_router_web_workflow, workflow_runtime

    class Store:
        @staticmethod
        def get_workflow(_workflow_id):
            return {"task_class": "ctf_router_web_firmware_analysis"}

    expected = {"status": "local-analysis-routed"}
    monkeypatch.setattr(
        ctf_router_web_workflow,
        "run_router_web_firmware_workflow",
        lambda *_args, **_kwargs: expected,
    )
    result = workflow_runtime.run_execution_workflow(
        "wf-" + "3" * 32,
        workflow_approval_code="approved-in-test",
        confirm_authorized_instance=False,
        supervisor=Store(),
    )
    assert result is expected
    with pytest.raises(workflow_runtime.WorkflowRuntimeError, match="local-only"):
        workflow_runtime.run_execution_workflow(
            "wf-" + "3" * 32,
            workflow_approval_code="approved-in-test",
            confirm_authorized_instance=True,
            supervisor=Store(),
        )


def test_common_runtime_entrypoint_rejects_missing_profile_confirmation():
    from mythic_brain import workflow_runtime

    class Store:
        @staticmethod
        def get_workflow(_workflow_id):
            return {"task_class": "ctf_crypto_blessed_execution"}

    with pytest.raises(workflow_runtime.WorkflowRuntimeError, match="exact spawned"):
        workflow_runtime.run_execution_workflow(
            "wf-" + "2" * 32,
            workflow_approval_code="approved-in-test",
            confirm_authorized_instance=False,
            supervisor=Store(),
        )


def test_router_web_analysis_creation_routes_without_remote_endpoint(monkeypatch, tmp_path):
    from mythic_brain import ctf_router_web_workflow
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    monkeypatch.setattr(
        ctf_router_web_workflow,
        "preflight_router_web_firmware",
        lambda *_args: {"status": "preflight_ok"},
    )
    store = WorkflowSupervisor(tmp_path / "router-web.sqlite3")
    workflow = adapter_dispatch.create_universal_workflow(
        "ctf_router_web_firmware_analysis",
        intake_id="intake-test",
        planning_preview_id="preview-test",
        supervisor=store,
    )
    assert workflow["task_class"] == "ctf_router_web_firmware_analysis"
    assert workflow["state"] == "awaiting_approval"
    assert workflow["network_access"] is False
    assert "endpoint" not in store.task_contract(workflow["workflow_id"])["scope"]
