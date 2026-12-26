"""Universal, policy-owned dispatch across MYTHIC's registered execution adapters.

This is a control-plane router, not a dynamic plugin loader. Adapter bindings are
static code registrations; model output and task data cannot name import paths,
commands, or arbitrary handlers.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .task_registry import CAPABILITIES, TASK_CLASSES
from .workflow_supervisor import (
    COMPONENT_IDS,
    HANDOFF_ARTIFACT_KINDS,
    HANDOFF_ROUTES,
    HANDOFF_TRUST_STATES,
    WorkflowSupervisor,
)


class AdapterDispatchError(RuntimeError):
    """A task class has no validated adapter route or failed dispatch validation."""


@dataclass(frozen=True)
class AdapterBinding:
    task_class_id: str
    task_class_version: int
    adapter_id: str
    adapter_version: int
    capabilities: tuple[str, ...]
    execution_kind: str
    validation_status: str
    approval_required: bool = True


ADAPTER_BINDINGS = {
    "service_inventory": AdapterBinding(
        "service_inventory",
        1,
        "artex_service_inventory",
        1,
        ("non_destructive_lab_inventory", "evidence_provenance_validation"),
        "workflow_runtime",
        "unit_and_regression_tested_no_live_tournament_validation",
    ),
    "ctf_dynamic_paths_execution": AdapterBinding(
        "ctf_dynamic_paths_execution",
        1,
        "htb_dynamic_paths",
        1,
        (
            "ctf_dynamic_paths_preflight",
            "ctf_dynamic_paths_session",
            "ctf_dynamic_paths_verification",
        ),
        "ctf_workflow",
        "unit_and_regression_tested_no_live_target_validation",
    ),
    "ctf_crypto_blessed_execution": AdapterBinding(
        "ctf_crypto_blessed_execution",
        1,
        "htb_crypto_blessed",
        1,
        (
            "ctf_crypto_blessed_preflight",
            "ctf_crypto_blessed_session",
            "ctf_crypto_blessed_verification",
        ),
        "ctf_crypto_workflow",
        "unit_and_regression_tested_no_live_target_validation",
    ),
    "ctf_tunnelmadness_execution": AdapterBinding(
        "ctf_tunnelmadness_execution",
        1,
        "htb_tunnelmadness",
        1,
        (
            "ctf_tunnelmadness_preflight",
            "ctf_tunnelmadness_analysis",
            "ctf_tunnelmadness_session",
            "ctf_tunnelmadness_verification",
        ),
        "ctf_tunnelmadness_workflow",
        "unit_and_regression_tested_no_live_target_validation",
    ),
    "ctf_static_artifact_review": AdapterBinding(
        "ctf_static_artifact_review",
        1,
        "ctf_static_artifact_review",
        2,
        (
            "ctf_static_artifact_preflight",
            "ctf_static_artifact_analysis",
            "ctf_static_artifact_verification",
        ),
        "ctf_static_artifact_workflow",
        "unit_and_regression_tested_no_live_target_validation",
    ),
    "ctf_router_web_firmware_analysis": AdapterBinding(
        "ctf_router_web_firmware_analysis",
        1,
        "htb_router_web_firmware_analysis",
        1,
        (
            "ctf_router_web_firmware_preflight",
            "ctf_router_web_firmware_analysis",
            "ctf_router_web_firmware_verification",
        ),
        "ctf_firmware_analysis_workflow",
        "unit_and_regression_tested_no_live_target_validation",
    ),
    "python_project_static_review": AdapterBinding(
        "python_project_static_review",
        1,
        "python_project_static_review",
        1,
        (
            "python_project_static_review_preflight",
            "python_project_static_review_analysis",
            "python_project_static_review_verification",
        ),
        "python_project_review_workflow",
        "unit_and_regression_tested_no_live_target_validation",
    ),
}

SHARED_COMPONENT_INTERFACES = (
    {
        "component_id": "openmythos",
        "interface": "request_classification_and_route_advisory",
        "consumes": ["normalized_request", "task_context"],
        "produces": ["route_label", "confidence", "risk_metadata"],
        "trust_level": "advisory_unverified",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "nariq",
        "interface": "local_reasoning_and_evidence_triage",
        "consumes": ["task_contract", "bounded_evidence_references"],
        "produces": ["analysis", "recommendations", "uncertainty"],
        "trust_level": "advisory_unverified",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "mythic_orchestrator",
        "interface": "policy_owned_workflow_and_dispatch_control",
        "consumes": [
            "normalized_request",
            "approved_task_contract",
            "component_handoffs",
        ],
        "produces": [
            "durable_workflow",
            "registered_adapter_dispatch",
            "approval_receipts",
        ],
        "trust_level": "deterministic_policy_enforced",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "intake",
        "interface": "verified_source_artifact_intake",
        "consumes": ["operator_supplied_artifacts"],
        "produces": ["content_addressed_intake_manifest", "artifact_hashes"],
        "trust_level": "source_provenance_preserved_not_truth_attested",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "dynamic_paths_adapter",
        "interface": "bounded_single_session_ctf_execution",
        "consumes": ["dynamic_paths_contract", "operator_bound_instance_endpoint"],
        "produces": ["preserved_execution_report", "bidirectional_transcript"],
        "trust_level": "adapter_report_unverified_until_independent_verification",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "crypto_blessed_adapter",
        "interface": "bounded_single_session_crypto_ctf_execution",
        "consumes": ["crypto_blessed_contract", "operator_bound_instance_endpoint"],
        "produces": ["preserved_execution_report", "solver_snapshot"],
        "trust_level": "adapter_report_unverified_until_independent_verification",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "ctf_static_artifact_adapter",
        "interface": "bounded_offline_ctf_artifact_triage",
        "consumes": [
            "verified_local_ctf_intake",
            "non_authorizing_review_plan",
        ],
        "produces": [
            "hash_bound_artifact_inventory",
            "bounded_format_metadata",
            "source_linked_static_evidence",
            "reproducible_analysis_report",
        ],
        "trust_level": "adapter_report_unverified_until_independent_verification",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "python_source_review_adapter",
        "interface": "bounded_offline_python_ast_defensive_review",
        "consumes": [
            "verified_local_python_source_intake",
            "non_authorizing_review_plan",
        ],
        "produces": [
            "hash_bound_python_source_manifest",
            "line_linked_ast_rule_matches",
            "explicit_coverage_limits",
            "reproducible_review_report",
        ],
        "trust_level": "static_pattern_matches_require_human_review",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "router_web_firmware_adapter",
        "interface": "read_only_embedded_firmware_and_web_artifact_analysis",
        "consumes": ["verified_router_web_intake", "non_authorizing_review_plan"],
        "produces": ["path_hash_bound_firmware_analysis_report"],
        "trust_level": "adapter_report_unverified_until_independent_verification",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "tunnelmadness_adapter",
        "interface": "static_elf_maze_analysis_and_single_pinned_ctf_session",
        "consumes": [
            "verified_tunnelmadness_intake",
            "non_authorizing_review_plan",
            "operator_bound_instance_endpoint",
        ],
        "produces": [
            "hash_bound_static_analysis",
            "single_session_transcript",
            "execution_report",
        ],
        "trust_level": "adapter_report_unverified_until_independent_verification",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "artex_adapter",
        "interface": "typed_task_execution_and_evidence_api",
        "consumes": [
            "approved_service_inventory_contract",
            "bound_architecture_snapshot",
        ],
        "produces": [
            "task_receipts",
            "findings",
            "activity",
            "retests",
            "egress_evidence",
        ],
        "trust_level": "external_service_provenance_preserved",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "evidence_ledger",
        "interface": "workflow_scoped_content_addressed_evidence",
        "consumes": ["verified_reports", "telemetry_summaries", "source_receipts"],
        "produces": ["content_addressed_evidence_references", "provenance_state"],
        "trust_level": "tamper_evident_provenance_not_truth_attestation",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "execution_telemetry",
        "interface": "workflow_bound_execution_measurements",
        "consumes": [
            "workflow_id",
            "plan_id",
            "allowlisted_boundary",
            "provider_measurement",
        ],
        "produces": ["verified_workflow_telemetry_summary"],
        "trust_level": "allowlisted_source_bound_tamper_evident",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "completion_verifier",
        "interface": "profile_specific_independent_verification",
        "consumes": ["preserved_run", "immutable_contract", "source_receipts"],
        "produces": ["verified_completion_receipt_or_uncertainty"],
        "trust_level": "deterministic_verification_with_human_review",
        "may_authorize_or_expand_scope": False,
    },
    {
        "component_id": "verified_learning",
        "interface": "reviewed_outcome_to_advisory_learning_candidate",
        "consumes": ["verified_outcomes", "provenance", "review_decision"],
        "produces": ["advisory_learning_candidate"],
        "trust_level": "human_reviewed_advisory",
        "may_authorize_or_expand_scope": False,
    },
)


def validate_adapter_bindings() -> None:
    """Fail closed when the static adapter map drifts from the task/capability registry."""
    for task_class_id, binding in ADAPTER_BINDINGS.items():
        task = TASK_CLASSES.get(task_class_id)
        if (
            task is None
            or task.task_class_id != binding.task_class_id
            or task.version != binding.task_class_version
        ):
            raise AdapterDispatchError(
                f"adapter {binding.adapter_id} references an unknown task-class version"
            )
        if tuple(task.capabilities) != binding.capabilities:
            raise AdapterDispatchError(
                f"adapter {binding.adapter_id} capability contract differs from the task registry"
            )
        if task.validation_status != binding.validation_status:
            raise AdapterDispatchError(
                f"adapter {binding.adapter_id} validation status differs from its task-class evidence"
            )
        if any(capability not in CAPABILITIES for capability in binding.capabilities):
            raise AdapterDispatchError(
                f"adapter {binding.adapter_id} references an unknown capability"
            )
        if (
            task.execution_mode == "contract_only"
            or task.implementation_status != "implemented_bounded_adapter"
        ):
            raise AdapterDispatchError(
                f"adapter {binding.adapter_id} is not an executable bounded task class"
            )


def adapter_catalog() -> dict[str, Any]:
    validate_adapter_bindings()
    return {
        "schema_version": 1,
        "dispatch_policy": "static_allowlist_only",
        "model_output_can_select_or_authorize_adapters": False,
        "shared_component_interfaces": list(SHARED_COMPONENT_INTERFACES),
        "component_handoff_contract": {
            "registered_components": sorted(COMPONENT_IDS),
            "registered_artifact_kinds": sorted(HANDOFF_ARTIFACT_KINDS),
            "registered_trust_states": sorted(HANDOFF_TRUST_STATES),
            "allowed_routes": [
                {
                    "source_component": source,
                    "destination_component": destination,
                    "trust_state": trust_state,
                }
                for (source, destination), trust_state in sorted(HANDOFF_ROUTES.items())
            ],
            "step_bound_handoffs_require_matching_success_receipts": True,
            "verified_handoffs_require_independent_verifier_receipt": True,
        },
        "adapters": [
            {
                **asdict(binding),
                "scope_kind": TASK_CLASSES[binding.task_class_id].scope_kind,
                "max_runtime_seconds": TASK_CLASSES[
                    binding.task_class_id
                ].max_runtime_seconds,
                "capability_contracts": [
                    {
                        "capability_id": cap,
                        "network_access": CAPABILITIES[cap].network_access,
                        "target_mutation": CAPABILITIES[cap].target_mutation,
                        "operator_approval_required": CAPABILITIES[
                            cap
                        ].operator_approval_required,
                        "validation_status": CAPABILITIES[cap].validation_status,
                    }
                    for cap in binding.capabilities
                ],
            }
            for binding in ADAPTER_BINDINGS.values()
        ],
    }


def create_universal_workflow(
    task_class_id: str,
    *,
    plan_id: str | None = None,
    intake_id: str | None = None,
    planning_preview_id: str | None = None,
    challenge_id: str | None = None,
    host: str | None = None,
    port: int | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Create a workflow through the statically registered task-class adapter."""
    validate_adapter_bindings()
    if task_class_id not in ADAPTER_BINDINGS:
        raise AdapterDispatchError(
            f"no executable adapter registered for {task_class_id!r}"
        )
    store = supervisor or WorkflowSupervisor()
    if task_class_id == "service_inventory":
        if (
            not plan_id
            or intake_id is not None
            or planning_preview_id is not None
            or host is not None
            or port is not None
        ):
            raise AdapterDispatchError(
                "ARTEX service_inventory creation requires only a reviewed plan_id"
            )
        from .workflow_dispatch import create_execution_workflow

        return create_execution_workflow(plan_id, supervisor=store)
    if task_class_id == "ctf_static_artifact_review":
        if (
            not intake_id
            or not planning_preview_id
            or plan_id is not None
            or host is not None
            or port is not None
        ):
            raise AdapterDispatchError(
                "offline CTF artifact review requires only intake_id and planning_preview_id; it does not accept a host or port"
            )
        from .ctf_static_artifact_workflow import create_ctf_static_artifact_workflow

        return create_ctf_static_artifact_workflow(
            intake_id,
            planning_preview_id=planning_preview_id,
            challenge_id=challenge_id or "ctf-review",
            supervisor=store,
        )
    if task_class_id == "ctf_router_web_firmware_analysis":
        if (
            not intake_id
            or not planning_preview_id
            or plan_id is not None
            or host is not None
            or port is not None
        ):
            raise AdapterDispatchError(
                "Router Web firmware analysis requires only intake_id and planning_preview_id; it is local-only"
            )
        from .ctf_router_web_workflow import create_router_web_firmware_workflow

        return create_router_web_firmware_workflow(
            intake_id,
            planning_preview_id=planning_preview_id,
            supervisor=store,
        )
    if task_class_id == "python_project_static_review":
        if (
            not intake_id
            or not planning_preview_id
            or plan_id is not None
            or challenge_id is not None
            or host is not None
            or port is not None
        ):
            raise AdapterDispatchError(
                "Python project review requires only verified local intake and planning-preview IDs; it is offline and read-only"
            )
        from .python_project_review_workflow import (
            create_python_project_review_workflow,
        )

        return create_python_project_review_workflow(
            intake_id,
            planning_preview_id=planning_preview_id,
            supervisor=store,
        )
    if (
        not intake_id
        or not planning_preview_id
        or plan_id is not None
        or not host
        or type(port) is not int
    ):
        raise AdapterDispatchError(
            "CTF workflow creation requires intake_id, planning_preview_id and the exact operator-spawned --host/--port; ARTEX plan_id is not accepted"
        )
    if task_class_id == "ctf_tunnelmadness_execution":
        from .ctf_tunnelmadness_workflow import create_tunnelmadness_workflow

        return create_tunnelmadness_workflow(
            intake_id,
            planning_preview_id=planning_preview_id,
            host=host,
            port=port,
            supervisor=store,
        )
    if task_class_id == "ctf_dynamic_paths_execution":
        from .ctf_workflow import create_ctf_execution_workflow

        return create_ctf_execution_workflow(
            intake_id,
            planning_preview_id=planning_preview_id,
            host=host,
            port=port,
            supervisor=store,
        )
    from .ctf_crypto_workflow import create_crypto_blessed_workflow

    return create_crypto_blessed_workflow(
        intake_id,
        planning_preview_id=planning_preview_id,
        host=host,
        port=port,
        supervisor=store,
    )


def run_universal_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    plan_approval_code: str | None = None,
    confirm_authorized_lab: bool = False,
    confirm_authorized_instance: bool = False,
    confirm_nariq_unavailable: bool = False,
    client: Any = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Dispatch an approved persisted workflow to its statically bound adapter."""
    validate_adapter_bindings()
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    task_class_id = workflow["task_class"]
    binding = ADAPTER_BINDINGS.get(task_class_id)
    if binding is None:
        raise AdapterDispatchError(
            f"workflow task class {task_class_id!r} has no registered adapter"
        )
    if binding.execution_kind == "ctf_static_artifact_workflow" and (
        confirm_authorized_instance
        or confirm_authorized_lab
        or confirm_nariq_unavailable
        or plan_approval_code is not None
    ):
        raise AdapterDispatchError(
            "offline CTF artifact review is local-only and rejects remote/lab/ARTEX approval flags"
        )
    if binding.execution_kind == "ctf_tunnelmadness_workflow" and (
        confirm_authorized_instance is not True
        or confirm_authorized_lab
        or confirm_nariq_unavailable
        or plan_approval_code is not None
    ):
        raise AdapterDispatchError(
            "TunnelMadness requires its exact-instance confirmation and rejects unrelated ARTEX/NariQ approval flags"
        )
    if binding.execution_kind == "ctf_firmware_analysis_workflow" and (
        confirm_authorized_instance
        or confirm_authorized_lab
        or confirm_nariq_unavailable
        or plan_approval_code is not None
    ):
        raise AdapterDispatchError(
            "Router Web firmware analysis is local-only and accepts no remote/lab confirmation flags"
        )
    if binding.execution_kind == "python_project_review_workflow" and (
        confirm_authorized_instance
        or confirm_authorized_lab
        or confirm_nariq_unavailable
        or plan_approval_code is not None
    ):
        raise AdapterDispatchError(
            "Python project review is offline and rejects remote/lab/ARTEX approval flags"
        )
    from .workflow_runtime import run_execution_workflow

    return run_execution_workflow(
        workflow_id,
        workflow_approval_code=workflow_approval_code,
        plan_approval_code=plan_approval_code,
        confirm_authorized_lab=confirm_authorized_lab,
        confirm_authorized_instance=confirm_authorized_instance,
        confirm_nariq_unavailable=confirm_nariq_unavailable,
        client=client,
        supervisor=store,
    )


def reconcile_universal_workflow(
    workflow_id: str,
    *,
    operator_confirmed: bool,
    note: str,
    confirm_previous_process_stopped: bool = False,
    client: Any = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Route reconciliation to the profile verifier; never replay remote work."""
    validate_adapter_bindings()
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    task_class_id = workflow["task_class"]
    if task_class_id == "ctf_dynamic_paths_execution":
        from .ctf_workflow import reconcile_ctf_execution

        return reconcile_ctf_execution(
            workflow_id,
            operator_confirmed=operator_confirmed,
            note=note,
            supervisor=store,
        )
    if task_class_id == "ctf_crypto_blessed_execution":
        from .ctf_crypto_workflow import reconcile_crypto_blessed_workflow

        return reconcile_crypto_blessed_workflow(
            workflow_id,
            operator_confirmed=operator_confirmed,
            note=note,
            supervisor=store,
        )
    if task_class_id == "ctf_tunnelmadness_execution":
        from .ctf_tunnelmadness_workflow import reconcile_tunnelmadness_workflow

        return reconcile_tunnelmadness_workflow(
            workflow_id,
            operator_confirmed=operator_confirmed,
            note=note,
            supervisor=store,
        )
    if task_class_id == "ctf_static_artifact_review":
        if confirm_previous_process_stopped is not True:
            raise AdapterDispatchError(
                "offline CTF review recovery requires confirmation that the previous MYTHIC worker stopped"
            )
        from .workflow_runtime import recover_execution_workflow

        return recover_execution_workflow(
            workflow_id,
            confirm_previous_process_stopped=True,
            supervisor=store,
        )
    if task_class_id == "service_inventory":
        if confirm_previous_process_stopped is not True:
            raise AdapterDispatchError(
                "ARTEX reconciliation requires confirmation that the previous dispatch process stopped"
            )
        from .workflow_dispatch import reconcile_dispatch_workflow

        return reconcile_dispatch_workflow(
            workflow_id, confirm_process_stopped=True, client=client, supervisor=store
        )
    raise AdapterDispatchError(
        f"workflow task class {task_class_id!r} has no reconciliation adapter"
    )


validate_adapter_bindings()
