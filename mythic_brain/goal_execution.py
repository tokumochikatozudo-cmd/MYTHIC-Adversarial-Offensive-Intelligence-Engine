"""Stage 7C: approval-gated execution of verified local read-only goal workflows.

This coordinator intentionally has a much smaller allowlist than the general
adapter registry. It only prepares/runs two existing local analysis workflows:
generic CTF artifact triage and Router Web firmware analysis. Both use fixed,
read-only DAGs with source-bound preflight, analysis and independent verification.

No network-capable, remote-mutating, shell, or arbitrary plugin adapter can be
invoked through this interface.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mythic_paths import private_data_root

from .capability_resolver import (
    CapabilityResolutionError,
    load_resolution,
)
from .workflow_supervisor import WorkflowError, WorkflowSupervisor

EXECUTION_SCHEMA_VERSION = 1
MAX_EXECUTION_RECORD_BYTES = 2 * 1024 * 1024
LOCAL_READ_ONLY_TASKS = frozenset(
    {
        "ctf_static_artifact_review",
        "ctf_router_web_firmware_analysis",
        "python_project_static_review",
    }
)
LOCAL_READ_ONLY_STEP_IDS = ("preflight", "analyze", "verify")


class GoalExecutionError(ValueError):
    """A local goal execution cannot be safely prepared, approved or verified."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(value: dict[str, Any]) -> str:
    payload = {key: item for key, item in value.items() if key != "integrity_sha256"}
    return hashlib.sha256(_canonical(payload)).hexdigest()


def _default_store() -> Path:
    return Path(private_data_root()) / "goals" / "executions"


def _is_link(path: Path) -> bool:
    junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(junction and junction())


def _has_link_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            if _is_link(current):
                return True
        except OSError:
            return True
    return False


def _record_store(root: str | Path | None = None) -> Path:
    store = Path(root).expanduser().resolve(strict=False) if root else _default_store().resolve(strict=False)
    if _has_link_component(store):
        raise GoalExecutionError("goal execution store contains a symlink or junction")
    return store


def _record_path(store: Path, execution_id: str) -> Path:
    if not isinstance(execution_id, str) or not re.fullmatch(
        r"execution-[0-9a-f]{32}", execution_id
    ):
        raise GoalExecutionError("invalid execution ID")
    return store / "records" / f"{execution_id}.json"


def _local_profile(task_class_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    from .adapter_dispatch import ADAPTER_BINDINGS, validate_adapter_bindings
    from .task_registry import CAPABILITIES, TASK_CLASSES

    if task_class_id not in LOCAL_READ_ONLY_TASKS:
        raise GoalExecutionError(
            "Stage 7C only permits the registered local CTF static-artifact, Router Web firmware, and Python project static-review profiles"
        )
    validate_adapter_bindings()
    task = TASK_CLASSES.get(task_class_id)
    binding = ADAPTER_BINDINGS.get(task_class_id)
    if task is None or binding is None:
        raise GoalExecutionError("the selected local task has no current validated adapter binding")
    expected_execution_mode = (
        "existing_local_read_only_adapter"
        if task_class_id == "python_project_static_review"
        else "existing_ctf_adapter"
    )
    if (
        task.execution_mode != expected_execution_mode
        or task.implementation_status != "implemented_bounded_adapter"
        or not task.approval_required
        or not binding.approval_required
        or binding.task_class_version != task.version
    ):
        raise GoalExecutionError("the local task's implementation or approval metadata is not eligible")
    capabilities: list[dict[str, Any]] = []
    for capability_id in binding.capabilities:
        capability = CAPABILITIES.get(capability_id)
        if capability is None:
            raise GoalExecutionError(f"registered capability {capability_id!r} is missing")
        if capability.network_access or capability.target_mutation:
            raise GoalExecutionError(
                f"capability {capability_id!r} is not local read-only and cannot enter Stage 7C"
            )
        capabilities.append(
            {
                "capability_id": capability.capability_id,
                "implementation_status": capability.implementation_status,
                "validation_status": capability.validation_status,
                "network_access": capability.network_access,
                "target_mutation": capability.target_mutation,
            }
        )
    return (
        {
            "task_class_id": task.task_class_id,
            "task_class_version": task.version,
            "adapter_id": binding.adapter_id,
            "adapter_version": binding.adapter_version,
            "execution_kind": binding.execution_kind,
            "validation_status": binding.validation_status,
            "approval_required": binding.approval_required,
        },
        capabilities,
    )


def _expected_step_graph(task_class_id: str) -> list[dict[str, Any]]:
    if task_class_id == "ctf_static_artifact_review":
        from .ctf_static_artifact_workflow import STATIC_ARTIFACT_STEPS

        steps = STATIC_ARTIFACT_STEPS
    elif task_class_id == "ctf_router_web_firmware_analysis":
        from .ctf_router_web_workflow import ROUTER_WEB_STEPS

        steps = ROUTER_WEB_STEPS
    elif task_class_id == "python_project_static_review":
        from .python_project_review_workflow import PYTHON_PROJECT_STEPS

        steps = PYTHON_PROJECT_STEPS
    else:
        raise GoalExecutionError("task class is not in the Stage 7C read-only allowlist")
    expected = [dict(item) for item in steps]
    for step in expected:
        if (
            step.get("effect") != "read_only"
            or step.get("idempotent") is not True
            or step.get("step_id") not in LOCAL_READ_ONLY_STEP_IDS
        ):
            raise GoalExecutionError("the registered workflow graph is not a fixed read-only DAG")
    if [item["step_id"] for item in expected] != list(LOCAL_READ_ONLY_STEP_IDS):
        raise GoalExecutionError("the registered local workflow graph differs from preflight -> analyze -> verify")
    return expected


def _verify_workflow_snapshot(
    workflow: dict[str, Any],
    *,
    task_class_id: str,
    supervisor: WorkflowSupervisor | None = None,
    expected_contract_sha256: str | None = None,
    expected_scope_sha256: str | None = None,
) -> dict[str, Any]:
    from .task_registry import validate_task_envelope

    if workflow.get("task_class") != task_class_id:
        raise GoalExecutionError("persisted workflow task class does not match the verified resolution")
    if workflow.get("event_chain_valid") is not True:
        raise GoalExecutionError("workflow event-chain integrity could not be verified")
    if expected_contract_sha256 and workflow.get("contract_sha256") != expected_contract_sha256:
        raise GoalExecutionError("persisted workflow contract digest differs from the execution binding")
    if expected_scope_sha256 and workflow.get("scope_sha256") != expected_scope_sha256:
        raise GoalExecutionError("persisted workflow scope digest differs from the execution binding")
    steps = workflow.get("steps")
    expected = _expected_step_graph(task_class_id)
    if not isinstance(steps, list) or len(steps) != len(expected):
        raise GoalExecutionError("persisted workflow step graph has an unexpected shape")
    for actual, registered in zip(steps, expected, strict=True):
        if (
            actual.get("step_id") != registered["step_id"]
            or actual.get("capability") != registered["capability"]
            or actual.get("depends_on") != registered["depends_on"]
            or actual.get("effect") != "read_only"
            or actual.get("idempotent") is not True
            or actual.get("max_attempts") != registered["max_attempts"]
        ):
            raise GoalExecutionError("persisted workflow graph does not match the fixed local read-only adapter")
    store = supervisor or WorkflowSupervisor()
    return validate_task_envelope(store.task_contract(workflow["workflow_id"]))


def _validate_execution_record(
    record: Any,
    *,
    resolution: dict[str, Any],
) -> dict[str, Any]:
    required_fields = {
        "schema_version",
        "execution_id",
        "created_at",
        "goal_id",
        "goal_integrity_sha256",
        "resolution_id",
        "resolution_integrity_sha256",
        "registry_sha256",
        "task_class_id",
        "adapter",
        "capabilities",
        "workflow_id",
        "workflow_contract_sha256",
        "workflow_scope_sha256",
        "workflow_approval_code_sha256",
        "approval_required",
        "execution_policy",
        "integrity_sha256",
    }
    if not isinstance(record, dict) or set(record) != required_fields:
        raise GoalExecutionError("execution record fields do not match the supported schema")
    if type(record.get("schema_version")) is not int or record["schema_version"] != EXECUTION_SCHEMA_VERSION:
        raise GoalExecutionError("execution schema version is unsupported")
    if record.get("resolution_id") != resolution.get("resolution_id"):
        raise GoalExecutionError("execution record is not bound to the supplied resolution")
    if record.get("resolution_integrity_sha256") != resolution.get("integrity_sha256"):
        raise GoalExecutionError("execution record resolution digest is stale")
    if record.get("goal_id") != resolution.get("goal_id"):
        raise GoalExecutionError("execution record goal ID differs from its resolution")
    if record.get("goal_integrity_sha256") != resolution.get("goal_integrity_sha256"):
        raise GoalExecutionError("execution record goal digest differs from its resolution")
    if record.get("registry_sha256") != resolution.get("registry_sha256"):
        raise GoalExecutionError("execution record registry snapshot is stale")
    expected_execution_id = f"execution-{hashlib.sha256((record['resolution_id'] + record['workflow_id']).encode()).hexdigest()[:32]}"
    if record.get("execution_id") != expected_execution_id:
        raise GoalExecutionError("execution ID does not match its resolution and workflow")
    if not isinstance(record.get("created_at"), str):
        raise GoalExecutionError("execution timestamp is malformed")
    try:
        created_at = datetime.fromisoformat(record["created_at"])
    except ValueError as exc:
        raise GoalExecutionError("execution timestamp is malformed") from exc
    if created_at.tzinfo is None:
        raise GoalExecutionError("execution timestamp must include a timezone")
    for field in (
        "goal_integrity_sha256",
        "resolution_integrity_sha256",
        "registry_sha256",
        "workflow_contract_sha256",
        "workflow_scope_sha256",
        "workflow_approval_code_sha256",
    ):
        if not isinstance(record.get(field), str) or not re.fullmatch(r"[0-9a-f]{64}", record[field]):
            raise GoalExecutionError(f"execution field {field!r} is not a SHA-256 digest")
    if record.get("task_class_id") not in LOCAL_READ_ONLY_TASKS:
        raise GoalExecutionError("execution record names a task outside the local-only allowlist")
    if resolution.get("status") != "supported_pending_approval" or resolution.get("matched_task_class_id") != record.get("task_class_id"):
        raise GoalExecutionError("the bound resolution is no longer a supported pending-approval decision")
    if record.get("approval_required") is not True:
        raise GoalExecutionError("local read-only workflow must retain its operator approval gate")
    if record.get("execution_policy") != {
        "local_only": True,
        "read_only": True,
        "network_access": False,
        "target_mutation": False,
        "code_execution_of_supplied_artifacts": False,
        "archive_extraction_to_source_tree": False,
        "approval_state_at_prepare": "not_approved",
    }:
        raise GoalExecutionError("execution policy differs from the Stage 7C local-only contract")
    if not isinstance(record.get("workflow_approval_code_sha256"), str) or not re.fullmatch(
        r"[0-9a-f]{64}", record["workflow_approval_code_sha256"]
    ):
        raise GoalExecutionError("execution approval-code digest is malformed")
    if not isinstance(record.get("integrity_sha256"), str) or record["integrity_sha256"] != _digest(record):
        raise GoalExecutionError("execution record failed its integrity check")
    adapter, capabilities = _local_profile(record["task_class_id"])
    if record.get("adapter") != adapter or record.get("capabilities") != capabilities:
        raise GoalExecutionError("execution adapter/capability snapshot differs from the current policy registry")
    return record


def _write_record(path: Path, record: dict[str, Any], *, overwrite: bool = False) -> None:
    if _has_link_component(path.parent):
        raise GoalExecutionError("execution record directory contains a symlink or junction")
    path.parent.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path.parent) or _is_link(path):
        raise GoalExecutionError("execution record path is not a safe local file")
    if path.exists() and not overwrite:
        raise GoalExecutionError("execution record already exists")
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def prepare_goal_execution(
    goal_id: str,
    *,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
    resolution_store_root: str | Path | None = None,
    execution_store_root: str | Path | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Create an awaiting-approval durable workflow for one local read-only goal."""
    from .adapter_dispatch import create_universal_workflow
    from .goal_interface import load_goal

    goal = load_goal(
        goal_id,
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
    )
    from .capability_resolver import resolve_goal

    resolution = resolve_goal(
        goal_id,
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
        resolution_store_root=resolution_store_root,
    )
    if resolution.get("status") != "supported_pending_approval":
        raise GoalExecutionError(
            f"goal is not executable through Stage 7C: {resolution.get('status')}"
        )
    task_class_id = resolution.get("matched_task_class_id")
    adapter, capabilities = _local_profile(str(task_class_id))
    if not goal.get("intake_id") or not goal.get("planning_preview_id"):
        raise GoalExecutionError("local read-only execution requires a verified intake and planning preview")
    if (
        resolution.get("provided_inputs", {}).get("intake_id") != goal["intake_id"]
        or resolution.get("provided_inputs", {}).get("planning_preview_id") != goal["planning_preview_id"]
    ):
        raise GoalExecutionError("resolution inputs do not match the verified goal's intake/plan")

    # Validate the Python source snapshot before writing the durable preparation
    # intent. A stale/missing blob must not leave a `preparing` intent that blocks
    # a later corrected retry. Workflow creation repeats this preflight after
    # preparation, so the adapter still verifies the exact approved snapshot.
    if task_class_id == "python_project_static_review":
        from .python_project_review import preflight_python_project_review

        preflight_python_project_review(
            goal["intake_id"], goal["planning_preview_id"]
        )

    supervisor_store = supervisor or WorkflowSupervisor()
    store = _record_store(execution_store_root)
    records_dir = store / "records"
    # A stable per-resolution intent prevents repeat preparation from creating
    # multiple durable workflows. The workflow ID is filled in after creation.
    prepare_key = hashlib.sha256(
        (goal_id + resolution["resolution_id"] + resolution["registry_sha256"]).encode()
    ).hexdigest()[:32]
    intent_id = f"execution-intent-{prepare_key}"
    intent_path = records_dir / f"{intent_id}.json"
    if intent_path.exists():
        try:
            if _is_link(intent_path) or _has_link_component(intent_path.parent):
                raise GoalExecutionError("existing execution intent path is linked")
            existing_intent = json.loads(intent_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise GoalExecutionError(f"existing execution intent cannot be read: {type(exc).__name__}") from exc
        if (
            not isinstance(existing_intent, dict)
            or existing_intent.get("integrity_sha256") != _digest(existing_intent)
            or existing_intent.get("goal_id") != goal_id
            or existing_intent.get("resolution_id") != resolution["resolution_id"]
            or existing_intent.get("registry_sha256") != resolution["registry_sha256"]
        ):
            raise GoalExecutionError("execution intent does not match this goal/resolution")
        if existing_intent.get("state") == "prepared":
            execution_id = existing_intent.get("execution_id")
            loaded = load_goal_execution(
                execution_id,
                goal_store_root=goal_store_root,
                intake_store_root=intake_store_root,
                plan_store_root=plan_store_root,
                resolution_store_root=resolution_store_root,
                execution_store_root=execution_store_root,
                supervisor=supervisor_store,
                include_approval_code=True,
            )
            if (
                existing_intent.get("workflow_id") != loaded.get("workflow_id")
                or existing_intent.get("approval_code_sha256")
                != loaded.get("workflow_approval_code_sha256")
            ):
                raise GoalExecutionError("prepared execution intent differs from its immutable execution receipt")
            return loaded
        raise GoalExecutionError(
            "an interrupted workflow-preparation intent exists without a finalized receipt; inspect the workflow database before retrying"
        )

    # Write-ahead preparation intent. If the process stops after workflow
    # creation but before receipt finalization, the next attempt fails closed
    # instead of creating a duplicate workflow.
    intent = {
        "schema_version": 1,
        "state": "preparing",
        "goal_id": goal_id,
        "resolution_id": resolution["resolution_id"],
        "registry_sha256": resolution["registry_sha256"],
        "created_at": _utc_now(),
    }
    intent["integrity_sha256"] = _digest(intent)
    _write_record(intent_path, intent)

    inputs = resolution["provided_inputs"]
    kwargs: dict[str, Any] = {
        "intake_id": goal["intake_id"],
        "planning_preview_id": goal["planning_preview_id"],
        "supervisor": supervisor_store,
    }
    if task_class_id == "ctf_static_artifact_review":
        kwargs["challenge_id"] = inputs["challenge_id"]
    workflow = create_universal_workflow(str(task_class_id), **kwargs)
    if workflow.get("state") != "awaiting_approval" or workflow.get("execution_started") is not False:
        raise GoalExecutionError("local workflow was not created in an awaiting-approval state")
    workflow_snapshot = _verify_workflow_snapshot(
        workflow,
        task_class_id=str(task_class_id),
        supervisor=supervisor_store,
    )
    if workflow_snapshot.get("inputs") != inputs:
        raise GoalExecutionError("created workflow inputs differ from the current capability resolution")
    workflow_id = workflow["workflow_id"]
    execution_id = f"execution-{hashlib.sha256((resolution['resolution_id'] + workflow_id).encode()).hexdigest()[:32]}"
    approval_code = workflow.get("approval_code")
    if not isinstance(approval_code, str) or not approval_code:
        raise GoalExecutionError("workflow did not return its operator approval code")

    record: dict[str, Any] = {
        "schema_version": EXECUTION_SCHEMA_VERSION,
        "execution_id": execution_id,
        "created_at": _utc_now(),
        "goal_id": goal_id,
        "goal_integrity_sha256": goal["integrity_sha256"],
        "resolution_id": resolution["resolution_id"],
        "resolution_integrity_sha256": resolution["integrity_sha256"],
        "registry_sha256": resolution["registry_sha256"],
        "task_class_id": task_class_id,
        "adapter": adapter,
        "capabilities": capabilities,
        "workflow_id": workflow_id,
        "workflow_contract_sha256": workflow["contract_sha256"],
        "workflow_scope_sha256": workflow["scope_sha256"],
        "workflow_approval_code_sha256": hashlib.sha256(approval_code.encode("utf-8")).hexdigest(),
        "approval_required": True,
        "execution_policy": {
            "local_only": True,
            "read_only": True,
            "network_access": False,
            "target_mutation": False,
            "code_execution_of_supplied_artifacts": False,
            "archive_extraction_to_source_tree": False,
            "approval_state_at_prepare": "not_approved",
        },
    }
    record["integrity_sha256"] = _digest(record)
    execution_path = _record_path(store / "records", execution_id)
    _write_record(execution_path, record)
    intent.update(
        {
            "state": "prepared",
            "execution_id": execution_id,
            "workflow_id": workflow_id,
            "approval_code_sha256": record["workflow_approval_code_sha256"],
        }
    )
    intent["integrity_sha256"] = _digest(intent)
    _write_record(intent_path, intent, overwrite=True)
    _validate_execution_record(record, resolution=resolution)
    return {
        **record,
        "record_path": str(execution_path),
        "workflow_state": workflow["state"],
        "workflow_approval_code": approval_code,
        "next_step": "Run the workflow only after reviewing its scope and entering the separate local-read-only confirmation.",
        "execution_started": False,
        "network_access": False,
    }


def load_goal_execution(
    execution_id: str,
    *,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
    resolution_store_root: str | Path | None = None,
    execution_store_root: str | Path | None = None,
    supervisor: WorkflowSupervisor | None = None,
    include_approval_code: bool = False,
) -> dict[str, Any]:
    """Reload an execution binding and cross-check its goal, resolution and workflow."""
    from .goal_interface import load_goal

    store = _record_store(execution_store_root)
    path = _record_path(store / "records", execution_id)
    try:
        if _is_link(path) or _has_link_component(path.parent):
            raise GoalExecutionError("execution record path is linked")
        path.resolve(strict=True).relative_to((store / "records").resolve(strict=True))
        if path.stat().st_size > MAX_EXECUTION_RECORD_BYTES:
            raise GoalExecutionError("execution record exceeds the supported size limit")
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise GoalExecutionError(f"cannot load execution record: {type(exc).__name__}") from exc

    resolution = load_resolution(
        record.get("resolution_id", ""),
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
        resolution_store_root=resolution_store_root,
    )
    _validate_execution_record(record, resolution=resolution)
    goal = load_goal(
        record["goal_id"],
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
    )
    if goal.get("integrity_sha256") != record.get("goal_integrity_sha256"):
        raise GoalExecutionError("execution goal snapshot is no longer current")

    store_handle = supervisor or WorkflowSupervisor()
    try:
        workflow = store_handle.get_workflow(record["workflow_id"])
        contract = store_handle.task_contract(record["workflow_id"])
    except WorkflowError as exc:
        raise GoalExecutionError(
            f"persisted workflow failed supervisor integrity validation: {exc}"
        ) from exc
    _verify_workflow_snapshot(
        workflow,
        task_class_id=record["task_class_id"],
        supervisor=store_handle,
        expected_contract_sha256=record["workflow_contract_sha256"],
        expected_scope_sha256=record["workflow_scope_sha256"],
    )
    if contract.get("inputs") != resolution.get("provided_inputs"):
        raise GoalExecutionError("persisted workflow inputs no longer match the current resolution")
    approval_code = workflow.get("approval_code")
    if (
        not isinstance(approval_code, str)
        or hashlib.sha256(approval_code.encode("utf-8")).hexdigest()
        != record.get("workflow_approval_code_sha256")
    ):
        raise GoalExecutionError("persisted workflow approval code no longer matches its execution receipt")
    result = {
        **record,
        "record_path": str(path),
        "workflow_state": workflow["state"],
        "workflow_steps": workflow["steps"],
        "workflow_event_chain_valid": workflow["event_chain_valid"],
        "execution_started": any(
            item.get("state") in {"running", "succeeded", "failed", "interrupted_unknown"}
            for item in workflow["steps"]
        ),
        "network_access": False,
        "approval_state": "approved" if workflow.get("current_approval_valid") is True else "not_approved",
        "completion_verification": (
            _verified_result(store_handle, record["workflow_id"])
            if workflow["state"] == "completed"
            else {"independently_verified": False, "objective_truth_status": "not_established"}
        ),
    }
    if include_approval_code:
        result["workflow_approval_code"] = workflow["approval_code"]
    return result


def run_goal_execution(
    execution_id: str,
    *,
    workflow_approval_code: str,
    confirm_local_read_only: bool,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
    resolution_store_root: str | Path | None = None,
    execution_store_root: str | Path | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Run one explicitly approved, local-only read-only workflow and verify receipts."""
    from .adapter_dispatch import run_universal_workflow

    if confirm_local_read_only is not True:
        raise GoalExecutionError("explicit --confirm-local-read-only is required before any local analysis starts")
    if not isinstance(workflow_approval_code, str) or not workflow_approval_code.strip():
        raise GoalExecutionError("a workflow-specific approval code is required")

    supervisor_store = supervisor or WorkflowSupervisor()
    record = load_goal_execution(
        execution_id,
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
        resolution_store_root=resolution_store_root,
        execution_store_root=execution_store_root,
        supervisor=supervisor_store,
    )
    supplied_digest = hashlib.sha256(workflow_approval_code.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(supplied_digest, record["workflow_approval_code_sha256"]):
        raise GoalExecutionError("workflow approval code does not match this execution")
    current = supervisor_store.get_workflow(record["workflow_id"])
    if current["state"] == "completed":
        verification = _verified_result(supervisor_store, record["workflow_id"])
        return {
            "execution_id": execution_id,
            "status": (
                "already_completed_independently_verified"
                if verification.get("independently_verified") is True
                else "completed_unverified"
            ),
            "workflow": current,
            "network_access": False,
            "completion_verification": verification,
        }
    if current["state"] not in {"awaiting_approval", "ready", "running"}:
        raise GoalExecutionError(
            f"workflow state {current['state']!r} cannot be executed or automatically recovered"
        )
    now = datetime.now(UTC)
    delayed = [
        item["not_before_at"]
        for item in current["steps"]
        if item.get("state") == "pending" and item.get("not_before_at")
    ]
    if delayed:
        retry_at = min(datetime.fromisoformat(value) for value in delayed)
        if now < retry_at:
            return {
                "execution_id": execution_id,
                "status": "retry_backoff",
                "workflow": current,
                "retry_at": retry_at.isoformat(),
                "completion_verification": {"independently_verified": False},
                "network_access": False,
                "message": "The supervisor has scheduled a bounded retry delay. No step was claimed; run this command again after retry_at.",
            }

    # Recheck every workflow step's declared effect immediately before dispatch.
    _verify_workflow_snapshot(
        current,
        task_class_id=record["task_class_id"],
        supervisor=supervisor_store,
        expected_contract_sha256=record["workflow_contract_sha256"],
        expected_scope_sha256=record["workflow_scope_sha256"],
    )
    for step in current["steps"]:
        if step.get("effect") != "read_only" or step.get("idempotent") is not True:
            raise GoalExecutionError("a workflow step is no longer classified as idempotent read-only")

    # This dispatcher has a hard task-class allowlist enforced above and inside
    # the registered adapter. No shell or network-capable adapter is reachable.
    result = run_universal_workflow(
        record["workflow_id"],
        workflow_approval_code=workflow_approval_code,
        supervisor=supervisor_store,
    )
    final = supervisor_store.get_workflow(record["workflow_id"])
    verification = _verified_result(supervisor_store, record["workflow_id"])
    if final["state"] != "completed" or not verification.get("independently_verified"):
        return {
            "execution_id": execution_id,
            "status": (
                "completed_unverified"
                if final["state"] == "completed"
                else final["state"]
            ),
            "workflow": final,
            "workflow_result": result,
            "completion_verification": verification,
            "network_access": False,
        }
    return {
        "execution_id": execution_id,
        "status": "completed_independently_verified",
        "workflow": final,
        "workflow_result": result,
        "completion_verification": verification,
        "network_access": False,
        "source_mutation": False,
        "code_execution_of_supplied_artifacts": False,
    }


def cancel_goal_execution(
    execution_id: str,
    *,
    reason: str,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
    resolution_store_root: str | Path | None = None,
    execution_store_root: str | Path | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Persist a cancellation request without pretending to terminate a worker."""
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 240:
        raise GoalExecutionError("cancellation reason must contain 1-240 characters")
    store = supervisor or WorkflowSupervisor()
    record = load_goal_execution(
        execution_id,
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
        resolution_store_root=resolution_store_root,
        execution_store_root=execution_store_root,
        supervisor=store,
    )
    _local_profile(record["task_class_id"])
    workflow = store.get_workflow(record["workflow_id"])
    if workflow["state"] in {"completed", "failed", "cancelled", "deadline_exceeded"}:
        return {
            "execution_id": execution_id,
            "workflow_id": record["workflow_id"],
            "workflow_state": workflow["state"],
            "cancelled_steps": [item["step_id"] for item in workflow["steps"] if item["state"] == "cancelled"],
            "still_running_steps": [item["step_id"] for item in workflow["steps"] if item["state"] == "running"],
            "worker_terminated_by_request": False,
            "previous_worker_must_stop_before_recovery": False,
            "message": "Workflow is already terminal; no cancellation mutation was made.",
            "network_access": False,
        }
    existing_events = store.events(record["workflow_id"])
    if any(
        event.get("event_type") in {"cancellation_requested", "workflow_cancelled"}
        for event in existing_events
    ):
        pass
    else:
        workflow = store.request_cancel(record["workflow_id"], reason=reason)
    active = [item["step_id"] for item in workflow["steps"] if item["state"] == "running"]
    return {
        "execution_id": execution_id,
        "workflow_id": record["workflow_id"],
        "workflow_state": workflow["state"],
        "cancelled_steps": [item["step_id"] for item in workflow["steps"] if item["state"] == "cancelled"],
        "still_running_steps": active,
        "worker_terminated_by_request": False,
        "previous_worker_must_stop_before_recovery": bool(active),
        "message": (
            "Cancellation is complete; no workflow step is running."
            if workflow["state"] == "cancelled"
            else "Cancellation was persisted. MYTHIC does not forcibly terminate the worker; confirm it has stopped before using goal recover."
        ),
        "network_access": False,
    }


def _handoff_is_present(
    store: WorkflowSupervisor,
    workflow_id: str,
    *,
    step_id: str,
    source: str,
    destination: str,
    artifact_sha256: str,
) -> bool:
    matches = [
        item
        for item in store.component_handoffs(workflow_id)
        if item.get("step_id") == step_id
        and item.get("source_component") == source
        and item.get("destination_component") == destination
    ]
    if len(matches) > 1:
        raise GoalExecutionError(f"workflow step {step_id!r} has duplicate component handoffs")
    if not matches:
        return False
    if matches[0].get("artifact_sha256") != artifact_sha256:
        raise GoalExecutionError(f"workflow step {step_id!r} handoff digest conflicts with its receipt")
    return True


def _restore_completed_step_handoffs(
    store: WorkflowSupervisor,
    workflow_id: str,
    task_class_id: str,
) -> list[str]:
    """Recreate a missing typed handoff only from a completed, verified step receipt."""
    if task_class_id not in LOCAL_READ_ONLY_TASKS:
        raise GoalExecutionError("handoff repair is not enabled for this task class")
    if task_class_id == "ctf_static_artifact_review":
        adapter_component = "ctf_static_artifact_adapter"
        analysis_kind = "static_analysis_report"
        preflight_component = "ctf_static_artifact_adapter"
        expected_adapter_version = 2
    elif task_class_id == "ctf_router_web_firmware_analysis":
        adapter_component = "router_web_firmware_adapter"
        analysis_kind = "execution_report"
        preflight_component = "router_web_firmware_adapter"
        expected_adapter_version = 1
    else:
        adapter_component = "python_source_review_adapter"
        analysis_kind = "static_analysis_report"
        preflight_component = "python_source_review_adapter"
        expected_adapter_version = 1

    workflow = store.get_workflow(workflow_id)
    states = {item["step_id"]: item for item in workflow["steps"]}
    restored: list[str] = []
    routes = (
        (
            "preflight",
            "intake",
            preflight_component,
            "preflight_manifest",
            "source_provenance_preserved",
            lambda receipt: receipt.get("adapter_id") in {
                "ctf_static_artifact_preflight",
                "ctf_router_web_firmware_preflight",
                "python_project_static_review_preflight",
            } and receipt.get("adapter_version") == expected_adapter_version,
            lambda receipt: receipt.get("output_sha256"),
        ),
        (
            "analyze",
            adapter_component,
            "completion_verifier",
            analysis_kind,
            "adapter_report_unverified",
            lambda receipt: receipt.get("adapter_id") in {
                "ctf_static_artifact_analysis",
                "ctf_router_web_firmware_analysis",
                "python_project_static_review_analysis",
            } and receipt.get("adapter_version") == expected_adapter_version,
            lambda receipt: receipt.get("report_sha256", receipt.get("output_sha256")),
        ),
        (
            "verify",
            "completion_verifier",
            "evidence_ledger",
            "verified_completion_report",
            "independently_verified",
            lambda receipt: receipt.get("adapter_id") in {
                "ctf_static_artifact_verification",
                "ctf_router_web_firmware_verification",
                "python_project_static_review_verification",
            } and receipt.get("adapter_version") == expected_adapter_version
            and bool(receipt.get("source_artifact_sha256")),
            lambda receipt: receipt.get("source_artifact_sha256"),
        ),
    )
    for step_id, source, destination, kind, trust, valid, digest_of in routes:
        if states[step_id]["state"] != "succeeded":
            continue
        receipt = store.step_receipt(workflow_id, step_id)
        if not isinstance(receipt, dict) or not valid(receipt):
            raise GoalExecutionError(f"completed step {step_id!r} has no valid local adapter receipt")
        artifact_sha256 = digest_of(receipt)
        if not isinstance(artifact_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
            raise GoalExecutionError(f"completed step {step_id!r} receipt has no valid artifact digest")
        if _handoff_is_present(
            store,
            workflow_id,
            step_id=step_id,
            source=source,
            destination=destination,
            artifact_sha256=artifact_sha256,
        ):
            continue
        store.record_component_handoff(
            workflow_id,
            source,
            destination,
            artifact_sha256=artifact_sha256,
            artifact_kind=kind,
            trust_state=trust,
            step_id=step_id,
        )
        restored.append(step_id)
    return restored


def _recover_static_analysis_receipt(
    store: WorkflowSupervisor,
    workflow: dict[str, Any],
    *,
    note: str,
) -> bool:
    """Promote an interrupted static analyzer only if its immutable report independently reproduces."""
    from .ctf_static_artifact_workflow import (
        _analysis_directory,
        _sha,
        verify_ctf_static_artifact_report,
    )

    contract = store.task_contract(workflow["workflow_id"])
    inputs = contract["inputs"]
    report_path = _analysis_directory(workflow["workflow_id"]) / "analysis.json"
    if not report_path.exists():
        return False
    if _has_link_component(report_path) or not report_path.is_file() or report_path.stat().st_size > 8 * 1024 * 1024:
        raise GoalExecutionError("interrupted static-analysis report is linked, non-regular or too large")
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise GoalExecutionError("interrupted static-analysis report cannot be parsed; refusing replay") from exc
    if (
        not isinstance(report, dict)
        or report.get("intake_id") != inputs.get("intake_id")
        or report.get("planning_preview_id") != inputs.get("planning_preview_id")
        or report.get("challenge_id") != inputs.get("challenge_id")
    ):
        raise GoalExecutionError("interrupted static-analysis report is not bound to this workflow; refusing replay")
    try:
        verified = verify_ctf_static_artifact_report(
            inputs["intake_id"],
            inputs["planning_preview_id"],
            inputs["challenge_id"],
            report_path,
        )
    except Exception as exc:
        raise GoalExecutionError("interrupted static report failed independent reproduction; refusing replay") from exc
    if verified.get("status") != "independently_verified" or verified.get("network_access") is not False:
        raise GoalExecutionError("interrupted static report verifier returned an unexpected result")
    output_sha256 = _sha(report)
    receipt = {
        "schema_version": 1,
        "adapter_id": "ctf_static_artifact_analysis",
        "adapter_version": 2,
        "output_sha256": output_sha256,
        "output_ref": f"sha256:{output_sha256}",
    }
    store.resolve_interrupted(
        workflow["workflow_id"],
        "analyze",
        outcome="succeeded",
        operator_confirmed=True,
        note=note,
        evidence_sha256=output_sha256,
        receipt=receipt,
    )
    return True


def _recover_router_web_analysis_receipt(
    store: WorkflowSupervisor,
    workflow: dict[str, Any],
    *,
    note: str,
) -> bool:
    """Rebind exactly one independently verified orphan Router Web report, never guess among several."""
    from .ctf_router_web_firmware import (
        CHALLENGE_ID,
        _analysis_root,
        _has_link_component,
        verify_router_web_firmware_analysis,
    )

    contract = store.task_contract(workflow["workflow_id"])
    inputs = contract["inputs"]
    root = _analysis_root()
    if not root.exists():
        return False
    if _has_link_component(root) or not root.is_dir():
        raise GoalExecutionError("Router Web analysis root is not a safe local directory")
    children = sorted(root.iterdir(), key=lambda item: item.name)
    if len(children) > 1024:
        raise GoalExecutionError("Router Web recovery scan exceeded its bounded report-count limit")
    matching: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for run_dir in children:
        if not re.fullmatch(r"rweb-[0-9a-f]{32}", run_dir.name):
            continue
        report_path = run_dir / "report.json"
        if _has_link_component(run_dir) or _has_link_component(report_path):
            raise GoalExecutionError("Router Web recovery candidate contains a symlink or junction")
        if not report_path.is_file():
            continue
        if report_path.stat().st_size > 8 * 1024 * 1024:
            raise GoalExecutionError("Router Web recovery candidate exceeds its size limit")
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if (
            not isinstance(report, dict)
            or report.get("run_id") != run_dir.name
            or report.get("challenge_id") != CHALLENGE_ID
            or report.get("intake_id") != inputs.get("intake_id")
            or report.get("planning_preview_id") != inputs.get("planning_preview_id")
        ):
            continue
        policy = report.get("policy", {})
        try:
            verification = verify_router_web_firmware_analysis(run_dir.name)
        except Exception as exc:
            raise GoalExecutionError(
                "a Router Web recovery candidate matches this workflow's source IDs but failed independent verification; refusing replay"
            ) from exc
        if (
            verification.get("status") != "verified_static_analysis"
            or verification.get("network_access") is not False
            or verification.get("source_artifacts_valid") is not True
            or verification.get("event_chain_valid") is not True
            or policy.get("network_access") is not False
            or policy.get("source_mutation") is not False
            or policy.get("code_execution") is not False
        ):
            raise GoalExecutionError("Router Web recovery candidate did not pass its independent verifier")
        matching.append((run_dir.name, report, verification))
    if len(matching) > 1:
        raise GoalExecutionError("multiple Router Web reports match this interrupted workflow; refusing to guess")
    if not matching:
        return False
    run_id, _report, verification = matching[0]
    output_sha256 = verification["report_sha256"]
    receipt = {
        "schema_version": 1,
        "adapter_id": "ctf_router_web_firmware_analysis",
        "adapter_version": 1,
        "output_sha256": output_sha256,
        "output_ref": f"sha256:{output_sha256}",
        "run_id": run_id,
    }
    store.resolve_interrupted(
        workflow["workflow_id"],
        "analyze",
        outcome="succeeded",
        operator_confirmed=True,
        note=note,
        evidence_sha256=output_sha256,
        receipt=receipt,
    )
    return True


def _recover_python_project_analysis_receipt(
    store: WorkflowSupervisor,
    workflow: dict[str, Any],
    *,
    note: str,
) -> bool:
    """Rebind an orphan Python source-review report only after full reproduction."""
    from .python_project_review import (
        MAX_REPORT_BYTES,
        _has_link_component,
        python_project_report_path,
        verify_python_project_review,
    )

    workflow_id = workflow["workflow_id"]
    contract = store.task_contract(workflow_id)
    inputs = contract["inputs"]
    report_path = python_project_report_path(workflow_id)
    if not report_path.exists():
        return False
    if (
        _has_link_component(report_path)
        or not report_path.is_file()
        or report_path.stat().st_size > MAX_REPORT_BYTES
    ):
        raise GoalExecutionError(
            "interrupted Python project report is linked, non-regular or too large"
        )
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise GoalExecutionError(
            "interrupted Python project report cannot be parsed; refusing replay"
        ) from exc
    if (
        not isinstance(report, dict)
        or report.get("workflow_id") != workflow_id
        or report.get("task_class_id") != "python_project_static_review"
        or report.get("intake_id") != inputs.get("intake_id")
        or report.get("planning_preview_id") != inputs.get("planning_preview_id")
    ):
        raise GoalExecutionError(
            "interrupted Python project report is not bound to this workflow; refusing replay"
        )
    try:
        verification = verify_python_project_review(workflow_id)
    except Exception as exc:
        raise GoalExecutionError(
            "interrupted Python project report failed independent reproduction; refusing replay"
        ) from exc
    if (
        verification.get("status") != "independently_verified_python_source_review"
        or verification.get("source_artifacts_valid") is not True
        or verification.get("independent_reproduction_valid") is not True
        or verification.get("network_access") is not False
        or verification.get("source_mutation") is not False
        or verification.get("project_code_executed") is not False
    ):
        raise GoalExecutionError(
            "interrupted Python project report verifier returned an unexpected result"
        )
    output_sha256 = verification.get("report_sha256")
    if not isinstance(output_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", output_sha256):
        raise GoalExecutionError("interrupted Python project report digest is invalid")
    receipt = {
        "schema_version": 1,
        "adapter_id": "python_project_static_review_analysis",
        "adapter_version": 1,
        "output_sha256": output_sha256,
        "output_ref": f"sha256:{output_sha256}",
    }
    store.resolve_interrupted(
        workflow_id,
        "analyze",
        outcome="succeeded",
        operator_confirmed=True,
        note=note,
        evidence_sha256=output_sha256,
        receipt=receipt,
    )
    return True


def recover_goal_execution(
    execution_id: str,
    *,
    note: str,
    confirm_previous_process_stopped: bool,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
    resolution_store_root: str | Path | None = None,
    execution_store_root: str | Path | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Recover one confirmed-stopped local worker without replaying uncertain outputs."""
    if confirm_previous_process_stopped is not True:
        raise GoalExecutionError("explicit --confirm-previous-process-stopped is required")
    if not isinstance(note, str) or not note.strip() or len(note) > 240:
        raise GoalExecutionError("recovery note must contain 1-240 characters")
    store = supervisor or WorkflowSupervisor()
    record = load_goal_execution(
        execution_id,
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
        resolution_store_root=resolution_store_root,
        execution_store_root=execution_store_root,
        supervisor=store,
    )
    _local_profile(record["task_class_id"])
    workflow_id = record["workflow_id"]
    workflow = store.get_workflow(workflow_id)
    if workflow["state"] in {"awaiting_approval", "completed", "failed", "cancelled", "deadline_exceeded"}:
        raise GoalExecutionError(f"workflow state {workflow['state']!r} does not require recoverable running work")
    if workflow["state"] not in {"running", "cancellation_requested", "needs_reconciliation", "ready"}:
        raise GoalExecutionError(f"workflow state {workflow['state']!r} is not recoverable through Stage 7D")
    _verify_workflow_snapshot(
        workflow,
        task_class_id=record["task_class_id"],
        supervisor=store,
        expected_contract_sha256=record["workflow_contract_sha256"],
        expected_scope_sha256=record["workflow_scope_sha256"],
    )
    events = store.events(workflow_id)
    cancellation_requested = any(
        event.get("event_type") in {"cancellation_requested", "workflow_cancelled"}
        for event in events
    )
    deadline_exceeded = any(
        event.get("event_type") == "workflow_deadline_reached"
        for event in events
    )
    try:
        deadline_at = datetime.fromisoformat(workflow["deadline_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise GoalExecutionError("workflow deadline timestamp is malformed") from exc
    deadline_exceeded = deadline_exceeded or datetime.now(UTC) >= deadline_at
    if deadline_exceeded and not cancellation_requested:
        workflow = store.request_cancel(
            workflow_id,
            reason="workflow deadline reached before recovery; no further analysis will be retried",
        )
        cancellation_requested = True
    active_steps = [item for item in workflow["steps"] if item.get("state") == "running"]
    if active_steps:
        workflow = store.recover_interrupted(
            workflow_id,
            confirm_process_stopped=True,
        )
    elif workflow["state"] in {"running", "cancellation_requested"}:
        raise GoalExecutionError("workflow reports active execution but has no running step; refusing to alter inconsistent state")

    interrupted = [item for item in workflow["steps"] if item.get("state") == "interrupted_unknown"]
    reconciled: list[dict[str, str]] = []
    retried: list[str] = []
    if cancellation_requested or deadline_exceeded:
        for step in interrupted:
            workflow = store.resolve_interrupted(
                workflow_id,
                step["step_id"],
                outcome="cancelled",
                operator_confirmed=True,
                note=note,
            )
            reconciled.append({"step_id": step["step_id"], "outcome": "cancelled"})
    else:
        for step in interrupted:
            step_id = step["step_id"]
            reconciled_as_success = False
            if step_id == "analyze" and record["task_class_id"] == "ctf_static_artifact_review":
                reconciled_as_success = _recover_static_analysis_receipt(
                    store, workflow, note=note
                )
            elif step_id == "analyze" and record["task_class_id"] == "ctf_router_web_firmware_analysis":
                reconciled_as_success = _recover_router_web_analysis_receipt(
                    store, workflow, note=note
                )
            elif step_id == "analyze" and record["task_class_id"] == "python_project_static_review":
                reconciled_as_success = _recover_python_project_analysis_receipt(
                    store, workflow, note=note
                )
            if reconciled_as_success:
                reconciled.append({"step_id": step_id, "outcome": "succeeded_from_independently_verified_preserved_report"})
                workflow = store.get_workflow(workflow_id)
                continue
            workflow = store.resolve_interrupted(
                workflow_id,
                step_id,
                outcome="retry",
                operator_confirmed=True,
                note=note,
            )
            retried.append(step_id)

    restored_handoffs = _restore_completed_step_handoffs(
        store,
        workflow_id,
        record["task_class_id"],
    )
    workflow = store.get_workflow(workflow_id)
    pending_steps = [
        {"step_id": item["step_id"], "not_before_at": item.get("not_before_at")}
        for item in workflow["steps"]
        if item["state"] == "pending"
    ]
    return {
        "execution_id": execution_id,
        "workflow_id": workflow_id,
        "workflow_state": workflow["state"],
        "reconciled_steps": reconciled,
        "retry_authorized_steps": retried,
        "restored_component_handoffs": restored_handoffs,
        "pending_steps": pending_steps,
        "previous_process_stopped_operator_confirmed": True,
        "adapter_invoked_during_recovery": False,
        "automatic_replay": False,
        "network_access": False,
        "next_action": (
            "Review the reconciled workflow. Run `goal run` separately with its original approval code and local-read-only confirmation when all retry backoff deadlines have passed."
            if workflow["state"] == "ready"
            else "The workflow is cancelled or needs further manual reconciliation; it was not resumed automatically."
        ),
    }


def _verified_result(store: WorkflowSupervisor, workflow_id: str) -> dict[str, Any]:
    workflow = store.get_workflow(workflow_id)
    from .adapter_dispatch import ADAPTER_BINDINGS
    from .completion_assessment import assess_local_workflow_completion

    binding = ADAPTER_BINDINGS.get(workflow.get("task_class"))
    receipts = {
        step_id: store.step_receipt(workflow_id, step_id)
        for step_id in LOCAL_READ_ONLY_STEP_IDS
    }
    return assess_local_workflow_completion(
        workflow,
        step_receipts=receipts,
        handoffs=store.component_handoffs(workflow_id),
        binding=binding,
    )
