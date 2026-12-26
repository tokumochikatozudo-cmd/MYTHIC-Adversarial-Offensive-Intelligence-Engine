"""Durable local-only Python project review workflow."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from typing import Any

from .python_project_review import (
    analyze_python_project_review,
    load_python_project_review_summary,
    preflight_python_project_review,
    verify_python_project_review,
)
from .task_registry import create_task_envelope
from .workflow_supervisor import WorkflowError, WorkflowSupervisor

PYTHON_PROJECT_STEPS = [
    {
        "step_id": "preflight",
        "capability": "python_project_static_review_preflight",
        "depends_on": [],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
    {
        "step_id": "analyze",
        "capability": "python_project_static_review_analysis",
        "depends_on": ["preflight"],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
    {
        "step_id": "verify",
        "capability": "python_project_static_review_verification",
        "depends_on": ["analyze"],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
]


class PythonProjectReviewWorkflowError(RuntimeError):
    """The Python project review workflow cannot safely advance."""


def _sha(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()


def _receipt(adapter_id: str, digest: str, **extra: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "adapter_id": adapter_id,
        "adapter_version": 1,
        "output_sha256": digest,
        "output_ref": f"sha256:{digest}",
        **extra,
    }


def create_python_project_review_workflow(
    intake_id: str,
    *,
    planning_preview_id: str,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Create an awaiting-approval workflow after local source preflight succeeds."""
    contract = create_task_envelope(
        "python_project_static_review",
        inputs={
            "intake_id": intake_id,
            "planning_preview_id": planning_preview_id,
        },
    )
    preflight_python_project_review(intake_id, planning_preview_id)
    store = supervisor or WorkflowSupervisor()
    workflow = store.create_workflow(
        contract, PYTHON_PROJECT_STEPS, deadline_seconds=1800
    )
    return {
        **workflow,
        "approval_required": True,
        "execution_started": False,
        "network_access": False,
        "source_mutation": False,
        "project_code_executed": False,
    }


def _heartbeat(
    store: WorkflowSupervisor, workflow_id: str, step_id: str, token: str
) -> tuple[threading.Event, threading.Thread]:
    stop = threading.Event()

    def beat() -> None:
        while not stop.wait(8):
            try:
                store.heartbeat(workflow_id, step_id, token)
            except WorkflowError:
                stop.set()

    thread = threading.Thread(
        target=beat,
        name=f"mythic-python-project-{step_id}",
        daemon=True,
    )
    thread.start()
    return stop, thread


def _run_local_step(
    store: WorkflowSupervisor,
    workflow_id: str,
    step_id: str,
    capability: str,
    operation,
    *,
    source_artifact_sha256: str | None = None,
) -> dict[str, Any]:
    claim = store.claim_step(workflow_id, step_id)
    stop, thread = _heartbeat(store, workflow_id, step_id, claim["lease_token"])
    try:
        output = operation()
        if not isinstance(output, dict):
            raise PythonProjectReviewWorkflowError(
                "Python project review adapter returned a non-object result"
            )
        if capability == "python_project_static_review_analysis":
            digest = output.get("report_sha256")
            if not isinstance(digest, str) or len(digest) != 64:
                raise PythonProjectReviewWorkflowError(
                    "Python project analysis result lacks its immutable report digest"
                )
            receipt = _receipt(capability, digest)
        elif source_artifact_sha256 is not None:
            digest = _sha(output)
            receipt = _receipt(
                capability,
                digest,
                source_artifact_sha256=source_artifact_sha256,
            )
        else:
            digest = _sha(output)
            receipt = _receipt(capability, digest)

        store.complete_step(
            workflow_id,
            step_id,
            claim["lease_token"],
            output_sha256=digest,
            receipt=receipt,
        )
        return {"output": output, "digest": digest}
    except Exception:
        current = store.get_workflow(workflow_id)
        active = next(
            item for item in current["steps"] if item["step_id"] == step_id
        )
        if active["state"] == "running":
            store.fail_step(
                workflow_id,
                step_id,
                claim["lease_token"],
                error_code=f"{step_id}_failed",
                retryable=True,
            )
        raise
    finally:
        stop.set()
        thread.join(timeout=1)


def run_python_project_review_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Run the local-only preflight, AST analysis and independent reproduction DAG."""
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    if workflow.get("task_class") != "python_project_static_review":
        raise PythonProjectReviewWorkflowError(
            "workflow is not the registered Python project defensive-review task"
        )
    if not isinstance(workflow_approval_code, str) or not hmac.compare_digest(
        workflow_approval_code, workflow["approval_code"]
    ):
        raise PythonProjectReviewWorkflowError(
            "workflow approval code does not match this persisted workflow"
        )
    if [item["step_id"] for item in workflow["steps"]] != [
        "preflight",
        "analyze",
        "verify",
    ]:
        raise PythonProjectReviewWorkflowError(
            "persisted Python project workflow DAG differs from its registered graph"
        )
    if workflow["state"] == "awaiting_approval":
        store.approve_workflow(
            workflow_id,
            workflow_approval_code,
            confirm_authorized_lab=False,
        )
    elif workflow["state"] not in {"ready", "running"}:
        return {
            "workflow": workflow,
            "status": workflow["state"],
            "network_access": False,
            "source_mutation": False,
            "project_code_executed": False,
        }

    contract = store.task_contract(workflow_id)
    intake_id = contract["inputs"]["intake_id"]
    planning_preview_id = contract["inputs"]["planning_preview_id"]

    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}
    if states["preflight"]["state"] == "pending":
        output = _run_local_step(
            store,
            workflow_id,
            "preflight",
            "python_project_static_review_preflight",
            lambda: preflight_python_project_review(intake_id, planning_preview_id),
        )
        store.record_component_handoff(
            workflow_id,
            "intake",
            "python_source_review_adapter",
            artifact_sha256=output["digest"],
            artifact_kind="preflight_manifest",
            trust_state="source_provenance_preserved",
            step_id="preflight",
        )

    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}
    if states["analyze"]["state"] == "pending":
        output = _run_local_step(
            store,
            workflow_id,
            "analyze",
            "python_project_static_review_analysis",
            lambda: analyze_python_project_review(
                intake_id, planning_preview_id, workflow_id
            ),
        )
        store.record_component_handoff(
            workflow_id,
            "python_source_review_adapter",
            "completion_verifier",
            artifact_sha256=output["digest"],
            artifact_kind="static_analysis_report",
            trust_state="adapter_report_unverified",
            step_id="analyze",
        )

    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}
    if states["verify"]["state"] == "pending":
        analysis_receipt = store.step_receipt(workflow_id, "analyze")
        if not isinstance(analysis_receipt, dict):
            raise PythonProjectReviewWorkflowError(
                "Python project analysis step has no durable report receipt"
            )
        report_sha256 = analysis_receipt.get("output_sha256")
        verification = _run_local_step(
            store,
            workflow_id,
            "verify",
            "python_project_static_review_verification",
            lambda: verify_python_project_review(workflow_id),
            source_artifact_sha256=report_sha256,
        )
        verified = verification["output"]
        if (
            verified.get("status") != "independently_verified_python_source_review"
            or verified.get("report_sha256") != report_sha256
        ):
            raise PythonProjectReviewWorkflowError(
                "independent Python project report verifier returned an unexpected result"
            )
        store.record_component_handoff(
            workflow_id,
            "completion_verifier",
            "evidence_ledger",
            artifact_sha256=report_sha256,
            artifact_kind="verified_completion_report",
            trust_state="independently_verified",
            step_id="verify",
        )

    final = store.get_workflow(workflow_id)
    analysis_receipt = store.step_receipt(workflow_id, "analyze")
    from .python_project_review import python_project_report_path

    return {
        "workflow": final,
        "status": final["state"],
        "intake_id": intake_id,
        "planning_preview_id": planning_preview_id,
        "analysis_sha256": (
            analysis_receipt.get("output_sha256")
            if isinstance(analysis_receipt, dict)
            else None
        ),
        "analysis_path": str(python_project_report_path(workflow_id)),
        "component_handoffs": store.component_handoffs(workflow_id),
        "analysis_summary": load_python_project_review_summary(workflow_id),
        "network_access": False,
        "source_mutation": False,
        "project_code_executed": False,
        "project_code_imported": False,
    }
