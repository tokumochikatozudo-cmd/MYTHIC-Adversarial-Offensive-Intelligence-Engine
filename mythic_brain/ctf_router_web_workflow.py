"""WorkflowSupervisor lifecycle for read-only HTB Router Web firmware analysis."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from typing import Any

from .ctf_router_web_firmware import (
    CHALLENGE_ID,
    analyze_router_web_firmware,
    preflight_router_web_firmware,
    verify_router_web_firmware_analysis,
)
from .task_registry import create_task_envelope
from .workflow_supervisor import WorkflowError, WorkflowSupervisor

ROUTER_WEB_STEPS = [
    {
        "step_id": "preflight",
        "capability": "ctf_router_web_firmware_preflight",
        "depends_on": [],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
    {
        "step_id": "analyze",
        "capability": "ctf_router_web_firmware_analysis",
        "depends_on": ["preflight"],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
    {
        "step_id": "verify",
        "capability": "ctf_router_web_firmware_verification",
        "depends_on": ["analyze"],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
]


class RouterWebWorkflowError(RuntimeError):
    """The Router Web firmware workflow cannot safely advance."""


def _sha(value: Any) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _receipt(adapter_id: str, digest: str, **extra: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "adapter_id": adapter_id,
        "adapter_version": 1,
        "output_sha256": digest,
        "output_ref": f"sha256:{digest}",
        **extra,
    }


def create_router_web_firmware_workflow(
    intake_id: str,
    *,
    planning_preview_id: str,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Create a durable local-analysis workflow; no remote session is created."""
    contract = create_task_envelope(
        "ctf_router_web_firmware_analysis",
        inputs={
            "intake_id": intake_id,
            "planning_preview_id": planning_preview_id,
        },
    )
    preflight_router_web_firmware(intake_id, planning_preview_id)
    store = supervisor or WorkflowSupervisor()
    workflow = store.create_workflow(
        contract, ROUTER_WEB_STEPS, deadline_seconds=600
    )
    return {
        **workflow,
        "approval_required": True,
        "execution_started": False,
        "network_access": False,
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
        target=beat, name=f"mythic-router-web-{step_id}", daemon=True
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
            raise RouterWebWorkflowError("local adapter returned a non-object result")
        if source_artifact_sha256 is not None:
            digest = _sha(output)
            receipt = _receipt(
                capability,
                digest,
                source_artifact_sha256=source_artifact_sha256,
            )
        elif capability == "ctf_router_web_firmware_analysis":
            digest = output.get("report_sha256")
            if not isinstance(digest, str) or len(digest) != 64:
                raise RouterWebWorkflowError("analysis result lacks a report digest")
            run_id = output.get("run_id")
            if not isinstance(run_id, str):
                raise RouterWebWorkflowError("analysis result lacks its immutable run ID")
            receipt = _receipt(capability, digest, run_id=run_id)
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


def run_router_web_firmware_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    confirm_authorized_instance: bool,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Run the registered read-only firmware analysis and independent verifier."""
    if confirm_authorized_instance is not False:
        raise RouterWebWorkflowError(
            "firmware analysis is local-only and does not accept a remote-instance confirmation"
        )
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    if workflow.get("task_class") != "ctf_router_web_firmware_analysis":
        raise RouterWebWorkflowError("workflow is not the registered Router Web analysis task")
    if not isinstance(workflow_approval_code, str) or not hmac.compare_digest(
        workflow_approval_code, workflow["approval_code"]
    ):
        raise RouterWebWorkflowError("workflow approval code does not match this persisted workflow")
    if [item["step_id"] for item in workflow["steps"]] != [
        "preflight",
        "analyze",
        "verify",
    ]:
        raise RouterWebWorkflowError("persisted Router Web workflow DAG differs from its registered graph")
    if workflow["state"] == "awaiting_approval":
        store.approve_workflow(
            workflow_id, workflow_approval_code, confirm_authorized_lab=False
        )
    elif workflow["state"] not in {"ready", "running"}:
        return {"workflow": workflow, "status": workflow["state"]}

    contract = store.task_contract(workflow_id)
    intake_id = contract["inputs"]["intake_id"]
    preview_id = contract["inputs"]["planning_preview_id"]
    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}

    if states["preflight"]["state"] == "pending":
        result = _run_local_step(
            store,
            workflow_id,
            "preflight",
            "ctf_router_web_firmware_preflight",
            lambda: preflight_router_web_firmware(intake_id, preview_id),
        )
        store.record_component_handoff(
            workflow_id,
            "intake",
            "router_web_firmware_adapter",
            artifact_sha256=result["digest"],
            artifact_kind="preflight_manifest",
            trust_state="source_provenance_preserved",
            step_id="preflight",
        )

    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}
    if states["analyze"]["state"] == "pending":
        result = _run_local_step(
            store,
            workflow_id,
            "analyze",
            "ctf_router_web_firmware_analysis",
            lambda: analyze_router_web_firmware(
                intake_id, planning_preview_id=preview_id
            ),
        )
        store.record_component_handoff(
            workflow_id,
            "router_web_firmware_adapter",
            "completion_verifier",
            artifact_sha256=result["digest"],
            artifact_kind="execution_report",
            trust_state="adapter_report_unverified",
            step_id="analyze",
        )

    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}
    if states["verify"]["state"] == "pending":
        analyze_receipt = store.step_receipt(workflow_id, "analyze")
        if not isinstance(analyze_receipt, dict):
            raise RouterWebWorkflowError("analysis step has no durable output receipt")
        report_sha256 = analyze_receipt.get("output_sha256")
        run_id = analyze_receipt.get("run_id")
        if not isinstance(run_id, str):
            raise RouterWebWorkflowError("cannot resolve the persisted firmware analysis run ID")
        result = _run_local_step(
            store,
            workflow_id,
            "verify",
            "ctf_router_web_firmware_verification",
            lambda: verify_router_web_firmware_analysis(run_id),
            source_artifact_sha256=report_sha256,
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
    run_id = analysis_receipt.get("run_id") if isinstance(analysis_receipt, dict) else None
    report_sha256 = (
        analysis_receipt.get("output_sha256")
        if isinstance(analysis_receipt, dict)
        else None
    )
    return {
        "workflow": final,
        "status": final["state"],
        "challenge_id": CHALLENGE_ID,
        "network_access": False,
        "component_handoffs": store.component_handoffs(workflow_id),
        "analysis_run_id": run_id,
        "analysis_report_sha256": report_sha256,
        "remote_challenge_solved": False,
    }
