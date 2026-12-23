"""Unified WorkflowSupervisor lifecycle for the bounded Dynamic Paths adapter."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .ctf_dynamic_paths import (
    CHALLENGE_ID,
    _verified_inputs,
    run_dynamic_paths,
    verify_dynamic_paths_run,
)
from .ctf_instance import (
    CTFInstanceError,
    endpoint_from_contract,
    validate_ctf_endpoint,
)
from .execution_telemetry import TelemetryError, workflow_telemetry_summary
from .task_registry import create_task_envelope
from .workflow_supervisor import WorkflowError, WorkflowSupervisor

CTF_STEPS = [
    {
        "step_id": "preflight",
        "capability": "ctf_dynamic_paths_preflight",
        "depends_on": [],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
    {
        "step_id": "execute",
        "capability": "ctf_dynamic_paths_session",
        "depends_on": ["preflight"],
        "effect": "remote_mutation",
        "idempotent": False,
        "max_attempts": 1,
    },
    {
        "step_id": "verify",
        "capability": "ctf_dynamic_paths_verification",
        "depends_on": ["execute"],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
]


class CTFWorkflowRuntimeError(RuntimeError):
    """The unified CTF workflow could not safely advance."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _local_receipt(adapter_id: str, digest: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "adapter_id": adapter_id,
        "adapter_version": 1,
        "output_sha256": digest,
        "output_ref": f"sha256:{digest}",
    }


def create_ctf_execution_workflow(
    intake_id: str,
    *,
    planning_preview_id: str,
    host: str,
    port: int,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Create the immutable three-stage workflow; this does not connect to HTB."""
    try:
        host, port = validate_ctf_endpoint(host, port)
    except CTFInstanceError as exc:
        raise CTFWorkflowRuntimeError(str(exc)) from exc
    _intake, preview, statement, statement_sha = _verified_inputs(
        intake_id, planning_preview_id
    )
    contract = create_task_envelope(
        "ctf_dynamic_paths_execution",
        inputs={
            "challenge_id": CHALLENGE_ID,
            "intake_id": intake_id,
            "planning_preview_id": planning_preview_id,
            "host": host,
            "port": str(port),
        },
    )
    store = supervisor or WorkflowSupervisor()
    workflow = store.create_workflow(contract, CTF_STEPS, deadline_seconds=600)
    return {
        **workflow,
        "planning_preview_integrity_sha256": preview["integrity_sha256"],
        "challenge_statement_sha256": statement_sha,
        "challenge_statement_bytes": len(statement),
        "approval_required": True,
        "execution_started": False,
    }


def _heartbeat(store: WorkflowSupervisor, workflow_id: str, step_id: str, token: str):
    stop = threading.Event()

    def beat() -> None:
        while not stop.wait(8):
            try:
                store.heartbeat(workflow_id, step_id, token)
            except WorkflowError:
                stop.set()

    thread = threading.Thread(
        target=beat, name=f"mythic-{step_id}-heartbeat", daemon=True
    )
    thread.start()
    return stop, thread


def _execute_preflight(contract: dict[str, Any]) -> dict[str, Any]:
    inputs = contract["inputs"]
    _intake, preview, statement, statement_sha = _verified_inputs(
        inputs["intake_id"], inputs["planning_preview_id"]
    )
    try:
        endpoint = endpoint_from_contract(inputs)
    except CTFInstanceError as exc:
        raise CTFWorkflowRuntimeError("preflight endpoint is invalid") from exc
    if (
        inputs["challenge_id"] != CHALLENGE_ID
        or preview.get("execution_authorized") is not False
    ):
        raise CTFWorkflowRuntimeError(
            "preflight detected challenge, endpoint or authorization drift"
        )
    return {
        "challenge_id": CHALLENGE_ID,
        "intake_id": inputs["intake_id"],
        "planning_preview_id": inputs["planning_preview_id"],
        "planning_preview_integrity_sha256": preview["integrity_sha256"],
        "challenge_statement_sha256": statement_sha,
        "challenge_statement_bytes": len(statement),
        "endpoint": endpoint,
        "network_policy": {
            "connections": 1,
            "scanning": False,
            "endpoint_expansion": False,
            "automatic_retry": False,
        },
    }


def run_ctf_execution_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    confirm_authorized_instance: bool,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Advance the approved DAG; a remote session is always at-most-once."""
    if confirm_authorized_instance is not True:
        raise CTFWorkflowRuntimeError(
            "explicit confirmation of the exact spawned HTB instance is required"
        )
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    if workflow["task_class"] != "ctf_dynamic_paths_execution":
        raise CTFWorkflowRuntimeError(
            "workflow is not the registered Dynamic Paths task class"
        )
    if not isinstance(workflow_approval_code, str) or not hmac.compare_digest(
        workflow_approval_code, workflow["approval_code"]
    ):
        raise CTFWorkflowRuntimeError(
            "workflow approval code does not match this exact persisted DAG"
        )
    if workflow["steps"] and [item["step_id"] for item in workflow["steps"]] != [
        "preflight",
        "execute",
        "verify",
    ]:
        raise CTFWorkflowRuntimeError(
            "persisted CTF workflow graph differs from the registered graph"
        )
    if workflow["state"] == "awaiting_approval":
        store.approve_workflow(
            workflow_id, workflow_approval_code, confirm_authorized_lab=True
        )
    elif workflow["state"] not in {"ready", "running"}:
        return {"workflow": workflow, "status": workflow["state"]}

    contract = store.task_contract(workflow_id)
    step_states = {
        item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]
    }

    if step_states["preflight"]["state"] == "pending":
        claim = store.claim_step(workflow_id, "preflight")
        stop, thread = _heartbeat(store, workflow_id, "preflight", claim["lease_token"])
        try:
            output = _execute_preflight(contract)
            digest = _sha(output)
            store.complete_step(
                workflow_id,
                "preflight",
                claim["lease_token"],
                output_sha256=digest,
                receipt=_local_receipt("ctf_dynamic_paths_preflight", digest),
            )
            store.record_component_handoff(
                workflow_id,
                "intake",
                "dynamic_paths_adapter",
                artifact_sha256=digest,
                artifact_kind="preflight_manifest",
                trust_state="source_provenance_preserved",
                step_id="preflight",
            )
        except Exception:
            store.fail_step(
                workflow_id,
                "preflight",
                claim["lease_token"],
                error_code="preflight_failed",
                retryable=True,
            )
            raise
        finally:
            stop.set()
            thread.join(timeout=1)

    step_states = {
        item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]
    }
    if step_states["execute"]["state"] == "pending":
        claim = store.claim_step(workflow_id, "execute")
        stop, thread = _heartbeat(store, workflow_id, "execute", claim["lease_token"])

        def bind_run(details: dict[str, Any]) -> None:
            store.record_ctf_run_binding(
                workflow_id,
                "execute",
                claim["lease_token"],
                run_id=details["run_id"],
                plan_sha256=details["plan_sha256"],
                endpoint=details["endpoint"],
            )

        try:
            report = run_dynamic_paths(
                contract["inputs"]["intake_id"],
                planning_preview_id=contract["inputs"]["planning_preview_id"],
                confirm_authorized_instance=True,
                host=contract["inputs"]["host"],
                port=int(contract["inputs"]["port"]),
                on_run_created=bind_run,
                orchestration_workflow_id=workflow_id,
            )
            if report.get("status") != "completed_verified":
                store.fail_step(
                    workflow_id,
                    "execute",
                    claim["lease_token"],
                    error_code="remote_session_uncertain",
                    retryable=False,
                )
                current_workflow = store.get_workflow(workflow_id)
                return {
                    "workflow": current_workflow,
                    "status": current_workflow["state"],
                    "challenge_report": {
                        key: value for key, value in report.items() if key != "flag"
                    },
                    "flag": report.get("flag"),
                }
            run_id = report["run_id"]
            receipt = {
                "schema_version": 1,
                "adapter_id": "ctf_dynamic_paths_session",
                "adapter_version": 1,
                "workflow_id": workflow_id,
                "run_id": run_id,
                "challenge_id": CHALLENGE_ID,
                "endpoint": {
                    "host": contract["inputs"]["host"],
                    "port": int(contract["inputs"]["port"]),
                    "protocol": "TCP",
                },
                "status": report["status"],
                "report_sha256": report["report_sha256"],
                "output_sha256": report["report_sha256"],
            }
            store.complete_step(
                workflow_id,
                "execute",
                claim["lease_token"],
                output_sha256=report["report_sha256"],
                receipt=receipt,
            )
            store.record_component_handoff(
                workflow_id,
                "dynamic_paths_adapter",
                "completion_verifier",
                artifact_sha256=report["report_sha256"],
                artifact_kind="execution_report",
                trust_state="adapter_report_unverified",
                step_id="execute",
            )
        except Exception:
            current = store.get_workflow(workflow_id)
            active = next(
                item for item in current["steps"] if item["step_id"] == "execute"
            )
            if active["state"] == "running":
                store.fail_step(
                    workflow_id,
                    "execute",
                    claim["lease_token"],
                    error_code="remote_execution_uncertain",
                    retryable=False,
                )
            raise
        finally:
            stop.set()
            thread.join(timeout=1)
    else:
        report = None

    step_states = {
        item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]
    }
    if step_states["verify"]["state"] == "pending":
        binding = store.ctf_run_binding(workflow_id)
        if binding is None:
            raise CTFWorkflowRuntimeError(
                "completed CTF execution has no pre-network run binding"
            )
        claim = store.claim_step(workflow_id, "verify")
        stop, thread = _heartbeat(store, workflow_id, "verify", claim["lease_token"])
        try:
            verification = verify_dynamic_paths_run(binding["run_id"])
            if (
                verification.get("status") != "completed_verified"
                or verification.get("event_chain_valid") is not True
                or verification.get("artifacts_valid") is not True
            ):
                raise CTFWorkflowRuntimeError(
                    "independent CTF verification did not establish a completed verified result"
                )
            run_dir = Path(verification["run_directory"])
            result_report = json.loads(
                (run_dir / "report.json").read_text(encoding="utf-8")
            )
            expected_endpoint = binding["endpoint"]
            execution_receipt = store.step_receipt(workflow_id, "execute")
            if (
                not isinstance(execution_receipt, dict)
                or result_report.get("run_id") != binding["run_id"]
                or result_report.get("orchestration_workflow_id") != workflow_id
                or result_report.get("report_sha256")
                != execution_receipt.get("report_sha256")
                or result_report.get("endpoint")
                != {
                    "host": expected_endpoint["host"],
                    "port": expected_endpoint["port"],
                }
            ):
                raise CTFWorkflowRuntimeError(
                    "preserved Dynamic Paths report is not bound to this workflow, run, endpoint and execution receipt"
                )
            digest = result_report["report_sha256"]
            output = {
                "run_id": binding["run_id"],
                "report_sha256": digest,
                "verification": verification,
            }
            output_digest = _sha(output)
            store.complete_step(
                workflow_id,
                "verify",
                claim["lease_token"],
                output_sha256=output_digest,
                receipt={
                    **_local_receipt("ctf_dynamic_paths_verification", output_digest),
                    "source_artifact_sha256": digest,
                },
            )
            store.record_component_handoff(
                workflow_id,
                "completion_verifier",
                "evidence_ledger",
                artifact_sha256=digest,
                artifact_kind="verified_completion_report",
                trust_state="independently_verified",
                step_id="verify",
            )
        except Exception:
            store.fail_step(
                workflow_id,
                "verify",
                claim["lease_token"],
                error_code="independent_verification_failed",
                retryable=True,
            )
            raise
        finally:
            stop.set()
            thread.join(timeout=1)

    telemetry_summary = None
    telemetry_artifact_sha256 = None
    telemetry_status = "unavailable"
    try:
        telemetry_summary, telemetry_artifact_sha256 = workflow_telemetry_summary(
            workflow_id
        )
        telemetry_status = (
            "source_bound_summary_preserved"
            if telemetry_artifact_sha256
            else "no_workflow_bound_events"
        )
        if telemetry_artifact_sha256:
            store.record_component_handoff(
                workflow_id,
                "execution_telemetry",
                "evidence_ledger",
                artifact_sha256=telemetry_artifact_sha256,
                artifact_kind="telemetry_summary",
                trust_state="measurement_source_bound",
            )
    except (TelemetryError, OSError, sqlite3.Error) as exc:
        telemetry_status = f"unavailable:{type(exc).__name__}"
    final = store.get_workflow(workflow_id)
    result = {
        "workflow": final,
        "status": final["state"],
        "ctf_run_binding": store.ctf_run_binding(workflow_id),
        "component_handoffs": store.component_handoffs(workflow_id),
        "telemetry_status": telemetry_status,
    }
    if telemetry_summary is not None:
        result["telemetry_summary"] = telemetry_summary
    if telemetry_artifact_sha256:
        result["telemetry_artifact_sha256"] = telemetry_artifact_sha256
    if report is not None:
        result["challenge_report"] = {
            key: value for key, value in report.items() if key != "flag"
        }
        if report.get("flag"):
            result["flag"] = report["flag"]
    return result


def reconcile_ctf_execution(
    workflow_id: str,
    *,
    operator_confirmed: bool,
    note: str,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Resolve an uncertain CTF lease only after independently verifying its preserved run."""
    if operator_confirmed is not True:
        raise CTFWorkflowRuntimeError(
            "explicit operator confirmation is required for CTF reconciliation"
        )
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    if (
        workflow["task_class"] != "ctf_dynamic_paths_execution"
        or workflow["state"] != "needs_reconciliation"
    ):
        raise CTFWorkflowRuntimeError(
            "workflow is not an uncertain Dynamic Paths execution requiring reconciliation"
        )
    execute_step = next(
        item for item in workflow["steps"] if item["step_id"] == "execute"
    )
    if execute_step["state"] != "interrupted_unknown":
        raise CTFWorkflowRuntimeError(
            "remote execution step is not in interrupted-unknown state"
        )
    binding = store.ctf_run_binding(workflow_id)
    if binding is None:
        raise CTFWorkflowRuntimeError(
            "no durable pre-network CTF run identity exists; cannot infer remote outcome"
        )
    verification = verify_dynamic_paths_run(binding["run_id"])
    if (
        verification.get("status") != "completed_verified"
        or verification.get("event_chain_valid") is not True
        or verification.get("artifacts_valid") is not True
    ):
        raise CTFWorkflowRuntimeError(
            "preserved CTF run does not independently verify as completed; remote execution remains uncertain"
        )
    run_dir = Path(verification["run_directory"])
    plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
    report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    if (
        plan.get("plan_sha256") != binding["plan_sha256"]
        or plan.get("orchestration_workflow_id") != workflow_id
        or report.get("orchestration_workflow_id") != workflow_id
        or not isinstance(report.get("report_sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", report["report_sha256"])
    ):
        raise CTFWorkflowRuntimeError(
            "preserved CTF run does not match its workflow's pre-network run binding"
        )
    digest = report["report_sha256"]
    receipt = {
        "schema_version": 1,
        "adapter_id": "ctf_dynamic_paths_session",
        "adapter_version": 1,
        "workflow_id": workflow_id,
        "run_id": binding["run_id"],
        "challenge_id": CHALLENGE_ID,
        "endpoint": binding["endpoint"],
        "status": "completed_verified",
        "report_sha256": digest,
        "output_sha256": digest,
    }
    reconciled = store.resolve_interrupted(
        workflow_id,
        "execute",
        outcome="succeeded",
        operator_confirmed=True,
        note=note,
        evidence_sha256=digest,
        receipt=receipt,
    )
    return {
        "workflow": reconciled,
        "status": reconciled["state"],
        "run_id": binding["run_id"],
        "verification": verification,
    }
