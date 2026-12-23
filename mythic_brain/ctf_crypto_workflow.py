"""WorkflowSupervisor lifecycle for the bounded HTB crypto_blessed adapter."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .ctf_crypto_blessed import (
    CHALLENGE_ID,
    _intake_artifacts,
    run_crypto_blessed,
    verify_crypto_blessed_run,
)
from .ctf_instance import (
    CTFInstanceError,
    endpoint_from_contract,
    validate_ctf_endpoint,
)
from .execution_telemetry import TelemetryError, workflow_telemetry_summary
from .planning import PlanError, load_plan
from .task_registry import create_task_envelope
from .workflow_supervisor import WorkflowError, WorkflowSupervisor

CRYPTO_BLESSED_STEPS = [
    {
        "step_id": "preflight",
        "capability": "ctf_crypto_blessed_preflight",
        "depends_on": [],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
    {
        "step_id": "execute",
        "capability": "ctf_crypto_blessed_session",
        "depends_on": ["preflight"],
        "effect": "remote_mutation",
        "idempotent": False,
        "max_attempts": 1,
    },
    {
        "step_id": "verify",
        "capability": "ctf_crypto_blessed_verification",
        "depends_on": ["execute"],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
]


class CryptoWorkflowError(RuntimeError):
    """The crypto_blessed workflow cannot safely advance."""


def _sha(value: Any) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _receipt(adapter_id: str, digest: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "adapter_id": adapter_id,
        "adapter_version": 1,
        "output_sha256": digest,
        "output_ref": f"sha256:{digest}",
    }


def preflight_crypto_blessed(contract: dict[str, Any]) -> dict[str, Any]:
    inputs = contract["inputs"]
    try:
        endpoint = endpoint_from_contract(inputs)
    except CTFInstanceError as exc:
        raise CryptoWorkflowError("crypto_blessed endpoint is invalid") from exc
    if inputs.get("challenge_id") != CHALLENGE_ID:
        raise CryptoWorkflowError(
            "crypto_blessed contract endpoint or challenge identity drifted"
        )
    intake, archive_bytes, source_bytes = _intake_artifacts(inputs["intake_id"])
    try:
        preview = load_plan(inputs["planning_preview_id"])
    except PlanError as exc:
        raise CryptoWorkflowError("upstream planning preview is invalid") from exc
    if (
        preview.get("intake_id") != inputs["intake_id"]
        or preview.get("execution_authorized") is not False
        or preview.get("status") != "needs_operator_review"
    ):
        raise CryptoWorkflowError(
            "planning preview is not the matching non-authorizing review"
        )
    return {
        "challenge_id": CHALLENGE_ID,
        "intake_id": intake["intake_id"],
        "planning_preview_id": inputs["planning_preview_id"],
        "planning_preview_integrity_sha256": preview["integrity_sha256"],
        "archive_sha256": hashlib.sha256(archive_bytes).hexdigest(),
        "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
        "endpoint": endpoint,
        "network_policy": {
            "connections": 1,
            "scanning": False,
            "endpoint_expansion": False,
            "automatic_retry": False,
        },
    }


def create_crypto_blessed_workflow(
    intake_id: str,
    *,
    planning_preview_id: str,
    host: str,
    port: int,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Create the immutable crypto_blessed workflow without network access."""
    try:
        host, port = validate_ctf_endpoint(host, port)
    except CTFInstanceError as exc:
        raise CryptoWorkflowError(str(exc)) from exc
    contract = create_task_envelope(
        "ctf_crypto_blessed_execution",
        inputs={
            "challenge_id": CHALLENGE_ID,
            "intake_id": intake_id,
            "planning_preview_id": planning_preview_id,
            "host": host,
            "port": str(port),
        },
    )
    preflight_crypto_blessed(contract)
    store = supervisor or WorkflowSupervisor()
    workflow = store.create_workflow(
        contract, CRYPTO_BLESSED_STEPS, deadline_seconds=600
    )
    return {**workflow, "approval_required": True, "execution_started": False}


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


def run_crypto_blessed_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    confirm_authorized_instance: bool,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Run the registered three-stage DAG with a single non-replayable session."""
    if confirm_authorized_instance is not True:
        raise CryptoWorkflowError(
            "explicit confirmation of the exact spawned HTB instance is required"
        )
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    if workflow["task_class"] != "ctf_crypto_blessed_execution":
        raise CryptoWorkflowError(
            "workflow is not the registered crypto_blessed task class"
        )
    if not isinstance(workflow_approval_code, str) or not hmac.compare_digest(
        workflow_approval_code, workflow["approval_code"]
    ):
        raise CryptoWorkflowError(
            "workflow approval code does not match this exact persisted DAG"
        )
    if [item["step_id"] for item in workflow["steps"]] != [
        "preflight",
        "execute",
        "verify",
    ]:
        raise CryptoWorkflowError(
            "persisted crypto_blessed workflow graph differs from its registered DAG"
        )
    if workflow["state"] == "awaiting_approval":
        store.approve_workflow(
            workflow_id, workflow_approval_code, confirm_authorized_lab=True
        )
    elif workflow["state"] not in {"ready", "running"}:
        return {"workflow": workflow, "status": workflow["state"]}
    contract = store.task_contract(workflow_id)

    states = {
        item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]
    }
    if states["preflight"]["state"] == "pending":
        claim = store.claim_step(workflow_id, "preflight")
        stop, thread = _heartbeat(store, workflow_id, "preflight", claim["lease_token"])
        try:
            output = preflight_crypto_blessed(contract)
            digest = _sha(output)
            store.complete_step(
                workflow_id,
                "preflight",
                claim["lease_token"],
                output_sha256=digest,
                receipt=_receipt("ctf_crypto_blessed_preflight", digest),
            )
            store.record_component_handoff(
                workflow_id,
                "intake",
                "crypto_blessed_adapter",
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

    states = {
        item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]
    }
    if states["execute"]["state"] == "pending":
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
            report = run_crypto_blessed(
                contract["inputs"]["intake_id"],
                planning_preview_id=contract["inputs"]["planning_preview_id"],
                confirm_authorized_instance=True,
                host=contract["inputs"]["host"],
                port=int(contract["inputs"]["port"]),
                orchestration_workflow_id=workflow_id,
                on_run_created=bind_run,
            )
            if report.get("status") != "completed_verified":
                store.fail_step(
                    workflow_id,
                    "execute",
                    claim["lease_token"],
                    error_code="remote_session_uncertain",
                    retryable=False,
                )
                current = store.get_workflow(workflow_id)
                return {
                    "workflow": current,
                    "status": current["state"],
                    "challenge_report": {
                        k: v for k, v in report.items() if k != "flag"
                    },
                }
            receipt = {
                "schema_version": 1,
                "adapter_id": "ctf_crypto_blessed_session",
                "adapter_version": 1,
                "workflow_id": workflow_id,
                "run_id": report["run_id"],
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
                "crypto_blessed_adapter",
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

    states = {
        item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]
    }
    if states["verify"]["state"] == "pending":
        binding = store.ctf_run_binding(workflow_id)
        if binding is None:
            raise CryptoWorkflowError(
                "completed crypto_blessed session has no pre-network run binding"
            )
        claim = store.claim_step(workflow_id, "verify")
        stop, thread = _heartbeat(store, workflow_id, "verify", claim["lease_token"])
        try:
            verification = verify_crypto_blessed_run(binding["run_id"])
            run_dir = Path(verification["run_directory"])
            persisted = json.loads(
                (run_dir / "report.json").read_text(encoding="utf-8")
            )
            if (
                verification.get("status") != "completed_verified"
                or verification.get("event_chain_valid") is not True
                or verification.get("artifacts_valid") is not True
                or persisted.get("workflow_id") != workflow_id
            ):
                raise CryptoWorkflowError(
                    "independent crypto_blessed verification did not establish a completed workflow-bound result"
                )
            output = {
                "run_id": binding["run_id"],
                "report_sha256": persisted["report_sha256"],
                "verification": verification,
            }
            digest = _sha(output)
            store.complete_step(
                workflow_id,
                "verify",
                claim["lease_token"],
                output_sha256=digest,
                receipt={
                    **_receipt("ctf_crypto_blessed_verification", digest),
                    "source_artifact_sha256": persisted["report_sha256"],
                },
            )
            store.record_component_handoff(
                workflow_id,
                "completion_verifier",
                "evidence_ledger",
                artifact_sha256=persisted["report_sha256"],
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
        result["challenge_report"] = {k: v for k, v in report.items() if k != "flag"}
        if report.get("flag"):
            result["flag"] = report["flag"]
    return result


def reconcile_crypto_blessed_workflow(
    workflow_id: str,
    *,
    operator_confirmed: bool,
    note: str,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    if operator_confirmed is not True:
        raise CryptoWorkflowError(
            "explicit operator confirmation is required for reconciliation"
        )
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    if (
        workflow["task_class"] != "ctf_crypto_blessed_execution"
        or workflow["state"] != "needs_reconciliation"
    ):
        raise CryptoWorkflowError(
            "workflow is not an uncertain crypto_blessed execution requiring reconciliation"
        )
    execute_step = next(
        item for item in workflow["steps"] if item["step_id"] == "execute"
    )
    if execute_step["state"] != "interrupted_unknown":
        raise CryptoWorkflowError(
            "remote execution step is not in interrupted-unknown state"
        )
    binding = store.ctf_run_binding(workflow_id)
    if binding is None:
        raise CryptoWorkflowError(
            "no durable pre-network run identity exists; remote outcome cannot be inferred"
        )
    verification = verify_crypto_blessed_run(binding["run_id"])
    run_dir = Path(verification["run_directory"])
    report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    if (
        verification.get("status") != "completed_verified"
        or verification.get("event_chain_valid") is not True
        or verification.get("artifacts_valid") is not True
        or report.get("workflow_id") != workflow_id
    ):
        raise CryptoWorkflowError(
            "preserved crypto_blessed run does not independently verify as this workflow's completed result"
        )
    digest = report["report_sha256"]
    receipt = {
        "schema_version": 1,
        "adapter_id": "ctf_crypto_blessed_session",
        "adapter_version": 1,
        "workflow_id": workflow_id,
        "run_id": binding["run_id"],
        "challenge_id": CHALLENGE_ID,
        "endpoint": binding["endpoint"],
        "status": "completed_verified",
        "report_sha256": digest,
        "output_sha256": digest,
    }
    resolved = store.resolve_interrupted(
        workflow_id,
        "execute",
        outcome="succeeded",
        operator_confirmed=True,
        note=note,
        evidence_sha256=digest,
        receipt=receipt,
    )
    return {
        "workflow": resolved,
        "status": resolved["state"],
        "run_id": binding["run_id"],
        "verification": verification,
    }
