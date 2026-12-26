from __future__ import annotations

"""Durable workflow for generic, offline CTF artifact triage.

The profile is strictly local/read-only: no archive extraction, artifact
execution, subprocess, scanner, network interaction, or remote target.
"""

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .ctf_static_artifacts import CTF_STATIC_ARTIFACT_ADAPTER_VERSION

from mythic_paths import private_data_root

from .ctf_static_artifacts import (
    StaticArtifactError,
    analyze_ctf_artifacts,
)
from .intake import IntakeError, load_intake
from .planning import PlanError, load_plan
from .task_registry import create_task_envelope
from .workflow_supervisor import WorkflowError, WorkflowSupervisor

STATIC_ARTIFACT_STEPS = [
    {
        "step_id": "preflight",
        "capability": "ctf_static_artifact_preflight",
        "depends_on": [],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
    {
        "step_id": "analyze",
        "capability": "ctf_static_artifact_analysis",
        "depends_on": ["preflight"],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
    {
        "step_id": "verify",
        "capability": "ctf_static_artifact_verification",
        "depends_on": ["analyze"],
        "effect": "read_only",
        "idempotent": True,
        "max_attempts": 2,
    },
]


class StaticArtifactWorkflowError(RuntimeError):
    """The offline CTF artifact workflow cannot safely advance."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _analysis_directory(workflow_id: str) -> Path:
    if not re.fullmatch(r"wf-[0-9a-f]{32}", workflow_id):
        raise StaticArtifactWorkflowError("invalid MYTHIC workflow ID")
    return private_data_root() / "ctf" / "static_artifact_review" / "workflows" / workflow_id


def _has_link_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            if current.is_symlink() or (
                hasattr(current, "is_junction") and current.is_junction()
            ):
                return True
        except OSError:
            return True
    return False


def _safe_directory(path: Path) -> Path:
    if _has_link_component(path):
        raise StaticArtifactWorkflowError("workflow artifact path contains a symlink or junction")
    path.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path) or not path.is_dir():
        raise StaticArtifactWorkflowError("workflow artifact directory is not a safe directory")
    return path


def _write_once(path: Path, raw: bytes) -> None:
    _safe_directory(path.parent)
    if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
        raise StaticArtifactWorkflowError("refusing to write through a linked workflow artifact")
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            existing = path.read_bytes()
            if existing != raw:
                raise StaticArtifactWorkflowError(
                    f"refusing to overwrite conflicting immutable artifact {path.name}"
                )
        else:
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _write_json_once(path: Path, value: dict[str, Any]) -> None:
    _write_once(path, _canonical(value) + b"\n")


def preflight_ctf_static_artifacts(
    intake_id: str,
    planning_preview_id: str,
    challenge_id: str,
) -> dict[str, Any]:
    """Re-check the immutable local input binding and non-execution policy."""
    try:
        intake = load_intake(intake_id)
        preview = load_plan(planning_preview_id)
    except (IntakeError, PlanError, OSError, ValueError) as exc:
        raise StaticArtifactWorkflowError(
            "MYTHIC intake or planning preview failed integrity validation"
        ) from exc
    if (
        intake.get("status") != "ready_for_planning_review"
        or intake.get("issues")
        or preview.get("intake_id") != intake_id
        or preview.get("intake_integrity_sha256") != intake.get("integrity_sha256")
        or preview.get("status") != "proposed_for_human_review"
        or preview.get("execution_authorized") is not False
        or preview.get("scope", {}).get("source") != "verified_local_intake_only"
    ):
        raise StaticArtifactWorkflowError(
            "offline CTF review requires one complete matching intake and non-authorizing plan"
        )
    if preview.get("task_count", 0) <= 0 or not preview.get("artifact_refs"):
        raise StaticArtifactWorkflowError("planning preview contains no reviewable artifact set")
    policy = preview.get("resource_policy", {})
    for key in (
        "code_execution_allowed",
        "network_access_allowed",
        "dynamic_testing_allowed",
        "source_mutation_allowed",
    ):
        if policy.get(key) is not False:
            raise StaticArtifactWorkflowError(
                f"planning preview does not disable {key}"
            )
    from .ctf_static_artifacts import _verified_inputs

    _intake, _preview, artifacts = _verified_inputs(intake_id, planning_preview_id)
    return {
        "challenge_id": challenge_id,
        "intake_id": intake_id,
        "planning_preview_id": planning_preview_id,
        "intake_integrity_sha256": intake["integrity_sha256"],
        "planning_preview_integrity_sha256": preview["integrity_sha256"],
        "artifact_count": len(artifacts),
        "artifact_manifest": [
            {
                "relative_path": record["relative_path"],
                "sha256": record["sha256"],
                "size_bytes": record["size_bytes"],
                "kind": record["kind"],
            }
            for record, _path in artifacts
        ],
        "execution_policy": {
            "artifact_execution": False,
            "archive_extraction": False,
            "subprocesses": False,
            "network_access": False,
            "target_interaction": False,
            "source_mutation": False,
            "arbitrary_commands": False,
        },
    }


def create_ctf_static_artifact_workflow(
    intake_id: str,
    *,
    planning_preview_id: str,
    challenge_id: str,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Create an approval-gated local review workflow; no external access occurs."""
    preflight = preflight_ctf_static_artifacts(
        intake_id, planning_preview_id, challenge_id
    )
    contract = create_task_envelope(
        "ctf_static_artifact_review",
        inputs={
            "challenge_id": challenge_id,
            "intake_id": intake_id,
            "planning_preview_id": planning_preview_id,
        },
    )
    store = supervisor or WorkflowSupervisor()
    workflow = store.create_workflow(
        contract, STATIC_ARTIFACT_STEPS, deadline_seconds=1800
    )
    return {
        **workflow,
        "preflight_manifest_sha256": _sha(preflight),
        "approval_required": True,
        "execution_started": False,
        "network_access": False,
        "remote_interaction": False,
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
        target=beat, name=f"mythic-ctf-static-{step_id}", daemon=True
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
            raise StaticArtifactWorkflowError("static CTF adapter returned a non-object result")
        digest = _sha(output)
        receipt: dict[str, Any] = {
            "schema_version": 1,
            "adapter_id": capability,
            "adapter_version": CTF_STATIC_ARTIFACT_ADAPTER_VERSION,
            "output_sha256": digest,
            "output_ref": f"sha256:{digest}",
        }
        if source_artifact_sha256 is not None:
            receipt["source_artifact_sha256"] = source_artifact_sha256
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
        active = next(item for item in current["steps"] if item["step_id"] == step_id)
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


def verify_ctf_static_artifact_report(
    intake_id: str,
    planning_preview_id: str,
    challenge_id: str,
    report_path: str | Path,
) -> dict[str, Any]:
    """Independently reproduce the report from preserved source bytes."""
    path = Path(report_path)
    if _has_link_component(path) or not path.is_file():
        raise StaticArtifactWorkflowError("static analysis report is missing or linked")
    try:
        raw = path.read_bytes()
        if len(raw) > 8 * 1024 * 1024:
            raise StaticArtifactWorkflowError("static analysis report exceeds its size limit")
        stored = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise StaticArtifactWorkflowError("static analysis report is unreadable") from exc
    if not isinstance(stored, dict):
        raise StaticArtifactWorkflowError("static analysis report must be a JSON object")
    digest = stored.get("report_sha256")
    body = {key: value for key, value in stored.items() if key != "report_sha256"}
    if not isinstance(digest, str) or not hmac.compare_digest(digest, _sha(body)):
        raise StaticArtifactWorkflowError("stored report failed its canonical integrity check")
    recomputed = analyze_ctf_artifacts(intake_id, planning_preview_id, challenge_id)
    if recomputed != stored:
        raise StaticArtifactWorkflowError(
            "stored static report does not reproduce from preserved intake artifacts"
        )
    return {
        "status": "independently_verified",
        "challenge_id": challenge_id,
        "intake_id": intake_id,
        "planning_preview_id": planning_preview_id,
        "report_sha256": digest,
        "artifact_count": stored["artifact_count"],
        "finding_count": len(stored["findings"]),
        "source_bytes_reopened": True,
        "format_metadata_recomputed": True,
        "network_access": False,
        "artifact_execution": False,
        "archive_extraction": False,
    }


def run_ctf_static_artifact_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Run the three-step offline analysis workflow and independently verify its report."""
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    if workflow.get("task_class") != "ctf_static_artifact_review":
        raise StaticArtifactWorkflowError("workflow is not the registered offline CTF review task")
    if not isinstance(workflow_approval_code, str) or not hmac.compare_digest(
        workflow_approval_code, workflow["approval_code"]
    ):
        raise StaticArtifactWorkflowError("workflow approval code does not match")
    if [item["step_id"] for item in workflow["steps"]] != [
        "preflight", "analyze", "verify"
    ]:
        raise StaticArtifactWorkflowError("persisted offline CTF workflow DAG is not the registered graph")
    if workflow["state"] == "awaiting_approval":
        store.approve_workflow(
            workflow_id, workflow_approval_code, confirm_authorized_lab=False
        )
    elif workflow["state"] not in {"ready", "running"}:
        return {
            "workflow": workflow,
            "status": workflow["state"],
            "network_access": False,
        }

    contract = store.task_contract(workflow_id)
    inputs = contract["inputs"]
    intake_id = inputs["intake_id"]
    planning_preview_id = inputs["planning_preview_id"]
    challenge_id = inputs["challenge_id"]

    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}
    if states["preflight"]["state"] == "pending":
        result = _run_local_step(
            store, workflow_id, "preflight",
            "ctf_static_artifact_preflight",
            lambda: preflight_ctf_static_artifacts(
                intake_id, planning_preview_id, challenge_id
            ),
        )
        store.record_component_handoff(
            workflow_id,
            "intake",
            "ctf_static_artifact_adapter",
            artifact_sha256=result["digest"],
            artifact_kind="preflight_manifest",
            trust_state="source_provenance_preserved",
            step_id="preflight",
        )

    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}
    analysis_path = _analysis_directory(workflow_id) / "analysis.json"
    if states["analyze"]["state"] == "pending":
        def analyse() -> dict[str, Any]:
            report = analyze_ctf_artifacts(
                intake_id, planning_preview_id, challenge_id
            )
            _write_json_once(analysis_path, report)
            return report

        result = _run_local_step(
            store, workflow_id, "analyze",
            "ctf_static_artifact_analysis", analyse
        )
        store.record_component_handoff(
            workflow_id,
            "ctf_static_artifact_adapter",
            "completion_verifier",
            artifact_sha256=result["digest"],
            artifact_kind="static_analysis_report",
            trust_state="adapter_report_unverified",
            step_id="analyze",
        )

    states = {item["step_id"]: item for item in store.get_workflow(workflow_id)["steps"]}
    if states["verify"]["state"] == "pending":
        analyze_receipt = store.step_receipt(workflow_id, "analyze")
        if not isinstance(analyze_receipt, dict):
            raise StaticArtifactWorkflowError("analysis step lacks its durable receipt")
        report_digest = analyze_receipt.get("output_sha256")
        verify_result = _run_local_step(
            store, workflow_id, "verify",
            "ctf_static_artifact_verification",
            lambda: verify_ctf_static_artifact_report(
                intake_id, planning_preview_id, challenge_id, analysis_path
            ),
            source_artifact_sha256=report_digest,
        )
        store.record_component_handoff(
            workflow_id,
            "completion_verifier",
            "evidence_ledger",
            artifact_sha256=report_digest,
            artifact_kind="verified_completion_report",
            trust_state="independently_verified",
            step_id="verify",
        )

    final = store.get_workflow(workflow_id)
    analyze_receipt = store.step_receipt(workflow_id, "analyze")
    verification = store.step_receipt(workflow_id, "verify")
    return {
        "workflow": final,
        "status": final["state"],
        "challenge_id": challenge_id,
        "intake_id": intake_id,
        "planning_preview_id": planning_preview_id,
        "analysis_sha256": analyze_receipt.get("output_sha256") if isinstance(analyze_receipt, dict) else None,
        "verification_sha256": verification.get("output_sha256") if isinstance(verification, dict) else None,
        "analysis_path": str(analysis_path),
        "network_access": False,
        "artifact_execution": False,
        "archive_extraction": False,
        "component_handoffs": store.component_handoffs(workflow_id),
    }
