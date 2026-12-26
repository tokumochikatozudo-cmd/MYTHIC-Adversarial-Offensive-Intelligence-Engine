"""Allowlisted DAG execution and read-only ARTEX lifecycle supervision.

The runtime deliberately supports only the registered service-inventory DAG:
parallel local provenance/scope preflight, one at-most-once ARTEX submission,
postflight receipt validation and a content-addressed final audit. ARTEX task
observation is GET-only. It never invents capabilities, expands scope, or
retries a remote mutation.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, Thread
from typing import Any

from .architecture_snapshot import load_architecture_snapshot
from .artex_adapter import ArtexClient
from .execution_telemetry import (
    TelemetryError,
    record_boundary_event,
    telemetry_context,
)
from .unified_orchestrator import load_plan
from .workflow_dispatch import (
    _check_plan_binding,
    dispatch_workflow,
)
from .workflow_supervisor import (
    MAX_CONCURRENT_STEPS,
    WorkflowError,
    WorkflowSupervisor,
    default_workflow_path,
)

MAX_RUNTIME_STEP_RUNS = 16
MAX_RUNTIME_GRAPH_STEPS = 8
MAX_ARTEX_RESPONSE_BYTES = 1024 * 1024
ARTEX_STATUS_MAP = {
    "pending": "submitted",
    "running": "running",
    "paused": "paused",
    "done": "done",
    "failed": "failed",
    "timeout": "timeout",
}
ARTEX_TERMINAL_STATES = frozenset({"done", "failed", "timeout"})


class WorkflowRuntimeError(RuntimeError):
    """Raised when an approved workflow cannot be executed safely."""


@dataclass(frozen=True)
class CapabilityAdapter:
    """Immutable registry entry for one task-class capability/version."""

    capability_id: str
    version: int
    task_class_id: str
    task_class_version: int
    allowed_effects: frozenset[str]
    executor: str
    handler: Callable[[str, dict[str, Any], WorkflowSupervisor], dict[str, Any]] | None


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _artifact_root() -> Path:
    return default_workflow_path().parent / "artifacts"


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


def _persist_artifact(value: dict[str, Any]) -> tuple[str, str]:
    raw = _canonical(value)
    digest = _sha(raw)
    root = _artifact_root()
    destination = root / digest[:2] / f"{digest}.json"
    if _has_link_component(root):
        raise WorkflowRuntimeError("workflow artifact store contains a link/junction")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if _has_link_component(destination.parent):
        raise WorkflowRuntimeError("workflow artifact shard contains a link/junction")
    if _has_link_component(destination):
        raise WorkflowRuntimeError("workflow artifact destination is a link/junction")
    if destination.exists():
        existing = destination.read_bytes()
        if _sha(existing) != digest:
            raise WorkflowRuntimeError(
                "content-addressed artifact digest collision or tampering"
            )
    else:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{digest}.", suffix=".tmp", dir=destination.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.replace(temporary, destination)
            except OSError:
                if not destination.exists() or _sha(destination.read_bytes()) != digest:
                    raise
        finally:
            temporary.unlink(missing_ok=True)
    return digest, f"sha256:{digest}"


def _verify_artifact_receipt(receipt: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(receipt, dict):
        raise WorkflowRuntimeError("dependency has no persisted artifact receipt")
    digest = receipt.get("output_sha256")
    if (
        receipt.get("adapter_id") != "evidence_provenance_validation"
        or type(receipt.get("adapter_version")) is not int
        or receipt.get("adapter_version") != 1
        or not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or receipt.get("output_ref") != f"sha256:{digest}"
    ):
        raise WorkflowRuntimeError("dependency artifact receipt is malformed")
    path = _artifact_root() / digest[:2] / f"{digest}.json"
    if _has_link_component(path) or not path.is_file():
        raise WorkflowRuntimeError(
            "dependency artifact is missing or contains a link/junction"
        )
    raw = path.read_bytes()
    if _sha(raw) != digest:
        raise WorkflowRuntimeError(
            "dependency artifact failed content-address verification"
        )
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkflowRuntimeError("dependency artifact is not valid JSON") from exc
    if not isinstance(value, dict):
        raise WorkflowRuntimeError("dependency artifact root is not an object")
    return value


def _validate_runtime_graph(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    steps = workflow.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_RUNTIME_GRAPH_STEPS:
        raise WorkflowRuntimeError("runtime graph must contain 1-8 persisted steps")
    dispatch = [step for step in steps if step.get("step_id") == "dispatch"]
    if len(dispatch) != 1:
        raise WorkflowRuntimeError(
            "runtime graph requires exactly one ARTEX dispatch step"
        )
    allowed_local_stages = {"preflight", "scope_check", "postflight", "final_audit"}
    for step in steps:
        adapter = CAPABILITY_ADAPTERS.get(step.get("capability"))
        if (
            adapter is None
            or adapter.task_class_id != "service_inventory"
            or adapter.task_class_version != 1
            or step.get("effect") not in adapter.allowed_effects
        ):
            raise WorkflowRuntimeError(
                "runtime step has no registered capability adapter/version"
            )
        if step["step_id"] == "dispatch":
            if (
                adapter.executor != "workflow_dispatch"
                or step.get("effect") != "remote_mutation"
                or step.get("idempotent") is not False
                or step.get("max_attempts") != 1
            ):
                raise WorkflowRuntimeError(
                    "ARTEX dispatch step violates its at-most-once contract"
                )
        elif (
            step.get("step_id") not in allowed_local_stages
            or adapter.executor != "local"
            or adapter.handler is None
            or step.get("effect") not in {"none", "read_only"}
            or step.get("idempotent") is not True
            or step.get("max_attempts") not in {1, 2, 3}
        ):
            raise WorkflowRuntimeError(
                "runtime contains an unregistered or non-idempotent local adapter"
            )
    by_id = {step["step_id"]: step for step in steps}
    expected_dependencies = {
        "preflight": [],
        "scope_check": [],
        "dispatch": ["preflight", "scope_check"],
        "postflight": ["dispatch"],
        "final_audit": ["postflight", "scope_check"],
    }
    if set(by_id) != set(expected_dependencies) or any(
        by_id[name]["depends_on"] != dependencies
        for name, dependencies in expected_dependencies.items()
    ):
        raise WorkflowRuntimeError(
            "runtime graph must preserve the approved preflight/scope fan-out, dispatch, postflight and final-audit DAG"
        )
    return steps


def _execute_evidence_provenance_validation(
    workflow_id: str,
    step: dict[str, Any],
    store: WorkflowSupervisor,
) -> dict[str, Any]:
    contract = store.task_contract(workflow_id)
    if (
        contract.get("task_class") != {"id": "service_inventory", "version": 1}
        or contract.get("execution", {}).get("implementation_status")
        != "implemented_bounded_adapter"
    ):
        raise WorkflowRuntimeError(
            "no provenance adapter is registered for this task contract"
        )
    binding = store.dispatch_binding(workflow_id)
    if binding is None:
        raise WorkflowRuntimeError(
            "provenance adapter requires an immutable ARTEX plan binding"
        )
    plan = load_plan(binding["plan_id"])
    _check_plan_binding(plan, binding, store, workflow_id)
    snapshot = plan.get("architecture_snapshot")
    if not isinstance(snapshot, dict):
        raise WorkflowRuntimeError("approved plan is missing its architecture snapshot")
    digest = snapshot.get("sha256")
    if (
        not isinstance(snapshot.get("version"), str)
        or not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
    ):
        raise WorkflowRuntimeError(
            "approved architecture snapshot failed integrity verification"
        )
    if step["step_id"] == "preflight":
        current_snapshot = load_architecture_snapshot()
        if current_snapshot.get("sha256") != digest:
            raise WorkflowRuntimeError(
                "architecture snapshot changed after plan approval"
            )

    workflow = store.get_workflow(workflow_id)
    step_map = {item["step_id"]: item for item in workflow["steps"]}
    for dependency in step["depends_on"]:
        dependency_receipt = store.step_receipt(workflow_id, dependency)
        if step_map[dependency]["capability"] == "evidence_provenance_validation":
            _verify_artifact_receipt(dependency_receipt)
        elif dependency == "dispatch":
            if not isinstance(dependency_receipt, dict) or not re.fullmatch(
                r"[0-9a-f]{64}", str(dependency_receipt.get("verification_sha256", ""))
            ):
                raise WorkflowRuntimeError(
                    "ARTEX dispatch dependency receipt is malformed"
                )
        else:
            raise WorkflowRuntimeError(
                "dependency capability is not registered for this adapter"
            )

    if step["step_id"] == "preflight":
        payload = {
            "schema_version": 1,
            "stage": "preflight",
            "workflow_id": workflow_id,
            "task_id": contract["task_id"],
            "plan_id": binding["plan_id"],
            "plan_approval_digest": binding["plan_approval_digest"],
            "contract_sha256": store.get_workflow(workflow_id)["contract_sha256"],
            "scope_sha256": store.get_workflow(workflow_id)["scope_sha256"],
            "architecture_snapshot_sha256": digest,
            "target": binding["target"],
            "checks": [
                "task_contract_valid",
                "plan_binding_exact",
                "approved_scope_unchanged",
                "architecture_snapshot_current",
            ],
        }
    elif step["step_id"] == "scope_check":
        target = contract.get("scope", {}).get("target")
        try:
            address = ipaddress.ip_address(target)
        except ValueError as exc:
            raise WorkflowRuntimeError(
                "approved scope target is not a valid IP address"
            ) from exc
        if (
            not isinstance(address, ipaddress.IPv4Address)
            or not address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or str(address) != binding["target"]
            or target != plan.get("target")
        ):
            raise WorkflowRuntimeError(
                "approved target failed exact single-private-host scope validation"
            )
        payload = {
            "schema_version": 1,
            "stage": "scope_check",
            "workflow_id": workflow_id,
            "plan_id": binding["plan_id"],
            "target": str(address),
            "scope_sha256": workflow["scope_sha256"],
            "checks": [
                "rfc1918_ipv4",
                "exact_contract_plan_binding",
                "single_host_only",
            ],
        }
    elif step["step_id"] == "postflight":
        receipt = store.step_receipt(workflow_id, "dispatch")
        if (
            not isinstance(receipt, dict)
            or receipt.get("plan_id") != binding["plan_id"]
            or receipt.get("plan_approval_digest") != binding["plan_approval_digest"]
            or receipt.get("target") != binding["target"]
            or receipt.get("task_name") != binding["task_name"]
            or receipt.get("target_gate") is not True
            or receipt.get("turbo") is not False
        ):
            raise WorkflowRuntimeError(
                "dispatch success receipt does not match the approved plan"
            )
        payload = {
            "schema_version": 1,
            "stage": "postflight",
            "workflow_id": workflow_id,
            "plan_id": binding["plan_id"],
            "task_id": receipt["task_id"],
            "company_id": receipt["company_id"],
            "submission_verification_sha256": receipt["verification_sha256"],
            "checks": [
                "dispatch_receipt_present",
                "task_identity_matches_plan",
                "single_host_target_gate_enabled",
                "turbo_disabled",
            ],
            "objective_completion": "not_yet_verified",
        }
    elif step["step_id"] == "final_audit":
        required_receipts = {
            name: store.step_receipt(workflow_id, name)
            for name in ("preflight", "scope_check", "postflight")
        }
        artifacts = {
            name: _verify_artifact_receipt(receipt)
            for name, receipt in required_receipts.items()
        }
        for name, artifact in artifacts.items():
            if (
                artifact.get("stage") != name
                or artifact.get("workflow_id") != workflow_id
                or artifact.get("plan_id") != binding["plan_id"]
            ):
                raise WorkflowRuntimeError(
                    f"{name} artifact content does not match its workflow/plan identity"
                )
        dispatch_receipt = store.step_receipt(workflow_id, "dispatch")
        if not isinstance(dispatch_receipt, dict):
            raise WorkflowRuntimeError(
                "final audit requires the verified ARTEX submission receipt"
            )
        payload = {
            "schema_version": 1,
            "stage": "final_audit",
            "workflow_id": workflow_id,
            "plan_id": binding["plan_id"],
            "task_id": dispatch_receipt["task_id"],
            "dependency_artifact_sha256": {
                name: required_receipts[name]["output_sha256"]
                for name in required_receipts
            },
            "checks": [
                "preflight_artifact_verified",
                "scope_artifact_verified",
                "dispatch_receipt_verified",
                "postflight_artifact_verified",
            ],
            "objective_completion": "not_yet_verified",
            "dependency_stages": sorted(artifacts),
        }
    else:
        raise WorkflowRuntimeError("unrecognized provenance adapter stage")
    return payload


CAPABILITY_ADAPTERS: dict[str, CapabilityAdapter] = {
    "evidence_provenance_validation": CapabilityAdapter(
        capability_id="evidence_provenance_validation",
        version=1,
        task_class_id="service_inventory",
        task_class_version=1,
        allowed_effects=frozenset({"none", "read_only"}),
        executor="local",
        handler=_execute_evidence_provenance_validation,
    ),
    "non_destructive_lab_inventory": CapabilityAdapter(
        capability_id="non_destructive_lab_inventory",
        version=1,
        task_class_id="service_inventory",
        task_class_version=1,
        allowed_effects=frozenset({"remote_mutation"}),
        executor="workflow_dispatch",
        handler=None,
    ),
}


def _execute_provenance_adapter(
    workflow_id: str,
    step: dict[str, Any],
    store: WorkflowSupervisor,
) -> dict[str, Any]:
    """Resolve a local handler only through the immutable capability registry."""
    adapter = CAPABILITY_ADAPTERS.get(step.get("capability"))
    if (
        adapter is None
        or adapter.executor != "local"
        or adapter.handler is None
        or step.get("effect") not in adapter.allowed_effects
    ):
        raise WorkflowRuntimeError(
            "no executable local handler is registered for this capability"
        )
    contract = store.task_contract(workflow_id)
    if contract.get("task_class") != {
        "id": adapter.task_class_id,
        "version": adapter.task_class_version,
    }:
        raise WorkflowRuntimeError(
            "capability adapter does not support this task class/version"
        )
    return adapter.handler(workflow_id, step, store)


def _run_artex_execution_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    plan_approval_code: str,
    confirm_authorized_lab: bool,
    confirm_nariq_unavailable: bool = False,
    client: ArtexClient | None = None,
    supervisor: WorkflowSupervisor | None = None,
    max_step_runs: int = MAX_RUNTIME_STEP_RUNS,
) -> dict[str, Any]:
    """Execute the ARTEX service-inventory DAG; its dispatch remains at-most-once."""
    store = supervisor or WorkflowSupervisor()
    if (
        type(max_step_runs) is not int
        or not 1 <= max_step_runs <= MAX_RUNTIME_STEP_RUNS
    ):
        raise WorkflowRuntimeError(f"max_step_runs must be 1-{MAX_RUNTIME_STEP_RUNS}")
    workflow = store.get_workflow(workflow_id)
    steps = _validate_runtime_graph(workflow)
    if workflow["state"] in {
        "completed",
        "failed",
        "cancelled",
        "cancellation_requested",
        "needs_reconciliation",
        "deadline_exceeded",
    }:
        return workflow
    if confirm_authorized_lab is not True:
        raise WorkflowRuntimeError("explicit authorized-lab confirmation is required")
    if not isinstance(workflow_approval_code, str) or not hmac.compare_digest(
        workflow_approval_code, workflow["approval_code"]
    ):
        raise WorkflowRuntimeError(
            "workflow approval code does not match this exact DAG"
        )
    binding = store.dispatch_binding(workflow_id)
    if binding is None:
        raise WorkflowRuntimeError(
            "runtime workflow has no immutable ARTEX plan binding"
        )
    plan = load_plan(binding["plan_id"])
    _check_plan_binding(plan, binding, store, workflow_id)
    if not isinstance(plan_approval_code, str) or not hmac.compare_digest(
        plan_approval_code, str(plan.get("approval_code", ""))
    ):
        raise WorkflowRuntimeError("plan approval code does not match this exact plan")
    dispatch_step = next(
        item for item in workflow["steps"] if item["step_id"] == "dispatch"
    )
    if dispatch_step["state"] == "pending" and plan.get("state") == "awaiting_approval":
        try:
            plan_expiry = datetime.fromisoformat(str(plan["expires_at"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise WorkflowRuntimeError("plan expiry timestamp is malformed") from exc
        if plan_expiry.tzinfo is None or datetime.now(UTC) >= plan_expiry:
            raise WorkflowRuntimeError("plan has expired; create a fresh reviewed plan")
    if workflow["state"] == "awaiting_approval":
        store.approve_workflow(
            workflow_id, workflow_approval_code, confirm_authorized_lab=True
        )
    elif workflow["state"] not in {"ready", "running"}:
        if workflow["state"] in {
            "completed",
            "failed",
            "cancelled",
            "cancellation_requested",
            "needs_reconciliation",
            "deadline_exceeded",
        }:
            return store.get_workflow(workflow_id)
        raise WorkflowRuntimeError(
            f"workflow state {workflow['state']} cannot be executed"
        )

    runs = 0
    while runs < max_step_runs:
        workflow = store.get_workflow(workflow_id)
        if workflow["state"] in {
            "completed",
            "failed",
            "cancelled",
            "cancellation_requested",
            "needs_reconciliation",
            "deadline_exceeded",
        }:
            return workflow
        state_by_id = {item["step_id"]: item for item in workflow["steps"]}
        now = datetime.now(UTC)
        ready = [
            step
            for step in steps
            if state_by_id[step["step_id"]]["state"] == "pending"
            and (
                state_by_id[step["step_id"]]["not_before_at"] is None
                or now
                >= datetime.fromisoformat(state_by_id[step["step_id"]]["not_before_at"])
            )
            and all(
                state_by_id[dependency]["state"] == "succeeded"
                for dependency in step["depends_on"]
            )
        ]
        if not ready:
            return workflow
        progressed = False
        dispatch_ready = next(
            (step for step in ready if step["step_id"] == "dispatch"), None
        )
        if dispatch_ready is not None:
            remote_adapter = CAPABILITY_ADAPTERS.get(dispatch_ready["capability"])
            if remote_adapter is None or remote_adapter.executor != "workflow_dispatch":
                raise WorkflowRuntimeError(
                    "ARTEX dispatch capability has no registered remote executor"
                )
            with telemetry_context(
                workflow_id=workflow_id,
                plan_id=binding["plan_id"],
                task_class_id="service_inventory",
            ):
                workflow = dispatch_workflow(
                    workflow_id,
                    workflow_approval_code=workflow_approval_code,
                    plan_approval_code=plan_approval_code,
                    confirm_authorized_lab=confirm_authorized_lab,
                    confirm_nariq_unavailable=confirm_nariq_unavailable,
                    client=client,
                    supervisor=store,
                )
            runs += 1
            progressed = True
        else:
            claims = []
            for step in ready:
                if (
                    runs + len(claims) >= max_step_runs
                    or len(claims) >= MAX_CONCURRENT_STEPS
                ):
                    break
                try:
                    claims.append(
                        (step, store.claim_step(workflow_id, step["step_id"]))
                    )
                except WorkflowError:
                    # Another workflow may have consumed the global worker budget.
                    # Execute every claim already acquired; never strand a lease.
                    break

            if claims:

                def execute_claimed(
                    item: tuple[dict[str, Any], dict[str, Any]],
                ) -> None:
                    step, claim = item
                    stop_heartbeat = Event()

                    def heartbeat_loop() -> None:
                        while not stop_heartbeat.wait(10):
                            try:
                                store.heartbeat(
                                    workflow_id, step["step_id"], claim["lease_token"]
                                )
                            except WorkflowError:
                                stop_heartbeat.set()

                    heartbeat_thread = Thread(target=heartbeat_loop, daemon=True)
                    heartbeat_thread.start()
                    started = time.monotonic()
                    identity = {
                        "workflow_id": workflow_id,
                        "plan_id": binding["plan_id"],
                        "task_class_id": "service_inventory",
                    }
                    try:
                        with telemetry_context(**identity):
                            output = _execute_provenance_adapter(
                                workflow_id, step, store
                            )
                            digest, output_ref = _persist_artifact(output)
                            adapter = CAPABILITY_ADAPTERS[step["capability"]]
                            receipt = {
                                "schema_version": 1,
                                "adapter_id": adapter.capability_id,
                                "adapter_version": adapter.version,
                                "output_sha256": digest,
                                "output_ref": output_ref,
                            }
                            record_boundary_event(
                                boundary="workflow_step",
                                provider=adapter.capability_id,
                                operation=step["step_id"],
                                outcome="success",
                                duration_ms=round((time.monotonic() - started) * 1000),
                                response_bytes=len(_canonical(output)),
                                identity=identity,
                            )
                            store.complete_step(
                                workflow_id,
                                step["step_id"],
                                claim["lease_token"],
                                output_sha256=digest,
                                receipt=receipt,
                            )
                    except Exception as worker_error:
                        try:
                            record_boundary_event(
                                boundary="workflow_step",
                                provider=step["capability"],
                                operation=step["step_id"],
                                outcome="error",
                                duration_ms=round((time.monotonic() - started) * 1000),
                                identity=identity,
                            )
                        except (
                            TelemetryError,
                            OSError,
                            sqlite3.Error,
                        ) as telemetry_error:
                            worker_error.add_note(
                                f"Failure telemetry could not be persisted: {type(telemetry_error).__name__}"
                            )
                        current = store.get_workflow(workflow_id)
                        current_step = next(
                            item
                            for item in current["steps"]
                            if item["step_id"] == step["step_id"]
                        )
                        if current_step["state"] == "running":
                            store.fail_step(
                                workflow_id,
                                step["step_id"],
                                claim["lease_token"],
                                error_code="local_adapter_failed",
                                retryable=True,
                            )
                        raise
                    finally:
                        stop_heartbeat.set()
                        heartbeat_thread.join(timeout=1)

                errors = []
                with ThreadPoolExecutor(
                    max_workers=min(len(claims), MAX_CONCURRENT_STEPS)
                ) as executor:
                    futures = [
                        executor.submit(execute_claimed, item) for item in claims
                    ]
                    for future in as_completed(futures):
                        try:
                            future.result()
                        except (
                            WorkflowError,
                            WorkflowRuntimeError,
                            RuntimeError,
                            OSError,
                            ValueError,
                            KeyError,
                            TypeError,
                        ) as exc:
                            errors.append(exc)
                runs += len(claims)
                progressed = True
                if errors:
                    raise WorkflowRuntimeError(
                        f"{len(errors)} local adapter worker(s) failed ({type(errors[0]).__name__}: {errors[0]}); retry/backoff state was durably recorded"
                    ) from errors[0]
            workflow = store.get_workflow(workflow_id)
            if workflow["state"] in {
                "failed",
                "cancelled",
                "needs_reconciliation",
                "deadline_exceeded",
            }:
                return workflow
        if not progressed:
            return store.get_workflow(workflow_id)
    return store.get_workflow(workflow_id)


def run_execution_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    plan_approval_code: str | None = None,
    confirm_authorized_lab: bool = False,
    confirm_authorized_instance: bool = False,
    confirm_nariq_unavailable: bool = False,
    client: ArtexClient | None = None,
    supervisor: WorkflowSupervisor | None = None,
    max_step_runs: int = MAX_RUNTIME_STEP_RUNS,
) -> dict[str, Any]:
    """Universal execution entry point for every statically registered runtime adapter.

    Task identity is read from the immutable persisted workflow. No model-provided
    executor name, import path or shell command is accepted.
    """
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    task_class_id = workflow["task_class"]
    from .adapter_dispatch import ADAPTER_BINDINGS, validate_adapter_bindings

    validate_adapter_bindings()
    binding = ADAPTER_BINDINGS.get(task_class_id)
    if binding is None:
        raise WorkflowRuntimeError(
            f"no universal execution adapter is registered for task class {task_class_id!r}"
        )
    if binding.execution_kind == "workflow_runtime":
        if (
            not isinstance(plan_approval_code, str)
            or confirm_authorized_lab is not True
            or confirm_authorized_instance
        ):
            raise WorkflowRuntimeError(
                "ARTEX execution requires its exact plan approval and authorized-lab confirmation"
            )
        return _run_artex_execution_workflow(
            workflow_id,
            workflow_approval_code=workflow_approval_code,
            plan_approval_code=plan_approval_code,
            confirm_authorized_lab=True,
            confirm_nariq_unavailable=confirm_nariq_unavailable,
            client=client,
            supervisor=store,
            max_step_runs=max_step_runs,
        )
    if binding.execution_kind == "ctf_workflow":
        if (
            confirm_authorized_instance is not True
            or confirm_authorized_lab
            or confirm_nariq_unavailable
        ):
            raise WorkflowRuntimeError(
                "Dynamic Paths requires explicit confirmation of its exact spawned challenge instance"
            )
        from .ctf_workflow import run_ctf_execution_workflow

        return run_ctf_execution_workflow(
            workflow_id,
            workflow_approval_code=workflow_approval_code,
            confirm_authorized_instance=True,
            supervisor=store,
        )
    if binding.execution_kind == "ctf_crypto_workflow":
        if (
            confirm_authorized_instance is not True
            or confirm_authorized_lab
            or confirm_nariq_unavailable
        ):
            raise WorkflowRuntimeError(
                "crypto_blessed requires explicit confirmation of its exact spawned challenge instance"
            )
        from .ctf_crypto_workflow import run_crypto_blessed_workflow

        return run_crypto_blessed_workflow(
            workflow_id,
            workflow_approval_code=workflow_approval_code,
            confirm_authorized_instance=True,
            supervisor=store,
        )
    if binding.execution_kind == "ctf_tunnelmadness_workflow":
        if (
            confirm_authorized_instance is not True
            or confirm_authorized_lab
            or confirm_nariq_unavailable
            or plan_approval_code is not None
        ):
            raise WorkflowRuntimeError(
                "TunnelMadness requires explicit confirmation of its exact spawned instance"
            )
        from .ctf_tunnelmadness_workflow import run_tunnelmadness_workflow

        return run_tunnelmadness_workflow(
            workflow_id,
            workflow_approval_code=workflow_approval_code,
            confirm_authorized_instance=True,
            supervisor=store,
        )
    if binding.execution_kind == "ctf_static_artifact_workflow":
        if (
            confirm_authorized_instance
            or confirm_authorized_lab
            or confirm_nariq_unavailable
            or plan_approval_code is not None
        ):
            raise WorkflowRuntimeError(
                "offline CTF artifact review is local-only and rejects remote/lab/ARTEX approval flags"
            )
        from .ctf_static_artifact_workflow import run_ctf_static_artifact_workflow

        return run_ctf_static_artifact_workflow(
            workflow_id,
            workflow_approval_code=workflow_approval_code,
            supervisor=store,
        )
    if binding.execution_kind == "ctf_firmware_analysis_workflow":
        if (
            confirm_authorized_instance
            or confirm_authorized_lab
            or confirm_nariq_unavailable
            or plan_approval_code is not None
        ):
            raise WorkflowRuntimeError(
                "Router Web firmware analysis is local-only and rejects remote/lab confirmation flags"
            )
        from .ctf_router_web_workflow import run_router_web_firmware_workflow

        return run_router_web_firmware_workflow(
            workflow_id,
            workflow_approval_code=workflow_approval_code,
            confirm_authorized_instance=False,
            supervisor=store,
        )
    if binding.execution_kind == "python_project_review_workflow":
        if (
            confirm_authorized_instance
            or confirm_authorized_lab
            or confirm_nariq_unavailable
            or plan_approval_code is not None
        ):
            raise WorkflowRuntimeError(
                "Python project static review is offline and rejects remote/lab/ARTEX confirmation flags"
            )
        from .python_project_review_workflow import run_python_project_review_workflow

        return run_python_project_review_workflow(
            workflow_id,
            workflow_approval_code=workflow_approval_code,
            supervisor=store,
        )
    raise WorkflowRuntimeError(
        f"adapter {binding.adapter_id!r} has no runtime implementation"
    )


def recover_execution_workflow(
    workflow_id: str,
    *,
    confirm_previous_process_stopped: bool,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Recover local idempotent workers safely; leave remote mutations for ARTEX reconciliation."""
    if confirm_previous_process_stopped is not True:
        raise WorkflowRuntimeError(
            "recovery requires explicit confirmation that the prior MYTHIC process stopped"
        )
    store = supervisor or WorkflowSupervisor()
    before = store.get_workflow(workflow_id)
    from .adapter_dispatch import ADAPTER_BINDINGS, validate_adapter_bindings

    validate_adapter_bindings()
    if before["task_class"] not in ADAPTER_BINDINGS:
        raise WorkflowRuntimeError(
            "recovery is unavailable for an unregistered workflow task class"
        )
    recovered = store.recover_interrupted(workflow_id, confirm_process_stopped=True)
    cancellation_recorded = any(
        event["event_type"] in {"cancellation_requested", "workflow_cancelled"}
        for event in store.events(workflow_id)
    )
    deadline = datetime.fromisoformat(before["deadline_at"])
    cancel_requested = (
        before["state"]
        in {
            "cancellation_requested",
            "deadline_exceeded",
        }
        or cancellation_recorded
        or datetime.now(UTC) >= deadline
    )
    for step in recovered["steps"]:
        if (
            step["state"] != "interrupted_unknown"
            or step["effect"] == "remote_mutation"
            or step["idempotent"] is not True
            or step["capability"]
            not in {
                "evidence_provenance_validation",
                "ctf_dynamic_paths_preflight",
                "ctf_dynamic_paths_verification",
                "ctf_crypto_blessed_preflight",
                "ctf_crypto_blessed_verification",
            }
        ):
            continue
        store.resolve_interrupted(
            workflow_id,
            step["step_id"],
            outcome="cancelled" if cancel_requested else "retry",
            operator_confirmed=True,
            note=(
                "prior process stopped; cancellation/deadline preserved"
                if cancel_requested
                else "prior process stopped; idempotent local read-only adapter safely resumable"
            ),
        )
    return store.get_workflow(workflow_id)


def observe_artex_lifecycle(
    workflow_id: str,
    *,
    client: ArtexClient | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Perform one GET-only ARTEX observation bound to the verified submission receipt."""
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    if workflow["state"] != "completed":
        raise WorkflowRuntimeError(
            "ARTEX observation requires completed MYTHIC submission workflow steps"
        )
    binding = store.dispatch_binding(workflow_id)
    if binding is None:
        raise WorkflowRuntimeError("workflow has no immutable ARTEX plan binding")
    receipt = store.step_receipt(workflow_id, binding["step_id"])
    if not isinstance(receipt, dict):
        raise WorkflowRuntimeError("workflow has no verified ARTEX submission receipt")
    selected_client = client or ArtexClient(credential_profile="service")
    plan = load_plan(binding["plan_id"])
    _check_plan_binding(plan, binding, store, workflow_id)
    with telemetry_context(
        workflow_id=workflow_id,
        plan_id=binding["plan_id"],
        task_class_id="service_inventory",
    ):
        verification = selected_client.verify_local_lab_task_submission(
            task_id=str(receipt["task_id"]),
            company_id=receipt["company_id"],
            company_name=binding["company_name"],
            task_name=binding["task_name"],
            target=binding["target"],
            expected_goal=plan["task_goal"],
            expected_mythic_context_sha256=plan["architecture_snapshot"]["sha256"],
        )
        task = selected_client.task(str(receipt["task_id"]))
    if (
        not isinstance(verification, dict)
        or verification.get("evidence_sha256") != receipt.get("verification_sha256")
        or verification.get("target") != binding["target"]
        or verification.get("task_id") != str(receipt["task_id"])
    ):
        raise WorkflowRuntimeError(
            "ARTEX live scope, goal or architecture verification differs from the immutable submission receipt"
        )
    if not isinstance(task, dict):
        raise WorkflowRuntimeError("ARTEX task endpoint returned a malformed response")
    raw = _canonical(task)
    if len(raw) > MAX_ARTEX_RESPONSE_BYTES:
        raise WorkflowRuntimeError(
            "ARTEX task response exceeds the observation size limit"
        )
    task_id = str(task.get("id", task.get("task_id", "")))
    status = task.get("status")
    if (
        task_id != str(receipt["task_id"])
        or task.get("name") != receipt["task_name"]
        or task.get("company_ids") != [receipt["company_id"]]
        or task.get("target_gate") is not True
        or task.get("turbo") is not False
        or status not in ARTEX_STATUS_MAP
    ):
        raise WorkflowRuntimeError(
            "ARTEX live task identity, controls or status differ from verified submission"
        )
    prior = store.external_lifecycle(workflow_id)
    observation = {
        "provider": "ARTEX",
        "task_id": task_id,
        "company_id": receipt["company_id"],
        "status": ARTEX_STATUS_MAP[status],
        "observed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "response_sha256": _sha(raw),
        "sequence": (prior["sequence"] + 1) if prior else 1,
    }
    return store.record_external_observation(workflow_id, observation)


def supervise_artex_until_terminal(
    workflow_id: str,
    *,
    client: ArtexClient | None = None,
    supervisor: WorkflowSupervisor | None = None,
    poll_interval_seconds: int = 5,
    max_polls: int = 12,
    max_duration_seconds: int = 900,
) -> dict[str, Any]:
    """Poll ARTEX read-only until terminal or a strict bounded poll budget is exhausted."""
    if type(poll_interval_seconds) is not int or not 1 <= poll_interval_seconds <= 60:
        raise WorkflowRuntimeError("poll interval must be 1-60 seconds")
    if type(max_polls) is not int or not 1 <= max_polls <= 120:
        raise WorkflowRuntimeError("max_polls must be 1-120")
    if type(max_duration_seconds) is not int or not 1 <= max_duration_seconds <= 3600:
        raise WorkflowRuntimeError("max_duration_seconds must be 1-3600")
    store = supervisor or WorkflowSupervisor()
    workflow = store.get_workflow(workflow_id)
    try:
        workflow_deadline = datetime.fromisoformat(workflow["deadline_at"])
    except (TypeError, ValueError) as exc:
        raise WorkflowRuntimeError("workflow deadline is malformed") from exc
    monotonic_deadline = time.monotonic() + max_duration_seconds
    result = None
    for index in range(max_polls):
        remaining = min(
            monotonic_deadline - time.monotonic(),
            (workflow_deadline - datetime.now(UTC)).total_seconds(),
        )
        if remaining <= 0:
            break
        result = observe_artex_lifecycle(workflow_id, client=client, supervisor=store)
        if result["status"] in ARTEX_TERMINAL_STATES:
            return result
        if index + 1 < max_polls:
            remaining = min(
                monotonic_deadline - time.monotonic(),
                (workflow_deadline - datetime.now(UTC)).total_seconds(),
            )
            if remaining > 0:
                time.sleep(min(poll_interval_seconds, remaining))
    if result is None:
        prior = store.external_lifecycle(workflow_id)
        if prior is None:
            raise WorkflowRuntimeError(
                "ARTEX observer budget ended before the first valid observation"
            )
        return prior
    return result
