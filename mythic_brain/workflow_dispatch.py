"""Fail-closed bridge between durable MYTHIC workflows and ARTEX dispatch.

The bridge never bypasses ``dispatch_plan``. ARTEX remains authoritative for
company/task creation and target gating. A submitted workflow step is completed
only after an independent ARTEX read verifies task identity, exact host scope,
target-gate state, turbo state and the mounted MYTHIC context.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from datetime import UTC, datetime
from typing import Any

from .artex_adapter import ArtexClient, ArtexError
from .completion_verifier import (
    CompletionVerificationError,
    load_manifest,
    persist_verification_report,
    verify_service_inventory_completion,
)
from .execution_telemetry import TelemetryLedger, record_boundary_event, telemetry_context
from .task_registry import TASK_CLASSES
from .unified_orchestrator import (
    OrchestrationError,
    _dispatch_marker_path,
    dispatch_plan,
    load_plan,
)
from .workflow_supervisor import WorkflowError, WorkflowSupervisor

DISPATCH_STEP = {
    "step_id": "dispatch",
    "capability": "non_destructive_lab_inventory",
    "depends_on": [],
    "effect": "remote_mutation",
    "idempotent": False,
    "max_attempts": 1,
}
PLAN_ID_RE = re.compile(r"^plan-[0-9a-f]{32}$")


class WorkflowDispatchError(RuntimeError):
    """A plan/workflow binding, ARTEX submission or reconciliation error."""


def _digest(value: dict[str, Any]) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _receipt(plan: dict[str, Any], verification: dict[str, Any]) -> dict[str, Any]:
    artex = plan.get("artex")
    if not isinstance(artex, dict):
        raise WorkflowDispatchError("approved plan has no ARTEX submission receipt")
    receipt = {
        "plan_id": plan["plan_id"],
        "plan_approval_digest": plan["approval_digest"],
        "company_name": plan["company_name"],
        "task_id": verification["task_id"],
        "company_id": verification["company_id"],
        "task_name": verification["task_name"],
        "target": verification["target"],
        "target_gate": verification["target_gate"],
        "turbo": verification["turbo"],
        "goal_sha256": verification["goal_sha256"],
        "mythic_context_sha256": verification["mythic_context_sha256"],
        "verification_sha256": verification["evidence_sha256"],
    }
    if (
        str(artex.get("task_id")) != receipt["task_id"]
        or artex.get("company_id") != receipt["company_id"]
        or artex.get("company_name") != plan.get("company_name")
        or verification.get("company_name") != plan.get("company_name")
        or artex.get("task_name") != receipt["task_name"]
        or plan.get("task_name") != receipt["task_name"]
        or plan.get("target") != receipt["target"]
        or verification.get("mythic_context_sha256")
        != plan.get("architecture_snapshot", {}).get("sha256")
        or verification.get("goal_sha256")
        != hashlib.sha256(plan["task_goal"].encode("utf-8")).hexdigest()
        or artex.get("target_gate") is not True
        or artex.get("turbo") is not False
    ):
        raise WorkflowDispatchError(
            "ARTEX verification receipt does not match the exact saved MYTHIC plan"
        )
    return receipt


def _check_plan_binding(
    plan: dict[str, Any],
    binding: dict[str, Any],
    supervisor: WorkflowSupervisor,
    workflow_id: str,
) -> None:
    if plan.get("schema_version") not in {3, 4}:
        raise WorkflowDispatchError(
            "durable workflow dispatch requires a schema-v3/v4 plan with deterministic ARTEX company identity; create a fresh preview"
        )
    expected = {
        "step_id": "dispatch",
        "plan_id": plan.get("plan_id"),
        "plan_approval_digest": plan.get("approval_digest"),
        "company_name": plan.get("company_name"),
        "target": plan.get("target"),
        "task_name": plan.get("task_name"),
        "timeout_seconds": plan.get("timeout_seconds"),
    }
    if binding != expected:
        raise WorkflowDispatchError(
            "saved ARTEX plan no longer matches its immutable workflow binding"
        )
    contract = supervisor.task_contract(workflow_id)
    if _digest(contract) != _digest(plan.get("task_contract", {})):
        raise WorkflowDispatchError(
            "saved ARTEX plan task contract differs from the workflow's immutable contract"
        )


def _validate_dispatch_workflow_shape(workflow: dict[str, Any]) -> None:
    steps = workflow.get("steps")
    dispatch_steps = (
        [
            item
            for item in steps
            if isinstance(item, dict) and item.get("step_id") == "dispatch"
        ]
        if isinstance(steps, list)
        else []
    )
    supporting_steps = (
        [
            item
            for item in steps
            if isinstance(item, dict) and item.get("step_id") != "dispatch"
        ]
        if isinstance(steps, list)
        else []
    )
    if (
        not isinstance(steps, list)
        or not 1 <= len(steps) <= 8
        or len(dispatch_steps) != 1
        or dispatch_steps[0].get("capability") != "non_destructive_lab_inventory"
        or dispatch_steps[0].get("effect") != "remote_mutation"
        or dispatch_steps[0].get("idempotent") is not False
        or dispatch_steps[0].get("max_attempts") != 1
        or any(
            item.get("capability") != "evidence_provenance_validation"
            or item.get("effect") not in {"none", "read_only"}
            or item.get("idempotent") is not True
            or item.get("max_attempts") not in {1, 2, 3}
            for item in supporting_steps
        )
    ):
        raise WorkflowDispatchError(
            "this adapter accepts one at-most-once ARTEX submission step and at most seven idempotent evidence-provenance steps"
        )


def create_dispatch_workflow(
    plan_id: str, *, supervisor: WorkflowSupervisor | None = None
) -> dict[str, Any]:
    """Create and bind a one-step durable workflow from an unsubmitted plan."""
    if not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id):
        raise WorkflowDispatchError("plan ID must be MYTHIC-generated")
    store = supervisor or WorkflowSupervisor()
    try:
        plan = load_plan(plan_id)
        if plan.get("schema_version") not in {3, 4}:
            raise WorkflowDispatchError(
                "create a fresh schema-v3/v4 plan before using durable workflow dispatch"
            )
        if plan.get("state") != "awaiting_approval":
            raise WorkflowDispatchError(
                "only an unsubmitted plan can enter a new workflow"
            )
        try:
            expiry = datetime.fromisoformat(str(plan["expires_at"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise WorkflowDispatchError("plan expiry timestamp is malformed") from exc
        if expiry.tzinfo is None or datetime.now(UTC) >= expiry:
            raise WorkflowDispatchError(
                "plan has expired; create a fresh reviewed plan"
            )
        if _dispatch_marker_path(plan_id).exists():
            raise WorkflowDispatchError(
                "plan already crossed the ARTEX mutation boundary; do not create another workflow"
            )
        existing_workflow = store.find_workflow_for_plan(plan_id)
        if existing_workflow is not None:
            raise WorkflowDispatchError(
                f"plan is already bound to workflow {existing_workflow}; inspect that workflow instead"
            )
        contract = plan.get("task_contract")
        if not isinstance(contract, dict):
            raise WorkflowDispatchError("plan is missing its validated task contract")
        task_class = contract.get("task_class", {}).get("id")
        task_definition = TASK_CLASSES.get(task_class)
        if task_definition is None:
            raise WorkflowDispatchError("plan task class is not registered")
        deadline = min(plan["timeout_seconds"], task_definition.max_runtime_seconds)
        workflow = store.create_workflow(
            contract, [dict(DISPATCH_STEP)], deadline_seconds=deadline
        )
        workflow = store.bind_dispatch_plan(
            workflow["workflow_id"],
            "dispatch",
            plan_id=plan_id,
            plan_approval_digest=plan["approval_digest"],
            company_name=plan["company_name"],
            target=plan["target"],
            task_name=plan["task_name"],
            timeout_seconds=plan["timeout_seconds"],
        )
        for component_id, field in (
            ("openmythos", "openmythos"),
            ("nariq", "nariq"),
        ):
            advisory = plan.get(field)
            if isinstance(advisory, dict):
                store.record_component_handoff(
                    workflow["workflow_id"],
                    component_id,
                    "mythic_orchestrator",
                    artifact_sha256=_digest(advisory),
                    artifact_kind="planning_preview",
                    trust_state="advisory_unverified",
                )
        return workflow
    except (OrchestrationError, WorkflowError, OSError, ValueError, KeyError) as exc:
        if isinstance(exc, WorkflowDispatchError):
            raise
        raise WorkflowDispatchError(str(exc)) from exc


def create_execution_workflow(
    plan_id: str, *, supervisor: WorkflowSupervisor | None = None
) -> dict[str, Any]:
    """Create a five-stage, approval-bound DAG with parallel preflight and final audit."""
    if not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id):
        raise WorkflowDispatchError("plan ID must be MYTHIC-generated")
    store = supervisor or WorkflowSupervisor()
    try:
        plan = load_plan(plan_id)
        if (
            plan.get("schema_version") not in {3, 4}
            or plan.get("state") != "awaiting_approval"
        ):
            raise WorkflowDispatchError(
                "full runtime requires a fresh unsubmitted schema-v3/v4 plan"
            )
        expiry = datetime.fromisoformat(str(plan["expires_at"]))
        if expiry.tzinfo is None or datetime.now(UTC) >= expiry:
            raise WorkflowDispatchError(
                "plan has expired; create a fresh reviewed plan"
            )
        if _dispatch_marker_path(plan_id).exists() or store.find_workflow_for_plan(
            plan_id
        ):
            raise WorkflowDispatchError(
                "plan has already crossed or reserved its one-shot dispatch boundary"
            )
        contract = plan.get("task_contract")
        if (
            not isinstance(contract, dict)
            or contract.get("task_class", {}).get("id") != "service_inventory"
        ):
            raise WorkflowDispatchError(
                "full ARTEX runtime currently supports only the registered service_inventory task class"
            )
        steps = [
            {
                "step_id": "preflight",
                "capability": "evidence_provenance_validation",
                "depends_on": [],
                "effect": "read_only",
                "idempotent": True,
                "max_attempts": 2,
            },
            {
                "step_id": "scope_check",
                "capability": "evidence_provenance_validation",
                "depends_on": [],
                "effect": "read_only",
                "idempotent": True,
                "max_attempts": 2,
            },
            dict(DISPATCH_STEP, depends_on=["preflight", "scope_check"]),
            {
                "step_id": "postflight",
                "capability": "evidence_provenance_validation",
                "depends_on": ["dispatch"],
                "effect": "read_only",
                "idempotent": True,
                "max_attempts": 2,
            },
            {
                "step_id": "final_audit",
                "capability": "evidence_provenance_validation",
                "depends_on": ["postflight", "scope_check"],
                "effect": "read_only",
                "idempotent": True,
                "max_attempts": 2,
            },
        ]
        task_definition = TASK_CLASSES["service_inventory"]
        workflow = store.create_workflow(
            contract,
            steps,
            deadline_seconds=min(
                plan["timeout_seconds"], task_definition.max_runtime_seconds
            ),
        )
        bound = store.bind_dispatch_plan(
            workflow["workflow_id"],
            "dispatch",
            plan_id=plan_id,
            plan_approval_digest=plan["approval_digest"],
            company_name=plan["company_name"],
            target=plan["target"],
            task_name=plan["task_name"],
            timeout_seconds=plan["timeout_seconds"],
        )
        for component_id, field in (
            ("openmythos", "openmythos"),
            ("nariq", "nariq"),
        ):
            advisory = plan.get(field)
            if isinstance(advisory, dict):
                store.record_component_handoff(
                    workflow["workflow_id"],
                    component_id,
                    "mythic_orchestrator",
                    artifact_sha256=_digest(advisory),
                    artifact_kind="planning_preview",
                    trust_state="advisory_unverified",
                )
        return bound
    except (OrchestrationError, WorkflowError, OSError, ValueError, KeyError) as exc:
        if isinstance(exc, WorkflowDispatchError):
            raise
        raise WorkflowDispatchError(str(exc)) from exc


def dispatch_workflow(
    workflow_id: str,
    *,
    workflow_approval_code: str,
    plan_approval_code: str,
    confirm_authorized_lab: bool,
    confirm_nariq_unavailable: bool = False,
    client: ArtexClient | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Submit one bound plan through the existing one-shot ARTEX dispatcher."""
    store = supervisor or WorkflowSupervisor()
    try:
        workflow = store.get_workflow(workflow_id)
        _validate_dispatch_workflow_shape(workflow)
        binding = store.dispatch_binding(workflow_id)
        if binding is None:
            raise WorkflowDispatchError("workflow has no durable ARTEX plan binding")
        plan = load_plan(binding["plan_id"])
        _check_plan_binding(plan, binding, store, workflow_id)
        if plan.get("state") != "awaiting_approval":
            raise WorkflowDispatchError("ARTEX plan is not awaiting its first dispatch")
        try:
            plan_expiry = datetime.fromisoformat(str(plan["expires_at"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise WorkflowDispatchError(
                "ARTEX plan expiry timestamp is malformed"
            ) from exc
        if plan_expiry.tzinfo is None or datetime.now(UTC) >= plan_expiry:
            raise WorkflowDispatchError("ARTEX plan has expired; create a fresh plan")
        if (
            not isinstance(plan_approval_code, str)
            or not isinstance(plan.get("approval_code"), str)
            or not hmac.compare_digest(plan_approval_code, plan["approval_code"])
        ):
            raise WorkflowDispatchError(
                "plan approval code does not match this exact plan"
            )
        if _dispatch_marker_path(binding["plan_id"]).exists():
            raise WorkflowDispatchError(
                "ARTEX dispatch marker already exists; recover and reconcile instead of replaying"
            )
        if workflow.get("state") not in {"ready", "running", "awaiting_approval"}:
            raise WorkflowDispatchError(
                "workflow is not awaiting approval, ready, or actively executing its approved DAG"
            )
        if (
            not isinstance(workflow_approval_code, str)
            or not isinstance(workflow.get("approval_code"), str)
            or not hmac.compare_digest(
                workflow_approval_code, workflow["approval_code"]
            )
        ):
            raise WorkflowDispatchError(
                "workflow approval code does not match this exact DAG"
            )
        if confirm_authorized_lab is not True:
            raise WorkflowDispatchError(
                "explicit authorized-lab confirmation is required"
            )

        if workflow.get("state") == "awaiting_approval":
            workflow = store.approve_workflow(
                workflow_id,
                workflow_approval_code,
                confirm_authorized_lab=True,
            )

        selected_client = client or ArtexClient(credential_profile="operator")
        claim = store.claim_step(workflow_id, "dispatch")
        try:
            with telemetry_context(
                workflow_id=workflow_id,
                plan_id=binding["plan_id"],
                task_class_id="service_inventory",
            ):
                submitted_plan = dispatch_plan(
                    binding["plan_id"],
                    approval_code=plan_approval_code,
                    confirm_authorized_lab=confirm_authorized_lab,
                    client=selected_client,
                    workflow_id=workflow_id,
                    workflow_lease_token=claim["lease_token"],
                    workflow_supervisor=store,
                    confirm_nariq_unavailable=confirm_nariq_unavailable,
                )
            if submitted_plan.get("state") != "submitted":
                raise WorkflowDispatchError("ARTEX plan did not reach submitted state")
            artex = submitted_plan.get("artex")
            if not isinstance(artex, dict):
                raise WorkflowDispatchError("ARTEX submission omitted its task receipt")
            with telemetry_context(
                workflow_id=workflow_id,
                plan_id=binding["plan_id"],
                task_class_id="service_inventory",
            ):
                verification = selected_client.verify_local_lab_task_submission(
                    task_id=str(artex.get("task_id", "")),
                    company_id=artex.get("company_id"),
                    company_name=binding["company_name"],
                    task_name=binding["task_name"],
                    target=binding["target"],
                    expected_goal=plan["task_goal"],
                    expected_mythic_context_sha256=plan["architecture_snapshot"][
                        "sha256"
                    ],
                )
            verification["company_name"] = binding["company_name"]
            receipt = _receipt(submitted_plan, verification)
            completed = store.complete_step(
                workflow_id,
                "dispatch",
                claim["lease_token"],
                output_sha256=receipt["verification_sha256"],
                receipt=receipt,
            )
            store.record_component_handoff(
                workflow_id,
                "mythic_orchestrator",
                "artex_adapter",
                artifact_sha256=receipt["verification_sha256"],
                artifact_kind="artex_submission_receipt",
                trust_state="source_provenance_preserved",
                step_id="dispatch",
            )
            store.record_component_handoff(
                workflow_id,
                "artex_adapter",
                "evidence_ledger",
                artifact_sha256=receipt["verification_sha256"],
                artifact_kind="artex_submission_receipt",
                trust_state="source_provenance_preserved",
                step_id="dispatch",
            )
            return completed
        except Exception as exc:
            released_before_marker = False
            current = store.get_workflow(workflow_id)
            step = next(
                item for item in current["steps"] if item["step_id"] == "dispatch"
            )
            if step["state"] == "running":
                current_plan = load_plan(binding["plan_id"])
                marker_exists = _dispatch_marker_path(binding["plan_id"]).exists()
                if (
                    not marker_exists
                    and current_plan.get("state") == "awaiting_approval"
                ):
                    try:
                        store.release_unstarted_step(
                            workflow_id,
                            "dispatch",
                            lease_token=claim["lease_token"],
                            no_remote_mutation_confirmed=True,
                            previous_process_stopped=True,
                            reason="dispatch returned before the durable marker and before any ARTEX POST",
                        )
                        released_before_marker = True
                    except WorkflowError:
                        store.fail_step(
                            workflow_id,
                            "dispatch",
                            claim["lease_token"],
                            error_code="artex_dispatch_uncertain",
                            retryable=False,
                        )
                else:
                    store.fail_step(
                        workflow_id,
                        "dispatch",
                        claim["lease_token"],
                        error_code="artex_dispatch_uncertain",
                        retryable=False,
                    )
            if isinstance(exc, WorkflowDispatchError):
                raise
            if released_before_marker:
                raise WorkflowDispatchError(
                    "dispatch stopped before the one-shot marker; no ARTEX mutation started and the workflow is ready for a safe retry after correcting the pre-dispatch issue"
                ) from exc
            raise WorkflowDispatchError(
                "ARTEX dispatch/verification did not complete cleanly; the workflow is uncertain and must be reconciled, never replayed"
            ) from exc
    except (
        OrchestrationError,
        WorkflowError,
        ArtexError,
        OSError,
        ValueError,
        KeyError,
    ) as exc:
        if isinstance(exc, WorkflowDispatchError):
            raise
        raise WorkflowDispatchError(str(exc)) from exc


def reconcile_dispatch_workflow(
    workflow_id: str,
    *,
    confirm_process_stopped: bool,
    client: ArtexClient | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Reconcile an interrupted ARTEX submission using read-only remote evidence.

    This function never repeats POST requests. A partial company without a
    verifiable task remains uncertain for operator inspection.
    """
    if confirm_process_stopped is not True:
        raise WorkflowDispatchError(
            "restart reconciliation requires confirmation that the previous dispatch process stopped"
        )
    store = supervisor or WorkflowSupervisor()
    try:
        workflow = store.get_workflow(workflow_id)
        _validate_dispatch_workflow_shape(workflow)
        binding = store.dispatch_binding(workflow_id)
        if binding is None:
            raise WorkflowDispatchError("workflow has no ARTEX plan binding")
        plan = load_plan(binding["plan_id"])
        _check_plan_binding(plan, binding, store, workflow_id)
        step = next(
            (item for item in workflow["steps"] if item["step_id"] == "dispatch"),
            None,
        )
        if step is None:
            raise WorkflowDispatchError("workflow is missing its ARTEX dispatch step")
        if step["state"] == "running":
            workflow = store.recover_interrupted(
                workflow_id, confirm_process_stopped=True
            )
            step = next(
                item for item in workflow["steps"] if item["step_id"] == "dispatch"
            )
        if step["state"] != "interrupted_unknown":
            raise WorkflowDispatchError(
                "workflow dispatch step is not awaiting reconciliation"
            )

        marker_exists = _dispatch_marker_path(binding["plan_id"]).exists()
        durable_intent = store.dispatch_intent_recorded(workflow_id)
        mutation_boundary_committed = marker_exists or durable_intent
        if not mutation_boundary_committed and plan.get("state") == "awaiting_approval":
            plan_expiry = datetime.fromisoformat(str(plan["expires_at"]))
            if (
                workflow.get("state")
                in {"cancellation_requested", "cancelled", "deadline_exceeded"}
                or plan_expiry.tzinfo is None
                or datetime.now(UTC) >= plan_expiry
            ):
                return store.resolve_interrupted(
                    workflow_id,
                    "dispatch",
                    outcome="failed",
                    operator_confirmed=True,
                    note="prior process stopped; no ARTEX marker exists, but cancellation or plan expiry prevents safe retry",
                )
            return store.release_unstarted_step(
                workflow_id,
                "dispatch",
                no_remote_mutation_confirmed=True,
                previous_process_stopped=True,
                reason="prior process stopped before the durable marker; no ARTEX POST was started",
            )
        if not mutation_boundary_committed:
            raise WorkflowDispatchError(
                "plan state and durable dispatch intent disagree; preserve uncertainty and inspect local records"
            )

        selected_client = client or ArtexClient(credential_profile="service")
        if plan.get("state") == "submitted":
            artex = plan.get("artex")
            if not isinstance(artex, dict):
                raise WorkflowDispatchError("submitted plan has no ARTEX receipt")
            verification = selected_client.verify_local_lab_task_submission(
                task_id=str(artex.get("task_id", "")),
                company_id=artex.get("company_id"),
                company_name=binding["company_name"],
                task_name=binding["task_name"],
                target=binding["target"],
                expected_goal=plan["task_goal"],
                expected_mythic_context_sha256=plan["architecture_snapshot"]["sha256"],
            )
        elif plan.get("state") in {
            "awaiting_approval",
            "dispatching",
            "dispatch_uncertain",
        }:
            located = selected_client.locate_local_lab_submission(
                company_name=binding["company_name"],
                task_name=binding["task_name"],
                target=binding["target"],
                expected_goal=plan["task_goal"],
                expected_mythic_context_sha256=plan["architecture_snapshot"]["sha256"],
            )
            if located.get("status") != "verified_task" or not isinstance(
                located.get("task"), dict
            ):
                raise WorkflowDispatchError(
                    f"ARTEX reconciliation is incomplete ({located.get('status', 'unknown')}); no replay is permitted"
                )
            verification = located["task"]
        else:
            raise WorkflowDispatchError(
                "ARTEX plan is in an unsupported state; preserve uncertainty"
            )

        verification["company_name"] = binding["company_name"]
        synthetic_plan = dict(plan)
        if not isinstance(synthetic_plan.get("artex"), dict):
            synthetic_plan["artex"] = {
                "task_id": verification["task_id"],
                "company_id": verification["company_id"],
                "company_name": binding["company_name"],
                "task_name": verification["task_name"],
                "target_gate": True,
                "turbo": False,
            }
        else:
            synthetic_plan["artex"] = dict(synthetic_plan["artex"])
            synthetic_plan["artex"].update(
                {
                    "task_id": verification["task_id"],
                    "company_id": verification["company_id"],
                    "company_name": binding["company_name"],
                    "task_name": verification["task_name"],
                    "target_gate": True,
                    "turbo": False,
                }
            )
        receipt = _receipt(synthetic_plan, verification)
        return store.resolve_interrupted(
            workflow_id,
            "dispatch",
            outcome="succeeded",
            operator_confirmed=True,
            note="ARTEX task, exact single-host scope, target gate, turbo state and mounted MYTHIC context independently verified after interruption",
            evidence_sha256=receipt["verification_sha256"],
            receipt=receipt,
        )
    except (
        OrchestrationError,
        WorkflowError,
        ArtexError,
        OSError,
        ValueError,
        KeyError,
    ) as exc:
        if isinstance(exc, WorkflowDispatchError):
            raise
        raise WorkflowDispatchError(str(exc)) from exc


def verify_dispatch_completion(
    workflow_id: str,
    *,
    manifest_path: str,
    artifact_root: str,
    client: ArtexClient | None = None,
    supervisor: WorkflowSupervisor | None = None,
    report_store_root: str | None = None,
    telemetry_ledger: TelemetryLedger | None = None,
) -> dict[str, Any]:
    """Read ARTEX task evidence and independently verify final deliverables.

    This operation is GET-only against ARTEX. It does not start, resume, pause,
    or otherwise mutate an ARTEX task. The workflow's existing ``completed``
    state remains a submission/configuration receipt; this report carries the
    separate end-to-end completion verdict.
    """
    store = supervisor or WorkflowSupervisor()
    verification_started = time.monotonic()
    try:
        workflow = store.get_workflow(workflow_id)
        _validate_dispatch_workflow_shape(workflow)
        if workflow.get("state") != "completed":
            raise WorkflowDispatchError(
                "workflow must have a verified ARTEX submission receipt before task completion can be checked"
            )
        if len(workflow.get("steps", [])) > 1:
            lifecycle = store.external_lifecycle(workflow_id)
            if not isinstance(lifecycle, dict) or lifecycle.get("status") not in {
                "done",
                "failed",
                "timeout",
            }:
                raise WorkflowDispatchError(
                    "full-runtime workflow requires a persisted ARTEX terminal observation before deliverable verification"
                )
        binding = store.dispatch_binding(workflow_id)
        if binding is None:
            raise WorkflowDispatchError("workflow has no durable ARTEX plan binding")
        plan = load_plan(binding["plan_id"])
        _check_plan_binding(plan, binding, store, workflow_id)
        if plan.get("state") != "submitted" or not isinstance(plan.get("artex"), dict):
            raise WorkflowDispatchError(
                "bound plan has no verified ARTEX submission record"
            )
        manifest = load_manifest(manifest_path)
        selected_client = client or ArtexClient(credential_profile="service")
        artex = plan["artex"]
        with telemetry_context(
            workflow_id=workflow_id,
            plan_id=binding["plan_id"],
            task_id=str(artex["task_id"]),
            task_class_id="service_inventory",
        ):
            receipt = selected_client.verify_local_lab_task_submission(
                task_id=str(artex.get("task_id", "")),
                company_id=artex.get("company_id"),
                company_name=binding["company_name"],
                task_name=binding["task_name"],
                target=binding["target"],
                expected_goal=plan["task_goal"],
                expected_mythic_context_sha256=plan["architecture_snapshot"]["sha256"],
            )
        receipt["company_name"] = binding["company_name"]
        runtime = plan.get("adaptive_runtime_profile", {})
        effective_settings = runtime.get("effective_settings", {})
        activity_limit = effective_settings.get("evidence_activity_page_size", 500)
        if type(activity_limit) is not int or not 100 <= activity_limit <= 1000:
            raise WorkflowDispatchError(
                "approved plan has an invalid evidence activity page-size setting"
            )
        with telemetry_context(
            workflow_id=workflow_id,
            plan_id=binding["plan_id"],
            task_id=str(artex["task_id"]),
            task_class_id="service_inventory",
        ):
            snapshot = selected_client.task_evidence_bundle(
                str(artex["task_id"]), activity_limit=activity_limit
            )
        report = verify_service_inventory_completion(
            store.task_contract(workflow_id),
            binding,
            plan,
            receipt,
            snapshot,
            manifest,
            workflow_id=workflow_id,
            artifact_root=artifact_root,
        )
        report_path = persist_verification_report(report, store_root=report_store_root)
        record_boundary_event(
            boundary="completion_verifier",
            provider="MYTHIC",
            operation="service_inventory_completion",
            outcome="success",
            duration_ms=round((time.monotonic() - verification_started) * 1000),
            response_bytes=len(
                json.dumps(report, sort_keys=True, separators=(",", ":")).encode(
                    "utf-8"
                )
            ),
            identity={
                "workflow_id": workflow_id,
                "plan_id": binding["plan_id"],
                "task_id": str(artex["task_id"]),
                "task_class_id": "service_inventory",
            },
            ledger=telemetry_ledger,
        )
        if report.get("status") == "completed_verified":
            store.record_completion_verification(workflow_id, report)
            store.record_component_handoff(
                workflow_id,
                "completion_verifier",
                "evidence_ledger",
                artifact_sha256=report["report_sha256"],
                artifact_kind="verified_completion_report",
                trust_state="independently_verified",
            )
        return {**report, "report_path": str(report_path)}
    except (
        OrchestrationError,
        WorkflowError,
        ArtexError,
        CompletionVerificationError,
        OSError,
        ValueError,
        KeyError,
    ) as exc:
        record_boundary_event(
            boundary="completion_verifier",
            provider="MYTHIC",
            operation="service_inventory_completion",
            outcome="error",
            duration_ms=round((time.monotonic() - verification_started) * 1000),
            identity={
                "workflow_id": workflow_id,
                "plan_id": binding["plan_id"],
                "task_class_id": "service_inventory",
            },
            ledger=telemetry_ledger,
        )
        if isinstance(exc, WorkflowDispatchError):
            raise
        raise WorkflowDispatchError(str(exc)) from exc
