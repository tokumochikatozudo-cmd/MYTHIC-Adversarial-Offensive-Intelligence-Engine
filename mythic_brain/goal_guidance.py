"""Novice-first orchestration for the currently supported local goal workflows.

The guided layer hides MYTHIC's internal goal, resolution, execution and approval
identifiers from ordinary operators. It does not select capabilities itself:
the deterministic resolver and the Stage 7C execution allowlist remain the only
authorities for deciding what may run.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from .workflow_supervisor import WorkflowSupervisor


ApprovalCallback = Callable[[dict[str, Any]], bool]
ProgressCallback = Callable[[dict[str, Any]], None]


_GUIDED_PROFILES: dict[str, dict[str, str]] = {
    "ctf_static_artifact_review": {
        "label": "Offline challenge-file analysis",
        "scope": "Reviews supported file formats and bounded text-encoding evidence from the supplied files.",
        "limit": "This is static triage, not a universal challenge solver. It does not run challenge code or contact a remote challenge.",
    },
    "ctf_router_web_firmware_analysis": {
        "label": "Offline Router Web firmware analysis",
        "scope": "Inspects the supplied firmware archive and supported filesystem/configuration evidence locally.",
        "limit": "This is read-only firmware analysis. It does not boot the firmware, exploit a live device or contact a remote target.",
    },
    "python_project_static_review": {
        "label": "Offline Python project defensive review",
        "scope": "Checks preserved Python source files against four fixed AST rules: dynamic eval/exec, subprocess shell=True, Requests TLS verification disabled, and pickle deserialization.",
        "limit": "Matches are static review indicators, not confirmed vulnerabilities. They do not establish reachability, exploitability or impact. A human must review every finding. MYTHIC does not import or execute project code, modify files, or contact a network.",
    },
}

_STEP_LABELS = {
    "preflight": "Check the supplied files and safety limits",
    "analyze": "Run the registered offline analysis",
    "verify": "Independently verify the saved report",
}

_STATE_LABELS = {
    "pending": "waiting",
    "running": "in progress",
    "succeeded": "complete",
    "failed": "failed",
    "cancelled": "cancelled",
    "interrupted_unknown": "needs recovery review",
}


def _notify(callback: ProgressCallback | None, event: dict[str, Any]) -> None:
    if callback is None:
        return
    try:
        callback(event)
    except Exception:
        # A presentation callback must never change the workflow's execution
        # or verification outcome.
        return


def _basename(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return "unnamed input"
    return Path(value.replace("\\", "/")).name or "unnamed input"


def _operator_summary(
    goal: dict[str, Any], resolution: dict[str, Any], profile: dict[str, str]
) -> dict[str, Any]:
    artifacts = goal.get("artifact_inputs", [])
    top_level = [
        item
        for item in artifacts
        if isinstance(item, dict) and item.get("kind") == "top_level_artifact"
    ]
    members = [
        item
        for item in artifacts
        if isinstance(item, dict) and item.get("kind") == "preserved_archive_member"
    ]
    names = []
    for item in top_level[:8]:
        names.append(
            {
                "name": _basename(item.get("relative_path") or item.get("source")),
                "size_bytes": item.get("size_bytes"),
            }
        )
    return {
        "objective": str(goal.get("objective", "")),
        "task_type": profile["label"],
        "scope": profile["scope"],
        "limitation": profile["limit"],
        "input_files": names,
        "additional_input_file_count": max(0, len(top_level) - len(names)),
        "preserved_archive_member_count": len(members),
        "steps": [
            _STEP_LABELS[step_id]
            for step_id in ("preflight", "analyze", "verify")
        ],
        "boundaries": {
            "local_files_only": True,
            "read_only": True,
            "network_access": False,
            "source_files_modified": False,
            "supplied_code_executed": False,
        },
        "additional_limitations": list(resolution.get("limitations", []))[:8],
    }


def _emit_step_states(
    supervisor: WorkflowSupervisor,
    workflow_id: str,
    last_states: dict[str, str],
    callback: ProgressCallback | None,
) -> None:
    workflow = supervisor.get_workflow(workflow_id)
    for step in workflow.get("steps", []):
        step_id = step.get("step_id")
        state = step.get("state")
        if step_id not in _STEP_LABELS or not isinstance(state, str):
            continue
        if last_states.get(step_id) == state:
            continue
        last_states[step_id] = state
        _notify(
            callback,
            {
                "event": "step_state",
                "step": _STEP_LABELS[step_id],
                "state": state,
                "state_label": _STATE_LABELS.get(state, state.replace("_", " ")),
            },
        )


def _run_with_progress(
    *,
    execution_id: str,
    approval_code: str,
    workflow_id: str,
    supervisor: WorkflowSupervisor,
    progress_callback: ProgressCallback | None,
) -> dict[str, Any]:
    from .goal_execution import run_goal_execution

    arguments = {
        "execution_id": execution_id,
        "workflow_approval_code": approval_code,
        "confirm_local_read_only": True,
        "supervisor": supervisor,
    }
    if progress_callback is None:
        return run_goal_execution(**arguments)

    last_states: dict[str, str] = {}
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="mythic-guided-goal")
    future = executor.submit(run_goal_execution, **arguments)
    try:
        while not future.done():
            _emit_step_states(supervisor, workflow_id, last_states, progress_callback)
            time.sleep(0.15)
        _emit_step_states(supervisor, workflow_id, last_states, progress_callback)
        return future.result()
    finally:
        executor.shutdown(wait=True, cancel_futures=True)


def run_guided_goal(
    goal_id: str,
    *,
    approve: ApprovalCallback,
    progress: ProgressCallback | None = None,
    supervisor: WorkflowSupervisor | None = None,
) -> dict[str, Any]:
    """Resolve, prepare and—only after explicit human approval—run a supported goal.

    Ordinary operators provide only a goal ID internally through the console;
    they do not see or copy it. This API deliberately accepts an approval
    callback instead of a boolean/default so unattended callers cannot silently
    approve work.
    """
    if not callable(approve):
        raise TypeError("an explicit operator approval callback is required")

    from .capability_resolver import resolve_goal
    from .goal_execution import prepare_goal_execution
    from .goal_interface import load_goal

    goal = load_goal(goal_id)
    resolution = resolve_goal(goal_id)
    status = resolution.get("status")
    task_class_id = resolution.get("matched_task_class_id")
    profile = _GUIDED_PROFILES.get(task_class_id)

    if status != "supported_pending_approval" or profile is None:
        return {
            "status": "not_runnable",
            "resolution_status": status,
            "goal": goal,
            "resolution": resolution,
            "execution_started": False,
            "network_access": False,
        }

    store = supervisor or WorkflowSupervisor()
    prepared = prepare_goal_execution(goal_id, supervisor=store)
    policy = prepared.get("execution_policy", {})
    expected_policy = {
        "local_only": True,
        "read_only": True,
        "network_access": False,
        "target_mutation": False,
        "code_execution_of_supplied_artifacts": False,
        "archive_extraction_to_source_tree": False,
        "approval_state_at_prepare": "not_approved",
    }
    if (
        policy != expected_policy
        or prepared.get("task_class_id") != task_class_id
    ):
        raise RuntimeError("prepared workflow differs from the exact guided local read-only profile")

    summary = _operator_summary(goal, resolution, profile)
    workflow_state = prepared.get("workflow_state")
    if workflow_state == "completed" and prepared.get("execution_started") is True:
        # Revalidate the existing completion receipt instead of asking the user
        # to approve a second execution or replaying an already completed DAG.
        result = _run_with_progress(
            execution_id=prepared["execution_id"],
            approval_code=prepared["workflow_approval_code"],
            workflow_id=prepared["workflow_id"],
            supervisor=store,
            progress_callback=progress,
        )
        workflow_result = result.get("workflow_result", {})
        analysis_summary = workflow_result.get("analysis_summary")
        if task_class_id == "python_project_static_review":
            from .python_project_review import load_python_project_review_summary

            analysis_summary = load_python_project_review_summary(
                prepared["workflow_id"]
            )
        return {
            "status": result.get("status", "unknown"),
            "goal_summary": summary,
            "execution_id": prepared["execution_id"],
            "workflow_id": prepared["workflow_id"],
            "workflow_state": result.get("workflow", {}).get("state"),
            "completion_verification": result.get("completion_verification", {}),
            "report_path": workflow_result.get("analysis_path")
            or (analysis_summary.get("report_path") if isinstance(analysis_summary, dict) else None),
            "analysis_summary": analysis_summary,
            "network_access": result.get("network_access", False),
            "source_mutation": result.get("source_mutation", False),
            "code_execution_of_supplied_artifacts": result.get(
                "code_execution_of_supplied_artifacts", False
            ),
            "workflow_result": workflow_result,
            "message": (
                "The existing local analysis was rechecked and remains independently verified. "
                "No new analysis step was started."
                if result.get("status") == "already_completed_independently_verified"
                else "The previous workflow is complete but its evidence is not independently verified. No automatic replay was started."
            ),
        }

    if workflow_state != "awaiting_approval" or prepared.get("execution_started") is not False:
        return {
            "status": "needs_recovery_review",
            "goal_summary": summary,
            "execution_id": prepared["execution_id"],
            "workflow_state": workflow_state,
            "execution_started": prepared.get("execution_started"),
            "network_access": False,
            "message": "An earlier workflow attempt is not waiting for its first approval. MYTHIC did not restart it; its state must be reviewed and reconciled before any retry.",
        }

    if approve(summary) is not True:
        return {
            "status": "approval_declined",
            "goal_summary": summary,
            "execution_id": prepared["execution_id"],
            "workflow_id": prepared["workflow_id"],
            "workflow_state": "awaiting_approval",
            "execution_started": False,
            "network_access": False,
        }

    _notify(progress, {"event": "approved", "message": "Approval received; starting the local workflow."})
    result = _run_with_progress(
        execution_id=prepared["execution_id"],
        approval_code=prepared["workflow_approval_code"],
        workflow_id=prepared["workflow_id"],
        supervisor=store,
        progress_callback=progress,
    )
    workflow_result = result.get("workflow_result", {})
    analysis_summary = workflow_result.get("analysis_summary")
    return {
        "status": result.get("status", "unknown"),
        "goal_summary": summary,
        "execution_id": prepared["execution_id"],
        "workflow_id": prepared["workflow_id"],
        "workflow_state": result.get("workflow", {}).get("state"),
        "completion_verification": result.get("completion_verification", {}),
        "report_path": workflow_result.get("analysis_path"),
        "analysis_summary": analysis_summary,
        "network_access": result.get("network_access", False),
        "source_mutation": result.get("source_mutation", False),
        "code_execution_of_supplied_artifacts": result.get(
            "code_execution_of_supplied_artifacts", False
        ),
        "workflow_result": workflow_result,
        "message": (
            "The registered local analysis and independent report verification passed. "
            "This does not establish that a remote challenge or broader objective is solved."
            if result.get("status") in {
                "completed_independently_verified",
                "already_completed_independently_verified",
            }
            else "The workflow did not produce an independently verified completion. Review its state and evidence before taking another action."
        ),
    }
