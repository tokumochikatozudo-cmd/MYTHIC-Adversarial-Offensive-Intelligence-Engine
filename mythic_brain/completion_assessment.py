"""Strict, task-bound completion assessment for local read-only workflows.

This module does not run an adapter or independently re-analyze its report. It
checks that the supervisor's verified event history contains the exact,
registered three-step execution and evidence handoff chain, with the separate
verifier bound to the analyzer's report digest. Completion is not objective
truth and is never interpreted as a solved challenge.
"""

from __future__ import annotations

import re
from typing import Any

LOCAL_COMPLETION_PROFILES: dict[
    str, tuple[str, str, str, int, tuple[str, str, str], str | None]
] = {
    "ctf_static_artifact_review": (
        "ctf_static_artifact_review",
        "ctf_static_artifact_adapter",
        "static_analysis_report",
        2,
        (
            "ctf_static_artifact_preflight",
            "ctf_static_artifact_analysis",
            "ctf_static_artifact_verification",
        ),
        None,
    ),
    "ctf_router_web_firmware_analysis": (
        "htb_router_web_firmware_analysis",
        "router_web_firmware_adapter",
        "execution_report",
        1,
        (
            "ctf_router_web_firmware_preflight",
            "ctf_router_web_firmware_analysis",
            "ctf_router_web_firmware_verification",
        ),
        r"rweb-[0-9a-f]{32}",
    ),
    "python_project_static_review": (
        "python_project_static_review",
        "python_source_review_adapter",
        "static_analysis_report",
        1,
        (
            "python_project_static_review_preflight",
            "python_project_static_review_analysis",
            "python_project_static_review_verification",
        ),
        None,
    ),
}

STEP_IDS = ("preflight", "analyze", "verify")
SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _valid_digest(value: Any) -> bool:
    return isinstance(value, str) and SHA256_RE.fullmatch(value) is not None


def _receipt_matches(
    receipt: Any,
    *,
    capability: str,
    adapter_version: int,
    source_artifact_sha256: str | None = None,
    require_source_artifact_sha256: bool = False,
    run_id_pattern: str | None = None,
) -> bool:
    if not isinstance(receipt, dict):
        return False
    expected_fields = {
        "schema_version",
        "adapter_id",
        "adapter_version",
        "output_sha256",
        "output_ref",
    }
    if require_source_artifact_sha256:
        expected_fields.add("source_artifact_sha256")
    if run_id_pattern is not None:
        expected_fields.add("run_id")
    if set(receipt) != expected_fields:
        return False
    if (
        type(receipt.get("schema_version")) is not int
        or receipt.get("schema_version") != 1
        or receipt.get("adapter_id") != capability
        or type(receipt.get("adapter_version")) is not int
        or receipt.get("adapter_version") != adapter_version
        or not _valid_digest(receipt.get("output_sha256"))
        or receipt.get("output_ref") != f"sha256:{receipt.get('output_sha256')}"
    ):
        return False
    if require_source_artifact_sha256 and (
        not _valid_digest(source_artifact_sha256)
        or receipt.get("source_artifact_sha256") != source_artifact_sha256
    ):
        return False
    if run_id_pattern is not None:
        run_id = receipt.get("run_id")
        if not isinstance(run_id, str) or re.fullmatch(run_id_pattern, run_id) is None:
            return False
    return True


def assess_local_workflow_completion(
    workflow: Any,
    *,
    step_receipts: Any,
    handoffs: Any,
    binding: Any,
) -> dict[str, Any]:
    """Assess the full registered local-workflow receipt and handoff chain.

    Failure is fail-closed and represented with stable reason codes so callers
    can report an incomplete/untrusted state without turning it into an error
    that hides the available evidence.
    """
    failures: list[str] = []
    task_class = workflow.get("task_class") if isinstance(workflow, dict) else None
    profile = LOCAL_COMPLETION_PROFILES.get(task_class)

    if profile is None or binding is None:
        failures.append("unsupported_completion_profile")
        adapter_component = None
        analysis_kind = None
        expected_capabilities: tuple[str, ...] = ()
        adapter_version = None
    else:
        (
            expected_adapter_id,
            adapter_component,
            analysis_kind,
            expected_adapter_version,
            expected_capabilities,
            analysis_run_id_pattern,
        ) = profile
        if (
            getattr(binding, "task_class_id", None) != task_class
            or getattr(binding, "adapter_id", None) != expected_adapter_id
            or getattr(binding, "task_class_version", None) != 1
            or getattr(binding, "adapter_version", None) != expected_adapter_version
            or tuple(getattr(binding, "capabilities", ())) != expected_capabilities
        ):
            failures.append("task_binding_mismatch")
        adapter_version = expected_adapter_version

    if not isinstance(workflow, dict):
        workflow = {}
    if workflow.get("state") != "completed":
        failures.append("workflow_not_completed")
    if workflow.get("event_chain_valid") is not True:
        failures.append("workflow_event_chain_invalid")
    if workflow.get("current_approval_valid") is not True:
        failures.append("current_operator_approval_invalid")

    raw_steps = workflow.get("steps")
    steps: dict[str, dict[str, Any]] = {}
    if isinstance(raw_steps, list):
        for item in raw_steps:
            if not isinstance(item, dict) or not isinstance(item.get("step_id"), str):
                failures.append("malformed_workflow_step")
                continue
            step_id = item["step_id"]
            if step_id in steps:
                failures.append("duplicate_workflow_step")
            steps[step_id] = item
    if set(steps) != set(STEP_IDS):
        failures.append("workflow_step_set_mismatch")

    if len(expected_capabilities) == 3:
        for step_id, capability in zip(STEP_IDS, expected_capabilities, strict=True):
            step = steps.get(step_id)
            if step is None:
                continue
            if (
                step.get("capability") != capability
                or step.get("state") != "succeeded"
                or step.get("effect") != "read_only"
                or step.get("idempotent") is not True
            ):
                failures.append(f"{step_id}_step_contract_or_state_mismatch")

    receipts = step_receipts if isinstance(step_receipts, dict) else {}
    if set(receipts) != set(STEP_IDS):
        failures.append("step_receipt_set_invalid")
    if len(expected_capabilities) == 3 and type(adapter_version) is int:
        for step_id, capability in zip(STEP_IDS[:2], expected_capabilities[:2], strict=True):
            if not _receipt_matches(
                receipts.get(step_id),
                capability=capability,
                adapter_version=adapter_version,
                run_id_pattern=(
                    analysis_run_id_pattern if step_id == "analyze" else None
                ),
            ):
                failures.append(f"{step_id}_receipt_invalid")

    preflight_receipt = receipts.get("preflight")
    analysis_receipt = receipts.get("analyze")
    verification_receipt = receipts.get("verify")
    source_report_sha256 = (
        analysis_receipt.get("output_sha256")
        if isinstance(analysis_receipt, dict)
        else None
    )
    if (
        len(expected_capabilities) == 3
        and type(adapter_version) is int
        and not _receipt_matches(
            verification_receipt,
            capability=expected_capabilities[2],
            adapter_version=adapter_version,
            source_artifact_sha256=source_report_sha256,
            require_source_artifact_sha256=True,
        )
    ):
        failures.append("verification_receipt_not_bound_to_analysis_report")

    expected_handoffs: list[dict[str, str]] = []
    if adapter_component is not None and isinstance(preflight_receipt, dict) and isinstance(analysis_receipt, dict):
        expected_handoffs = [
            {
                "step_id": "preflight",
                "source_component": "intake",
                "destination_component": adapter_component,
                "artifact_kind": "preflight_manifest",
                "trust_state": "source_provenance_preserved",
                "artifact_sha256": str(preflight_receipt.get("output_sha256", "")),
            },
            {
                "step_id": "analyze",
                "source_component": adapter_component,
                "destination_component": "completion_verifier",
                "artifact_kind": analysis_kind or "",
                "trust_state": "adapter_report_unverified",
                "artifact_sha256": str(analysis_receipt.get("output_sha256", "")),
            },
            {
                "step_id": "verify",
                "source_component": "completion_verifier",
                "destination_component": "evidence_ledger",
                "artifact_kind": "verified_completion_report",
                "trust_state": "independently_verified",
                "artifact_sha256": str(analysis_receipt.get("output_sha256", "")),
            },
        ]
    actual_handoffs = handoffs if isinstance(handoffs, list) else []
    if len(actual_handoffs) != 3 or len(expected_handoffs) != 3:
        failures.append("typed_handoff_count_mismatch")
    else:
        handoff_fields = (
            "step_id",
            "source_component",
            "destination_component",
            "artifact_kind",
            "trust_state",
            "artifact_sha256",
        )
        actual_by_step: dict[str, list[dict[str, Any]]] = {}
        for item in actual_handoffs:
            if isinstance(item, dict) and isinstance(item.get("step_id"), str):
                actual_by_step.setdefault(item["step_id"], []).append(item)
            else:
                failures.append("malformed_typed_handoff")
        for expected in expected_handoffs:
            matches = actual_by_step.get(expected["step_id"], [])
            if (
                len(matches) != 1
                or set(matches[0])
                != {"schema_version", *handoff_fields}
                or type(matches[0].get("schema_version")) is not int
                or matches[0].get("schema_version") != 1
                or any(matches[0].get(field) != expected[field] for field in handoff_fields)
            ):
                failures.append(f"{expected['step_id']}_typed_handoff_mismatch")

    independently_verified = not failures
    return {
        "schema_version": 1,
        "status": "independently_verified" if independently_verified else "not_independently_verified",
        "independently_verified": independently_verified,
        "workflow_state": workflow.get("state"),
        "verification_step_state": steps.get("verify", {}).get("state"),
        "verification_receipt_sha256": (
            verification_receipt.get("output_sha256")
            if isinstance(verification_receipt, dict)
            else None
        ),
        "source_artifact_sha256": source_report_sha256 if _valid_digest(source_report_sha256) else None,
        "verified_handoff_present": any(
            isinstance(item, dict)
            and item.get("step_id") == "verify"
            and item.get("source_component") == "completion_verifier"
            and item.get("destination_component") == "evidence_ledger"
            and item.get("trust_state") == "independently_verified"
            and item.get("artifact_sha256") == source_report_sha256
            for item in actual_handoffs
        ),
        "workflow_event_chain_valid": workflow.get("event_chain_valid") is True,
        "current_operator_approval_valid": workflow.get("current_approval_valid") is True,
        "failure_codes": sorted(set(failures)),
        "objective_truth_status": "not_established_by_local_workflow_completion",
    }
