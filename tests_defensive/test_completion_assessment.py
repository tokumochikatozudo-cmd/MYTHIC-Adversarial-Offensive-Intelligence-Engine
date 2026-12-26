from __future__ import annotations

from copy import deepcopy

import pytest

from mythic_brain.adapter_dispatch import ADAPTER_BINDINGS
from mythic_brain.completion_assessment import assess_local_workflow_completion


@pytest.fixture(params=["ctf_static_artifact_review", "ctf_router_web_firmware_analysis"])
def valid_completion_inputs(request):
    task_class = request.param
    binding = ADAPTER_BINDINGS[task_class]
    adapter_component, analysis_kind = {
        "ctf_static_artifact_review": (
            "ctf_static_artifact_adapter",
            "static_analysis_report",
        ),
        "ctf_router_web_firmware_analysis": (
            "router_web_firmware_adapter",
            "execution_report",
        ),
    }[task_class]
    preflight_sha = "1" * 64
    analysis_sha = "2" * 64
    verification_sha = "3" * 64
    capabilities = binding.capabilities
    workflow = {
        "task_class": task_class,
        "state": "completed",
        "event_chain_valid": True,
        "current_approval_valid": True,
        "steps": [
            {
                "step_id": step_id,
                "capability": capability,
                "state": "succeeded",
                "effect": "read_only",
                "idempotent": True,
            }
            for step_id, capability in zip(
                ("preflight", "analyze", "verify"), capabilities, strict=True
            )
        ],
    }
    receipts = {
        "preflight": {
            "schema_version": 1,
            "adapter_id": capabilities[0],
            "adapter_version": binding.adapter_version,
            "output_sha256": preflight_sha,
            "output_ref": f"sha256:{preflight_sha}",
        },
        "analyze": {
            "schema_version": 1,
            "adapter_id": capabilities[1],
            "adapter_version": binding.adapter_version,
            "output_sha256": analysis_sha,
            "output_ref": f"sha256:{analysis_sha}",
        },
        "verify": {
            "schema_version": 1,
            "adapter_id": capabilities[2],
            "adapter_version": binding.adapter_version,
            "output_sha256": verification_sha,
            "output_ref": f"sha256:{verification_sha}",
            "source_artifact_sha256": analysis_sha,
        },
    }
    if task_class == "ctf_router_web_firmware_analysis":
        receipts["analyze"]["run_id"] = "rweb-" + "a" * 32
    handoffs = [
        {
            "schema_version": 1,
            "step_id": "preflight",
            "source_component": "intake",
            "destination_component": adapter_component,
            "artifact_kind": "preflight_manifest",
            "artifact_sha256": preflight_sha,
            "trust_state": "source_provenance_preserved",
        },
        {
            "schema_version": 1,
            "step_id": "analyze",
            "source_component": adapter_component,
            "destination_component": "completion_verifier",
            "artifact_kind": analysis_kind,
            "artifact_sha256": analysis_sha,
            "trust_state": "adapter_report_unverified",
        },
        {
            "schema_version": 1,
            "step_id": "verify",
            "source_component": "completion_verifier",
            "destination_component": "evidence_ledger",
            "artifact_kind": "verified_completion_report",
            "artifact_sha256": analysis_sha,
            "trust_state": "independently_verified",
        },
    ]
    return workflow, receipts, handoffs, binding


def _assess(inputs):
    workflow, receipts, handoffs, binding = inputs
    return assess_local_workflow_completion(
        workflow,
        step_receipts=receipts,
        handoffs=handoffs,
        binding=binding,
    )


def test_registered_local_profiles_require_full_valid_evidence_chain(valid_completion_inputs):
    result = _assess(valid_completion_inputs)

    assert result["status"] == "independently_verified"
    assert result["independently_verified"] is True
    assert result["verified_handoff_present"] is True
    assert result["source_artifact_sha256"] == "2" * 64
    assert result["objective_truth_status"] == "not_established_by_local_workflow_completion"
    assert result["failure_codes"] == []


def test_completion_fails_closed_when_analysis_report_binding_changes(valid_completion_inputs):
    workflow, receipts, handoffs, binding = deepcopy(valid_completion_inputs)
    receipts["verify"]["source_artifact_sha256"] = "4" * 64

    result = assess_local_workflow_completion(
        workflow, step_receipts=receipts, handoffs=handoffs, binding=binding
    )

    assert result["independently_verified"] is False
    assert "verification_receipt_not_bound_to_analysis_report" in result["failure_codes"]


def test_completion_fails_closed_when_any_typed_handoff_is_missing(valid_completion_inputs):
    workflow, receipts, handoffs, binding = deepcopy(valid_completion_inputs)
    handoffs.pop()

    result = assess_local_workflow_completion(
        workflow, step_receipts=receipts, handoffs=handoffs, binding=binding
    )

    assert result["independently_verified"] is False
    assert "typed_handoff_count_mismatch" in result["failure_codes"]


def test_completion_fails_closed_when_verified_handoff_digest_is_not_the_report(valid_completion_inputs):
    workflow, receipts, handoffs, binding = deepcopy(valid_completion_inputs)
    handoffs[2]["artifact_sha256"] = "9" * 64

    result = assess_local_workflow_completion(
        workflow, step_receipts=receipts, handoffs=handoffs, binding=binding
    )

    assert result["independently_verified"] is False
    assert "verify_typed_handoff_mismatch" in result["failure_codes"]


@pytest.mark.parametrize(
    ("step_id", "expected_code"),
    [
        ("preflight", "preflight_receipt_invalid"),
        ("analyze", "analyze_receipt_invalid"),
    ],
)
def test_completion_checks_preflight_and_analysis_receipts(valid_completion_inputs, step_id, expected_code):
    workflow, receipts, handoffs, binding = deepcopy(valid_completion_inputs)
    receipts[step_id]["adapter_version"] += 1

    result = assess_local_workflow_completion(
        workflow, step_receipts=receipts, handoffs=handoffs, binding=binding
    )

    assert result["independently_verified"] is False
    assert expected_code in result["failure_codes"]


@pytest.mark.parametrize(
    ("mutation", "expected_code"),
    [
        (lambda wf, _r, _h: wf.update(event_chain_valid=False), "workflow_event_chain_invalid"),
        (lambda wf, _r, _h: wf.update(current_approval_valid=False), "current_operator_approval_invalid"),
        (lambda wf, _r, _h: wf.update(state="running"), "workflow_not_completed"),
        (lambda wf, _r, _h: wf["steps"][1].update(capability="unregistered_adapter"), "analyze_step_contract_or_state_mismatch"),
    ],
)
def test_completion_rejects_invalid_workflow_state_or_authority(valid_completion_inputs, mutation, expected_code):
    workflow, receipts, handoffs, binding = deepcopy(valid_completion_inputs)
    mutation(workflow, receipts, handoffs)

    result = assess_local_workflow_completion(
        workflow, step_receipts=receipts, handoffs=handoffs, binding=binding
    )

    assert result["independently_verified"] is False
    assert expected_code in result["failure_codes"]


def test_completion_rejects_stale_or_wrong_adapter_receipt(valid_completion_inputs):
    workflow, receipts, handoffs, binding = deepcopy(valid_completion_inputs)
    receipts["verify"]["adapter_version"] = 1 if binding.adapter_version == 2 else 2
    receipts["verify"]["adapter_id"] = "another_adapter"

    result = assess_local_workflow_completion(
        workflow, step_receipts=receipts, handoffs=handoffs, binding=binding
    )

    assert result["independently_verified"] is False
    assert "verification_receipt_not_bound_to_analysis_report" in result["failure_codes"]


def test_router_web_completion_rejects_malformed_analysis_run_id(valid_completion_inputs):
    workflow, receipts, handoffs, binding = deepcopy(valid_completion_inputs)
    if workflow["task_class"] != "ctf_router_web_firmware_analysis":
        pytest.skip("run_id is specific to the Router Web analysis receipt")
    receipts["analyze"]["run_id"] = "unbound-run-id"

    result = assess_local_workflow_completion(
        workflow, step_receipts=receipts, handoffs=handoffs, binding=binding
    )

    assert result["independently_verified"] is False
    assert "analyze_receipt_invalid" in result["failure_codes"]
