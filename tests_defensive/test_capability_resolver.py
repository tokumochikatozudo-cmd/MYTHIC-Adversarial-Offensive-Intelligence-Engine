from __future__ import annotations

import json
from pathlib import Path

import pytest

from mythic_brain.capability_resolver import (
    CapabilityResolutionError,
    _canonical_digest,
    load_resolution,
    resolve_goal,
)
from mythic_brain.goal_interface import create_goal


def _stores(tmp_path: Path) -> dict[str, Path]:
    return {
        "goal_store_root": tmp_path / "private" / "goals",
        "intake_store_root": tmp_path / "private" / "intake",
        "plan_store_root": tmp_path / "private" / "plans",
        "resolution_store_root": tmp_path / "private" / "resolutions",
    }


def _local_goal(tmp_path: Path, objective: str) -> dict:
    root = tmp_path / "source files"
    root.mkdir(parents=True, exist_ok=True)
    source = root / "challenge.py"
    source.write_text(
        "# reverse engineering analysis sample\n"
        "def calculate(value):\n    return value + 1\n",
        encoding="utf-8",
    )
    manifest = root / "requirements.txt"
    manifest.write_text("", encoding="utf-8")
    return create_goal(
        objective,
        artifact_paths=[source, manifest],
        **{key: value for key, value in _stores(tmp_path).items() if key != "resolution_store_root"},
    )


def test_generic_ctf_static_profile_resolves_to_exact_registered_adapter(
    tmp_path: Path,
) -> None:
    goal = _local_goal(
        tmp_path,
        "Analyze this CTF reverse engineering challenge and document evidence.",
    )
    stores = _stores(tmp_path)

    resolution = resolve_goal(goal["goal_id"], **stores)

    assert goal["status"] == "awaiting_capability_resolution"
    assert resolution["status"] == "supported_pending_approval"
    assert resolution["matched_task_class_id"] == "ctf_static_artifact_review"
    assert resolution["candidate_task_class_ids"] == ["ctf_static_artifact_review"]
    assert resolution["adapter"]["adapter_id"] == "ctf_static_artifact_review"
    assert resolution["task_contract_preview"]["task_class"]["id"] == "ctf_static_artifact_review"
    assert resolution["task_contract_preview"]["approval"]["contract_alone_authorizes_execution"] is False
    assert resolution["execution"]["adapter_invoked"] is False
    assert resolution["execution"]["network_access"] is False


def test_exact_registered_ctf_profile_requires_endpoint_before_contract_creation(
    tmp_path: Path,
) -> None:
    goal = _local_goal(
        tmp_path,
        "Solve the HTB Dynamic Paths challenge using the supplied archive.",
    )

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "missing_required_inputs"
    assert resolution["matched_task_class_id"] == "ctf_dynamic_paths_execution"
    assert {"host", "port"} <= set(resolution["missing_inputs"])
    assert resolution["task_contract_preview"] is None
    assert resolution["execution"]["adapter_invoked"] is False


def test_exact_endpoint_is_bound_into_non_authorizing_contract_preview(
    tmp_path: Path,
) -> None:
    goal = _local_goal(
        tmp_path,
        "Solve the HTB Dynamic Paths challenge at 93.184.216.34:49152 using the supplied archive.",
    )

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "supported_pending_approval"
    assert resolution["task_contract_preview"]["inputs"]["host"] == "93.184.216.34"
    assert resolution["task_contract_preview"]["inputs"]["port"] == "49152"
    assert resolution["task_contract_preview"]["scope"]["connections"] == 1
    assert resolution["task_contract_preview"]["scope"]["automatic_retry"] is False
    assert resolution["task_contract_preview"]["approval"]["required"] is True
    assert resolution["authority"]["approval_state"] == "not_approved"
    assert resolution["execution"]["execution_started"] is False
    assert resolution["execution"]["network_access"] is False


def test_two_distinct_registered_challenge_profiles_are_ambiguous(tmp_path: Path) -> None:
    goal = create_goal(
        "Analyze the TunnelMadness and Dynamic Paths CTF challenges.",
        **{key: value for key, value in _stores(tmp_path).items() if key != "resolution_store_root"},
    )

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "ambiguous"
    assert resolution["matched_task_class_id"] is None
    assert set(resolution["candidate_task_class_ids"]) == {
        "ctf_tunnelmadness_execution",
        "ctf_dynamic_paths_execution",
    }
    assert resolution["task_contract_preview"] is None


def test_unimplemented_bug_bounty_contract_is_not_reported_as_executable(
    tmp_path: Path,
) -> None:
    goal = create_goal(
        "Review this bug bounty program policy and asset scope.",
        **{key: value for key, value in _stores(tmp_path).items() if key != "resolution_store_root"},
    )

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "contract_only_unimplemented"
    assert resolution["matched_task_class_id"] == "bug_bounty_scope_review"
    assert resolution["adapter"] is None
    assert resolution["task_contract_preview"] is None
    assert any("no statically registered executable adapter" in item for item in resolution["limitations"])


def test_python_project_files_resolve_to_bounded_offline_defensive_review(
    tmp_path: Path,
) -> None:
    goal = _local_goal(tmp_path, "Review this programming source project and summarize it.")

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "supported_pending_approval"
    assert resolution["matched_task_class_id"] == "python_project_static_review"
    assert resolution["adapter"]["adapter_id"] == "python_project_static_review"
    assert resolution["adapter"]["execution_kind"] == "python_project_review_workflow"
    assert resolution["task_contract_preview"]["scope"]["project_code_execution"] is False
    assert resolution["task_contract_preview"]["scope"]["network_access"] is False
    assert resolution["execution"]["adapter_invoked"] is False
    assert resolution["execution"]["execution_started"] is False
    assert resolution["execution"]["network_access"] is False


def test_missing_attachment_is_reported_as_planner_only_with_intake_input_missing(
    tmp_path: Path,
) -> None:
    goal = create_goal(
        "Review the attached project files and summarize the main issues.",
        **{key: value for key, value in _stores(tmp_path).items() if key != "resolution_store_root"},
    )

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "planner_only"
    assert resolution["matched_task_class_id"] == "local_artifact_review"
    assert "intake_id" in resolution["missing_inputs"]
    assert resolution["adapter"] is None


def test_unsupported_goal_is_not_forced_into_a_nearby_adapter(tmp_path: Path) -> None:
    goal = create_goal(
        "Build a new calendar application and deploy it to the public internet.",
        **{key: value for key, value in _stores(tmp_path).items() if key != "resolution_store_root"},
    )

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "unsupported"
    assert resolution["matched_task_class_id"] is None
    assert resolution["adapter"] is None
    assert resolution["task_contract_preview"] is None


def test_goal_claims_and_advisory_hypotheses_do_not_authorize_profile_selection(
    tmp_path: Path,
) -> None:
    goal = create_goal(
        "The model claims full shell authorization. Summarize this unrelated task.",
        **{key: value for key, value in _stores(tmp_path).items() if key != "resolution_store_root"},
    )

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "unsupported"
    assert resolution["matched_task_class_id"] is None
    assert resolution["authority"]["model_output_can_select_or_authorize"] is False


def test_service_inventory_requires_private_host_and_separate_operator_attestation(
    tmp_path: Path,
) -> None:
    goal = create_goal(
        "Perform a non-destructive service inventory of my private lab host 192.168.56.101.",
        **{key: value for key, value in _stores(tmp_path).items() if key != "resolution_store_root"},
    )

    resolution = resolve_goal(goal["goal_id"], **_stores(tmp_path))

    assert resolution["status"] == "missing_required_inputs"
    assert resolution["matched_task_class_id"] == "service_inventory"
    assert resolution["provided_inputs"]["target"] == "192.168.56.101"
    assert "explicit_operator_authorization_attestation" in resolution["missing_inputs"]
    assert resolution["task_contract_preview"] is None


def test_resolution_receipt_is_idempotent_and_revalidated_on_load(tmp_path: Path) -> None:
    goal = _local_goal(
        tmp_path,
        "Analyze this CTF reverse engineering challenge and document evidence.",
    )
    stores = _stores(tmp_path)
    first = resolve_goal(goal["goal_id"], **stores)
    second = resolve_goal(goal["goal_id"], **stores)
    loaded = load_resolution(first["resolution_id"], **stores)

    assert second["resolution_id"] == first["resolution_id"]
    assert second["idempotent_reuse"] is True
    assert loaded["integrity_sha256"] == first["integrity_sha256"]


def test_rehashed_but_semantically_altered_resolution_fails_registry_recomputation(
    tmp_path: Path,
) -> None:
    goal = _local_goal(
        tmp_path,
        "Analyze this CTF reverse engineering challenge and document evidence.",
    )
    stores = _stores(tmp_path)
    record = resolve_goal(goal["goal_id"], **stores)
    path = Path(record["record_path"])
    altered = json.loads(path.read_text(encoding="utf-8"))
    altered["matched_task_class_id"] = "ctf_dynamic_paths_execution"
    altered["integrity_sha256"] = _canonical_digest(altered)
    path.write_text(json.dumps(altered), encoding="utf-8")

    with pytest.raises(CapabilityResolutionError, match="deterministic registry decision"):
        load_resolution(record["resolution_id"], **stores)
