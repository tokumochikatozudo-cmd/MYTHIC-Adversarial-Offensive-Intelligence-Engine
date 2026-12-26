from __future__ import annotations

from copy import deepcopy

import pytest

from mythic_brain.intake import MAX_FILES, MAX_TOTAL_ARCHIVE_MEMBERS, MAX_TOTAL_BYTES
from mythic_brain.task_registry import (
    CAPABILITIES,
    TASK_CLASSES,
    TaskContractError,
    create_task_envelope,
    get_task_class,
    registry_catalog,
    validate_registry,
    validate_task_envelope,
)


def test_registry_is_consistent_and_every_class_has_registered_capabilities() -> None:
    validate_registry()
    assert set(TASK_CLASSES) == {
        "local_artifact_review",
        "ctf_artifact_analysis",
        "bug_bounty_scope_review",
        "service_inventory",
        "ctf_dynamic_paths_execution",
        "ctf_crypto_blessed_execution",
        "ctf_router_web_firmware_analysis",
        "ctf_tunnelmadness_execution",
        "ctf_static_artifact_review",
        "python_project_static_review",
    }
    assert all(
        capability in CAPABILITIES
        for task_class in TASK_CLASSES.values()
        for capability in task_class.capabilities
    )
    with pytest.raises(TypeError):
        TASK_CLASSES["unregistered"] = TASK_CLASSES["service_inventory"]
    with pytest.raises(TypeError):
        CAPABILITIES["unregistered"] = CAPABILITIES["static_artifact_review"]


def test_catalog_distinguishes_implemented_adapters_from_contract_only_classes() -> (
    None
):
    catalog = registry_catalog()
    classes = {item["id"]: item for item in catalog["task_classes"]}
    assert (
        classes["service_inventory"]["implementation_status"]
        == "implemented_bounded_adapter"
    )
    assert (
        classes["ctf_artifact_analysis"]["implementation_status"]
        == "contract_only_no_executor"
    )
    assert (
        classes["bug_bounty_scope_review"]["implementation_status"]
        == "contract_only_no_active_testing_adapter"
    )
    assert classes["ctf_artifact_analysis"]["executor_ref"] is None
    assert classes["bug_bounty_scope_review"]["executor_ref"] is None
    assert classes["ctf_artifact_analysis"]["validation_status"] == "not_implemented"
    assert classes["service_inventory"]["validation_status"] == (
        "unit_and_regression_tested_no_live_tournament_validation"
    )
    assert classes["ctf_dynamic_paths_execution"]["validation_status"] == (
        "unit_and_regression_tested_no_live_target_validation"
    )
    assert classes["ctf_router_web_firmware_analysis"]["implementation_status"] == (
        "implemented_bounded_adapter"
    )
    assert classes["ctf_router_web_firmware_analysis"]["scope_kind"] == (
        "verified_local_intake"
    )
    assert classes["ctf_router_web_firmware_analysis"]["resource_limits"][
        "max_runtime_seconds"
    ] == 600
    assert classes["python_project_static_review"]["implementation_status"] == (
        "implemented_bounded_adapter"
    )
    assert classes["python_project_static_review"]["scope_kind"] == "python_local_sources"
    assert classes["python_project_static_review"]["execution_mode"] == (
        "existing_local_read_only_adapter"
    )
    assert classes["python_project_static_review"]["resource_limits"][
        "max_input_bytes"
    ] == 64 * 1024 * 1024
    assert classes["ctf_tunnelmadness_execution"]["implementation_status"] == (
        "implemented_bounded_adapter"
    )
    assert classes["ctf_tunnelmadness_execution"]["scope_kind"] == (
        "operator_spawned_ctf_instance"
    )
    assert classes["ctf_tunnelmadness_execution"]["validation_status"] == (
        "unit_and_regression_tested_no_live_target_validation"
    )
    assert classes["ctf_static_artifact_review"]["implementation_status"] == (
        "implemented_bounded_adapter"
    )
    assert classes["ctf_static_artifact_review"]["scope_kind"] == "ctf_local_artifacts"
    assert classes["ctf_static_artifact_review"]["resource_limits"][
        "max_artifacts"
    ] == 64
    assert classes["ctf_artifact_analysis"]["input_schema"][0] == {
        "name": "challenge_id",
        "type": "identifier",
        "required": True,
        "max_length": 128,
        "max_items": None,
    }
    assert classes["ctf_artifact_analysis"]["resource_limits"]["max_artifacts"] == 64
    assert classes["bug_bounty_scope_review"]["verification_checks"]


def test_local_artifact_review_resource_contract_matches_intake_limits() -> None:
    limits = TASK_CLASSES["local_artifact_review"]
    assert limits.max_input_bytes == MAX_TOTAL_BYTES
    assert limits.max_artifacts == MAX_FILES + MAX_TOTAL_ARCHIVE_MEMBERS


def test_local_artifact_review_contract_is_proposed_and_non_executing() -> None:
    envelope = create_task_envelope(
        "local_artifact_review", inputs={"intake_id": "20261219T120000Z-a1b2c3d4e5"}
    )
    assert validate_task_envelope(envelope) == envelope
    assert envelope["scope"] == {
        "kind": "verified_local_intake",
        "intake_id": "20261219T120000Z-a1b2c3d4e5",
    }
    assert envelope["execution"]["mode"] == "existing_static_planner"
    assert envelope["approval"]["contract_alone_authorizes_execution"] is False
    assert envelope["verification"]["model_assertion_sufficient"] is False


def test_ctf_contract_is_limited_to_supplied_artifacts_and_written_rules() -> None:
    envelope = create_task_envelope(
        "ctf_artifact_analysis",
        inputs={
            "challenge_id": "final-ctf-01",
            "rules_ref": "rules-v1",
            "artifact_refs": ["binary-01", "capture-02"],
        },
    )
    assert validate_task_envelope(envelope) == envelope
    assert envelope["scope"]["network_access"] is False
    assert envelope["execution"]["mode"] == "contract_only"
    assert envelope["execution"]["executor_ref"] is None
    assert envelope["execution"]["validation_status"] == "not_implemented"
    assert envelope["approval"]["contract_alone_authorizes_execution"] is False


def test_bug_bounty_contract_is_policy_and_scope_document_review_only() -> None:
    envelope = create_task_envelope(
        "bug_bounty_scope_review",
        inputs={
            "program_id": "program-42",
            "policy_ref": "policy-v3",
            "asset_scope_ref": "scope-v2",
            "evidence_refs": ["evidence-01"],
        },
    )
    assert validate_task_envelope(envelope) == envelope
    assert envelope["scope"]["active_testing"] is False
    assert envelope["execution"]["executor_ref"] is None
    assert (
        envelope["execution"]["implementation_status"]
        == "contract_only_no_active_testing_adapter"
    )


def test_service_inventory_contract_requires_explicit_authorization_and_rfc1918_host() -> (
    None
):
    envelope = create_task_envelope(
        "service_inventory",
        inputs={"target": "192.168.56.101", "operator_authorized": True},
    )
    assert validate_task_envelope(envelope) == envelope
    assert envelope["scope"]["single_host_only"] is True
    assert envelope["scope"]["operator_authorized"] is True
    assert envelope["execution"]["mode"] == "existing_artex_adapter"
    assert envelope["execution"]["validation_status"] == (
        "unit_and_regression_tested_no_live_tournament_validation"
    )

    for target in (
        "8.8.8.8",
        "127.0.0.1",
        "169.254.1.2",
        "224.0.0.1",
        "240.0.0.1",
        "192.0.2.1",
        "192.168.56.0/24",
        "lab.internal",
    ):
        with pytest.raises(TaskContractError):
            create_task_envelope(
                "service_inventory",
                inputs={"target": target, "operator_authorized": True},
            )
    with pytest.raises(TaskContractError, match="authorization attestation"):
        create_task_envelope(
            "service_inventory",
            inputs={"target": "192.168.56.101", "operator_authorized": False},
        )
    with pytest.raises(TaskContractError):
        create_task_envelope(
            "service_inventory",
            inputs={"target": "192.168.56.101", "operator_authorized": 1},
        )


def test_dynamic_paths_execution_contract_pins_operator_supplied_spawned_instance():
    envelope = create_task_envelope(
        "ctf_dynamic_paths_execution",
        inputs={
            "challenge_id": "dynamic_paths",
            "intake_id": "intake-01",
            "planning_preview_id": "plan-preview-01",
            "host": "93.184.216.34",
            "port": "49152",
        },
    )
    assert validate_task_envelope(envelope) == envelope
    assert envelope["scope"]["endpoint"] == {
        "host": "93.184.216.34",
        "port": 49152,
        "protocol": "TCP",
    }
    assert envelope["scope"]["connections"] == 1
    assert envelope["scope"]["automatic_retry"] is False
    assert envelope["approval"]["contract_alone_authorizes_execution"] is False
    for changed in (
        {"host": "127.0.0.1", "port": "49152"},
        {"host": "93.184.216.34", "port": "0"},
        {"host": "example.com", "port": "49152"},
    ):
        with pytest.raises(TaskContractError):
            create_task_envelope(
                "ctf_dynamic_paths_execution",
                inputs={
                    "challenge_id": "dynamic_paths",
                    "intake_id": "intake-01",
                    "planning_preview_id": "plan-preview-01",
                    **changed,
                },
            )


def test_router_web_firmware_contract_is_local_only_and_non_authorizing():
    envelope = create_task_envelope(
        "ctf_router_web_firmware_analysis",
        inputs={
            "intake_id": "20261221T065935Z-11e412b316",
            "planning_preview_id": "20261221T070323Z-70a68635d0",
        },
    )
    assert validate_task_envelope(envelope) == envelope
    assert envelope["scope"] == {
        "kind": "verified_local_intake",
        "intake_id": "20261221T065935Z-11e412b316",
    }
    assert envelope["execution"]["mode"] == "existing_ctf_adapter"
    assert envelope["approval"]["contract_alone_authorizes_execution"] is False
    assert envelope["verification"]["model_assertion_sufficient"] is False


def test_unknown_classes_and_extra_inputs_fail_closed() -> None:
    with pytest.raises(TaskContractError, match="unsupported task class"):
        get_task_class("arbitrary_command_execution")
    with pytest.raises(TaskContractError, match="unknown task input"):
        create_task_envelope(
            "local_artifact_review",
            inputs={"intake_id": "intake-1", "capabilities": ["shell"]},
        )
    with pytest.raises(TaskContractError, match="missing task input"):
        create_task_envelope("local_artifact_review", inputs={})
    with pytest.raises(TaskContractError, match="names must be strings"):
        create_task_envelope("local_artifact_review", inputs={1: "intake-1"})


@pytest.mark.parametrize(
    "artifact_refs",
    [
        [],
        ["artifact-1", "artifact-1"],
        ["artifact with spaces"],
        ["a" * 129],
        ["artifact-1"] * 65,
    ],
)
def test_ctf_artifact_reference_lists_are_bounded_and_unambiguous(
    artifact_refs: list[str],
) -> None:
    with pytest.raises(TaskContractError):
        create_task_envelope(
            "ctf_artifact_analysis",
            inputs={
                "challenge_id": "challenge-1",
                "rules_ref": "rules-1",
                "artifact_refs": artifact_refs,
            },
        )


@pytest.mark.parametrize(
    "mutation",
    [
        lambda item: item["scope"].update(network_access=True),
        lambda item: item["scope"].update(target="203.0.113.10"),
        lambda item: item["capabilities"].append("arbitrary_shell"),
        lambda item: item["execution"].update(executor_ref="untrusted.executor"),
        lambda item: item["resource_limits"].update(max_runtime_seconds=999999999),
        lambda item: item["approval"].update(contract_alone_authorizes_execution=True),
        lambda item: item["verification"].update(all_checks_must_pass=False),
        lambda item: item["required_outputs"].clear(),
        lambda item: item.update(unexpected="field"),
    ],
)
def test_policy_owned_contract_fields_cannot_be_changed(mutation) -> None:
    envelope = create_task_envelope(
        "ctf_artifact_analysis",
        inputs={
            "challenge_id": "challenge-1",
            "rules_ref": "rules-1",
            "artifact_refs": ["artifact-1"],
        },
    )
    altered = deepcopy(envelope)
    mutation(altered)
    with pytest.raises(TaskContractError):
        validate_task_envelope(altered)


def test_task_class_version_and_creation_timestamp_are_validated() -> None:
    envelope = create_task_envelope(
        "local_artifact_review", inputs={"intake_id": "intake-1"}
    )
    altered = deepcopy(envelope)
    altered["task_class"]["version"] = 999
    with pytest.raises(TaskContractError, match="version"):
        validate_task_envelope(altered)

    altered = deepcopy(envelope)
    altered["created_at"] = "2026-12-19T12:00:00"
    with pytest.raises(TaskContractError, match="timezone"):
        validate_task_envelope(altered)

    altered = deepcopy(envelope)
    altered["schema_version"] = True
    with pytest.raises(TaskContractError, match="schema version"):
        validate_task_envelope(altered)

    altered = deepcopy(envelope)
    altered["task_class"]["version"] = True
    with pytest.raises(TaskContractError, match="version"):
        validate_task_envelope(altered)
