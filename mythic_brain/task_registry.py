"""Versioned MYTHIC task contracts and a deterministic capability registry.

Registry entries describe what a workflow is allowed to do. They do not grant
permissions, invoke tools, or imply that a registered adapter is production-ready.
Model output is never accepted as a source of capabilities or scope.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

TASK_CONTRACT_SCHEMA_VERSION = 1
_TASK_ID_RE = re.compile(r"^task-[0-9a-f]{32}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_RFC1918_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


class TaskContractError(ValueError):
    """Raised when a task class, input envelope, or persisted contract is invalid."""


@dataclass(frozen=True)
class InputField:
    name: str
    value_type: str
    required: bool = True
    max_length: int = 128
    max_items: int = 0


@dataclass(frozen=True)
class Capability:
    capability_id: str
    description: str
    implementation_status: str
    implementation_ref: str | None
    network_access: bool
    target_mutation: bool
    operator_approval_required: bool
    validation_status: str = "not_validated"


@dataclass(frozen=True)
class TaskClass:
    task_class_id: str
    version: int
    name: str
    description: str
    scope_kind: str
    inputs: tuple[InputField, ...]
    capabilities: tuple[str, ...]
    execution_mode: str
    executor_ref: str | None
    implementation_status: str
    objective: str
    required_outputs: tuple[str, ...]
    verification_checks: tuple[str, ...]
    max_runtime_seconds: int
    max_input_bytes: int
    max_artifacts: int
    approval_required: bool = True
    validation_status: str = "not_validated"


CAPABILITIES = MappingProxyType(
    {
        "local_artifact_intake": Capability(
            "local_artifact_intake",
            "Preserve and inventory operator-supplied local artifacts.",
            "implemented",
            "mythic_brain.intake.create_intake",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested",
        ),
        "static_artifact_review": Capability(
            "static_artifact_review",
            "Create a deterministic, non-executing review plan from verified intake.",
            "implemented",
            "mythic_brain.planning.create_plan",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested",
        ),
        "evidence_provenance_validation": Capability(
            "evidence_provenance_validation",
            "Validate evidence references, integrity metadata and provenance records.",
            "implemented",
            "mythic_brain.artex_evidence; mythic_brain.learning_provenance",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested",
        ),
        "ctf_static_artifact_preflight": Capability(
            "ctf_static_artifact_preflight",
            "Verify the complete local CTF intake, planning preview, artifact hashes and static-only policy before analysis.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_static_artifact_workflow.preflight_ctf_static_artifacts",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_static_artifact_analysis": Capability(
            "ctf_static_artifact_analysis",
            "Perform bounded offline format recognition, source-linked evidence extraction and common text-encoding hypothesis analysis for local CTF files; never execute artifacts or contact targets.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_static_artifacts.analyze_ctf_artifacts",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_static_artifact_verification": Capability(
            "ctf_static_artifact_verification",
            "Independently recompute the offline CTF artifact report from the preserved intake and validate its source and report hashes.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_static_artifact_workflow.verify_ctf_static_artifact_report",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_artifact_analysis": Capability(
            "ctf_artifact_analysis",
            "Analyze supplied CTF challenge artifacts and written rules without contacting a target.",
            "contract_only",
            None,
            False,
            False,
            True,
            validation_status="not_implemented",
        ),
        "bug_bounty_scope_review": Capability(
            "bug_bounty_scope_review",
            "Interpret supplied program policy and asset-scope documents; this is not active testing.",
            "contract_only",
            None,
            False,
            False,
            True,
            validation_status="not_implemented",
        ),
        "non_destructive_lab_inventory": Capability(
            "non_destructive_lab_inventory",
            "Run the existing fixed ARTEX single-private-lab-host inventory profile.",
            "implemented_bounded_adapter",
            "mythic_brain.unified_orchestrator.dispatch_plan",
            True,
            False,
            True,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_dynamic_paths_preflight": Capability(
            "ctf_dynamic_paths_preflight",
            "Validate the preserved Dynamic Paths intake, non-authorizing planning preview and exact challenge endpoint.",
            "implemented",
            "mythic_brain.ctf_workflow.preflight_dynamic_paths",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested",
        ),
        "ctf_dynamic_paths_session": Capability(
            "ctf_dynamic_paths_session",
            "Execute one operator-confirmed session against the exact spawned Dynamic Paths instance; no scan, scope expansion or replay.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_dynamic_paths.run_dynamic_paths",
            True,
            False,
            True,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_dynamic_paths_verification": Capability(
            "ctf_dynamic_paths_verification",
            "Independently verify the preserved Dynamic Paths run, transcript, solver snapshot, flag and provenance.",
            "implemented",
            "mythic_brain.ctf_dynamic_paths.verify_dynamic_paths_run",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested",
        ),
        "ctf_crypto_blessed_preflight": Capability(
            "ctf_crypto_blessed_preflight",
            "Verify the preserved crypto_blessed challenge archive, source profile, planning preview and exact spawned endpoint without network access.",
            "implemented",
            "mythic_brain.ctf_crypto_workflow.preflight_crypto_blessed",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested",
        ),
        "ctf_crypto_blessed_session": Capability(
            "ctf_crypto_blessed_session",
            "Execute one approved crypto_blessed challenge session against its exact pinned instance; no scanning, scope expansion or automatic replay.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_crypto_blessed.run_crypto_blessed",
            True,
            False,
            True,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_crypto_blessed_verification": Capability(
            "ctf_crypto_blessed_verification",
            "Independently verify the preserved crypto_blessed run, solver snapshot, report, telemetry and event history.",
            "implemented",
            "mythic_brain.ctf_crypto_blessed.verify_crypto_blessed_run",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested",
        ),
        "ctf_tunnelmadness_preflight": Capability(
            "ctf_tunnelmadness_preflight",
            "Validate the preserved TunnelMadness binary, non-authorizing planning preview and exact operator-pinned endpoint without network access.",
            "implemented",
            "mythic_brain.ctf_tunnelmadness_workflow.preflight_tunnelmadness",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested",
        ),
        "ctf_tunnelmadness_analysis": Capability(
            "ctf_tunnelmadness_analysis",
            "Perform bounded static ELF64 parsing and deterministic maze-path analysis without executing the supplied binary or contacting a target.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_tunnelmadness.analyze_tunnelmadness_binary",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_tunnelmadness_session": Capability(
            "ctf_tunnelmadness_session",
            "Execute one operator-approved movement-only TCP session against the exact spawned TunnelMadness endpoint; no scans, shell, scope expansion or replay.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_tunnelmadness_workflow.run_tunnelmadness_workflow",
            True,
            False,
            True,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_tunnelmadness_verification": Capability(
            "ctf_tunnelmadness_verification",
            "Independently verify the preserved TunnelMadness source, recomputed route, session transcript, returned flag and append-only event chain.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_tunnelmadness_workflow.verify_tunnelmadness_run",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_router_web_firmware_preflight": Capability(
            "ctf_router_web_firmware_preflight",
            "Verify the exact preserved Router Web firmware archive and its non-authorizing static-review plan.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_router_web_firmware.preflight_router_web_firmware",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_router_web_firmware_analysis": Capability(
            "ctf_router_web_firmware_analysis",
            "Perform bounded read-only ext2 and embedded-web artifact analysis without executing firmware or contacting a target.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_router_web_firmware.analyze_router_web_firmware",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_router_web_firmware_verification": Capability(
            "ctf_router_web_firmware_verification",
            "Independently verify Router Web analysis report hashes, source bindings and event-chain integrity.",
            "implemented_bounded_adapter",
            "mythic_brain.ctf_router_web_firmware.verify_router_web_firmware_analysis",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "python_project_static_review_preflight": Capability(
            "python_project_static_review_preflight",
            "Validate the preserved local Python source inventory, planning preview, blob digests and static-only policy before analysis.",
            "implemented_bounded_adapter",
            "mythic_brain.python_project_review.preflight_python_project_review",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "python_project_static_review_analysis": Capability(
            "python_project_static_review_analysis",
            "Run bounded standard-library AST rules against preserved Python source bytes only; never import or execute project code.",
            "implemented_bounded_adapter",
            "mythic_brain.python_project_review.analyze_python_project_review",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "python_project_static_review_verification": Capability(
            "python_project_static_review_verification",
            "Independently reproduce the saved Python AST review from preserved input blobs and verify the exact report digest.",
            "implemented_bounded_adapter",
            "mythic_brain.python_project_review.verify_python_project_review",
            False,
            False,
            False,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
    }
)


TASK_CLASSES = MappingProxyType(
    {
        "local_artifact_review": TaskClass(
            task_class_id="local_artifact_review",
            version=1,
            name="Local Artifact Review",
            description="Evidence-backed static review of operator-supplied local artifacts.",
            scope_kind="verified_local_intake",
            inputs=(InputField("intake_id", "identifier"),),
            capabilities=(
                "local_artifact_intake",
                "static_artifact_review",
                "evidence_provenance_validation",
            ),
            execution_mode="existing_static_planner",
            executor_ref="mythic_brain.planning.create_plan",
            implementation_status="planner_available_no_autonomous_executor",
            objective="Produce a human-reviewed, evidence-backed static assessment of verified local artifacts.",
            required_outputs=(
                "evidence_cited_assessment",
                "artifact_inventory",
                "limitations_and_unresolved_questions",
            ),
            verification_checks=(
                "source_intake_integrity_valid",
                "all_claims_reference_preserved_evidence",
                "limitations_explicit",
            ),
            max_runtime_seconds=1800,
            max_input_bytes=128 * 1024 * 1024,
            max_artifacts=1024,
            validation_status="unit_and_regression_tested_no_autonomous_execution",
        ),
        "python_project_static_review": TaskClass(
            task_class_id="python_project_static_review",
            version=1,
            name="Offline Python Project Defensive Review",
            description="Bounded static AST review of preserved local Python source files using four fixed defensive pattern rules. No project-code execution, imports, network access, source mutation or active testing is included.",
            scope_kind="python_local_sources",
            inputs=(
                InputField("intake_id", "identifier"),
                InputField("planning_preview_id", "identifier"),
            ),
            capabilities=(
                "python_project_static_review_preflight",
                "python_project_static_review_analysis",
                "python_project_static_review_verification",
            ),
            execution_mode="existing_local_read_only_adapter",
            executor_ref="mythic_brain.python_project_review_workflow.run_python_project_review_workflow",
            implementation_status="implemented_bounded_adapter",
            objective="Produce an independently reproducible, source-hash-bound defensive AST review of preserved Python project files. Report only fixed rule matches for dynamic eval/exec, subprocess shell=True, Requests TLS verification disabled and pickle deserialization. Findings require human review and do not establish reachability, exploitability, severity in context or impact. Never execute or import reviewed code, contact external systems, run dynamic tests or modify source files.",
            required_outputs=(
                "hash_bound_python_source_manifest",
                "line_linked_static_ast_observations",
                "explicit_scan_coverage_limits",
                "independently_reproduced_review_report",
                "human_review_required_findings",
            ),
            verification_checks=(
                "intake_and_planning_preview_integrity_valid",
                "all_scanned_source_bytes_match_preserved_sha256",
                "only_fixed_registered_python_ast_rules_used",
                "report_reproduces_from_preserved_source_bytes",
                "coverage_limits_are_explicit",
                "no_project_code_import_or_execution",
                "no_network_access_or_source_mutation",
                "all_findings_remain_pending_human_review",
            ),
            max_runtime_seconds=1800,
            max_input_bytes=64 * 1024 * 1024,
            max_artifacts=512,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_artifact_analysis": TaskClass(
            task_class_id="ctf_artifact_analysis",
            version=1,
            name="CTF Artifact Analysis",
            description="Analyze supplied challenge files and rules; no live-target interaction is included in this contract.",
            scope_kind="challenge_artifacts_only",
            inputs=(
                InputField("challenge_id", "identifier"),
                InputField("rules_ref", "identifier"),
                InputField("artifact_refs", "identifier_list", max_items=64),
            ),
            capabilities=(
                "ctf_artifact_analysis",
                "static_artifact_review",
                "evidence_provenance_validation",
            ),
            execution_mode="contract_only",
            executor_ref=None,
            implementation_status="contract_only_no_executor",
            objective="Analyze the supplied CTF challenge artifacts against the supplied challenge rules and produce reproducible, evidence-backed conclusions.",
            required_outputs=(
                "challenge_analysis",
                "evidence_map",
                "reproducibility_notes",
                "unresolved_questions",
            ),
            verification_checks=(
                "challenge_rules_reference_present",
                "all_artifact_refs_resolve_to_preserved_inputs",
                "claims_supported_by_artifacts",
                "no_external_target_interaction",
            ),
            max_runtime_seconds=3600,
            max_input_bytes=100_000_000,
            max_artifacts=64,
            validation_status="not_implemented",
        ),
        "bug_bounty_scope_review": TaskClass(
            task_class_id="bug_bounty_scope_review",
            version=1,
            name="Bug Bounty Program Scope Review",
            description="Review supplied program policy, asset-scope and evidence documents; active testing is a separate, not-yet-implemented workflow.",
            scope_kind="program_documents_only",
            inputs=(
                InputField("program_id", "identifier"),
                InputField("policy_ref", "identifier"),
                InputField("asset_scope_ref", "identifier"),
                InputField("evidence_refs", "identifier_list", max_items=128),
            ),
            capabilities=(
                "bug_bounty_scope_review",
                "static_artifact_review",
                "evidence_provenance_validation",
            ),
            execution_mode="contract_only",
            executor_ref=None,
            implementation_status="contract_only_no_active_testing_adapter",
            objective="Interpret the supplied bug-bounty policy and asset-scope documents, identify applicable constraints, and prepare an evidence-backed assessment plan without interacting with program assets.",
            required_outputs=(
                "policy_constraints",
                "asset_scope_matrix",
                "excluded_activity_summary",
                "evidence_gaps",
            ),
            verification_checks=(
                "policy_reference_present",
                "asset_scope_reference_present",
                "inclusions_and_exclusions_separated",
                "no_active_target_interaction",
            ),
            max_runtime_seconds=3600,
            max_input_bytes=100_000_000,
            max_artifacts=128,
            validation_status="not_implemented",
        ),
        "service_inventory": TaskClass(
            task_class_id="service_inventory",
            version=1,
            name="MYTHIC Non-destructive Service Inventory",
            description="The existing fixed ARTEX profile for one explicitly authorized private lab host.",
            scope_kind="single_private_lab_host",
            inputs=(
                InputField("target", "private_ipv4"),
                InputField("operator_authorized", "boolean"),
            ),
            capabilities=(
                "non_destructive_lab_inventory",
                "evidence_provenance_validation",
            ),
            execution_mode="existing_artex_adapter",
            executor_ref="mythic_brain.unified_orchestrator.dispatch_plan",
            implementation_status="implemented_bounded_adapter",
            objective="Perform a non-destructive service inventory of the single operator-declared private lab host {target}. Identify only services and version metadata that are observable without authentication or state changes. Preserve minimal evidence for human review. Do not modify services or data, attempt credentials, establish persistence, evade controls, or expand beyond this one host. Stop if the observed scope differs from the approved host.",
            required_outputs=(
                "service_inventory",
                "scope_observation",
                "evidence_references",
            ),
            verification_checks=(
                "target_matches_approved_private_host",
                "no_scope_expansion",
                "artifacts_have_provenance",
                "operator_approval_recorded",
            ),
            max_runtime_seconds=3600,
            max_input_bytes=1_000_000,
            max_artifacts=16,
            validation_status="unit_and_regression_tested_no_live_tournament_validation",
        ),
        "ctf_static_artifact_review": TaskClass(
            task_class_id="ctf_static_artifact_review",
            version=1,
            name="Offline CTF Static Artifact Review",
            description="General, bounded, read-only analysis of operator-supplied local CTF artifacts. No target interaction, artifact execution or arbitrary command execution is included.",
            scope_kind="ctf_local_artifacts",
            inputs=(
                InputField("challenge_id", "identifier", max_length=80),
                InputField("intake_id", "identifier"),
                InputField("planning_preview_id", "identifier"),
            ),
            capabilities=(
                "ctf_static_artifact_preflight",
                "ctf_static_artifact_analysis",
                "ctf_static_artifact_verification",
            ),
            execution_mode="existing_ctf_adapter",
            executor_ref="mythic_brain.ctf_static_artifact_workflow.run_ctf_static_artifact_workflow",
            implementation_status="implemented_bounded_adapter",
            objective="Produce a reproducible, hash-bound static inventory of the supplied CTF artifact set, identify supported file formats and bounded structural metadata, preserve source-linked strings and text hints with explicit truncation, and independently verify the report. Never execute supplied files, extract archives, contact external systems, scan targets or infer a challenge solution from incomplete evidence.",
            required_outputs=(
                "verified_artifact_inventory",
                "format_and_structure_observations",
                "source_linked_static_evidence",
                "coverage_and_limitation_report",
                "independently_verified_analysis_report",
            ),
            verification_checks=(
                "intake_and_planning_preview_integrity_valid",
                "all_analyzed_artifacts_match_preserved_sha256",
                "format_metadata_recomputed_from_source_bytes",
                "archive_members_listed_without_extraction",
                "no_artifact_execution_or_external_interaction",
                "all_observations_bind_to_source_offsets_or_lines",
                "report_reproduces_from_preserved_inputs",
            ),
            max_runtime_seconds=1800,
            max_input_bytes=100_000_000,
            max_artifacts=64,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_dynamic_paths_execution": TaskClass(
            task_class_id="ctf_dynamic_paths_execution",
            version=1,
            name="HTB Dynamic Paths Challenge Execution",
            description="One explicitly approved, single-session execution of the operator-spawned HTB Dynamic Paths instance.",
            scope_kind="operator_spawned_ctf_instance",
            inputs=(
                InputField("challenge_id", "identifier"),
                InputField("intake_id", "identifier"),
                InputField("planning_preview_id", "identifier"),
                InputField("host", "string", max_length=15),
                InputField("port", "identifier", max_length=5),
            ),
            capabilities=(
                "ctf_dynamic_paths_preflight",
                "ctf_dynamic_paths_session",
                "ctf_dynamic_paths_verification",
            ),
            execution_mode="existing_ctf_adapter",
            executor_ref="mythic_brain.ctf_workflow.run_ctf_execution_workflow",
            implementation_status="implemented_bounded_adapter",
            objective="Solve the operator-supplied HTB Dynamic Paths challenge using one bounded TCP session to the exact pinned spawned instance, preserve all execution evidence, and independently verify the result. No scanning, endpoint expansion, remote command execution or automatic replay.",
            required_outputs=(
                "verified_challenge_result",
                "bidirectional_session_transcript",
                "solver_snapshot",
                "execution_telemetry",
            ),
            verification_checks=(
                "intake_and_planning_preview_provenance_valid",
                "endpoint_matches_operator_spawned_instance",
                "exactly_one_remote_session",
                "all_100_rounds_accepted",
                "solver_and_transcript_hashes_valid",
                "flag_and_event_chain_independently_verified",
            ),
            max_runtime_seconds=600,
            max_input_bytes=2_000_000,
            max_artifacts=16,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_crypto_blessed_execution": TaskClass(
            task_class_id="ctf_crypto_blessed_execution",
            version=1,
            name="HTB crypto_blessed Challenge Execution",
            description="One explicitly approved, single-session execution of the operator-supplied HTB crypto_blessed instance.",
            scope_kind="operator_spawned_ctf_instance",
            inputs=(
                InputField("challenge_id", "identifier"),
                InputField("intake_id", "identifier"),
                InputField("planning_preview_id", "identifier"),
                InputField("host", "string", max_length=15),
                InputField("port", "identifier", max_length=5),
            ),
            capabilities=(
                "ctf_crypto_blessed_preflight",
                "ctf_crypto_blessed_session",
                "ctf_crypto_blessed_verification",
            ),
            execution_mode="existing_ctf_adapter",
            executor_ref="mythic_brain.ctf_crypto_workflow.run_crypto_blessed_workflow",
            implementation_status="implemented_bounded_adapter",
            objective="Analyze the preserved crypto_blessed challenge inputs and, only after explicit operator approval, execute one bounded session against the exact pinned spawned instance. Preserve the solver snapshot, result artifacts and telemetry, then independently verify the complete run. No scanning, endpoint expansion or automatic replay.",
            required_outputs=(
                "verified_challenge_result",
                "solver_snapshot",
                "execution_telemetry",
                "preserved_run_report",
            ),
            verification_checks=(
                "intake_archive_and_source_hashes_valid",
                "challenge_source_matches_reviewed_profile",
                "endpoint_matches_operator_spawned_instance",
                "exactly_one_remote_session",
                "solver_snapshot_and_result_hashes_valid",
                "telemetry_and_event_chain_independently_verified",
            ),
            max_runtime_seconds=600,
            max_input_bytes=2_000_000,
            max_artifacts=16,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_tunnelmadness_execution": TaskClass(
            task_class_id="ctf_tunnelmadness_execution",
            version=1,
            name="HTB TunnelMadness Reverse-Engineering Workflow",
            description="Static analysis of the pinned TunnelMadness ELF challenge followed by one explicitly approved session to the exact operator-spawned HTB instance.",
            scope_kind="operator_spawned_ctf_instance",
            inputs=(
                InputField("challenge_id", "identifier"),
                InputField("intake_id", "identifier"),
                InputField("planning_preview_id", "identifier"),
                InputField("host", "string", max_length=15),
                InputField("port", "identifier", max_length=5),
            ),
            capabilities=(
                "ctf_tunnelmadness_preflight",
                "ctf_tunnelmadness_analysis",
                "ctf_tunnelmadness_session",
                "ctf_tunnelmadness_verification",
            ),
            execution_mode="existing_ctf_adapter",
            executor_ref="mythic_brain.ctf_tunnelmadness_workflow.run_tunnelmadness_workflow",
            implementation_status="implemented_bounded_adapter",
            objective="Verify the exact preserved TunnelMadness ELF archive, statically parse the registered x86-64 binary and maze, derive a valid path without executing the binary, then only after explicit operator approval send movement input over one connection to the exact pinned spawned HTB endpoint. Preserve and independently verify the session evidence. No scanning, shell execution, endpoint expansion or automatic replay.",
            required_outputs=(
                "verified_elf_and_maze_analysis",
                "recomputed_movement_path",
                "single_session_transcript",
                "verified_challenge_result",
            ),
            verification_checks=(
                "intake_and_planning_preview_integrity_valid",
                "archive_member_and_binary_hash_match_registered_profile",
                "elf_sections_symbols_and_maze_table_valid",
                "route_recomputed_from_preserved_maze",
                "endpoint_matches_operator_spawned_instance",
                "exactly_one_tcp_session",
                "no_scanning_shell_or_automatic_replay",
                "transcript_flag_and_event_chain_independently_verified",
            ),
            max_runtime_seconds=1800,
            max_input_bytes=10_000_000,
            max_artifacts=8,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
        "ctf_router_web_firmware_analysis": TaskClass(
            task_class_id="ctf_router_web_firmware_analysis",
            version=1,
            name="HTB Router Web Firmware Analysis",
            description="Read-only, evidence-bound analysis of the supplied Router Web ARM firmware and embedded web application artifacts.",
            scope_kind="verified_local_intake",
            inputs=(
                InputField("intake_id", "identifier"),
                InputField("planning_preview_id", "identifier"),
            ),
            capabilities=(
                "ctf_router_web_firmware_preflight",
                "ctf_router_web_firmware_analysis",
                "ctf_router_web_firmware_verification",
            ),
            execution_mode="existing_ctf_adapter",
            executor_ref="mythic_brain.ctf_router_web_workflow.run_router_web_firmware_workflow",
            implementation_status="implemented_bounded_adapter",
            objective="Analyze only the preserved Router Web firmware intake using read-only filesystem inspection, preserve path/hash evidence, and independently verify the report. Firmware and scripts must not be executed; no network or remote target interaction is part of this task class.",
            required_outputs=(
                "firmware_artifact_inventory",
                "evidence_cited_static_analysis",
                "independently_verified_analysis_report",
            ),
            verification_checks=(
                "intake_and_planning_preview_integrity_valid",
                "archive_members_match_registered_router_web_profile",
                "ext2_and_device_tree_signatures_valid",
                "analysis_used_read_only_debugfs_only",
                "firmware_and_scripts_not_executed",
                "no_network_or_remote_target_interaction",
                "report_source_hashes_and_event_chain_independently_verified",
            ),
            max_runtime_seconds=600,
            max_input_bytes=128 * 1024 * 1024,
            max_artifacts=32,
            validation_status="unit_and_regression_tested_no_live_target_validation",
        ),
    }
)


def get_task_class(task_class_id: str) -> TaskClass:
    if not isinstance(task_class_id, str):
        raise TaskContractError("task class ID must be a string")
    try:
        return TASK_CLASSES[task_class_id]
    except KeyError as exc:
        raise TaskContractError(f"unsupported task class: {task_class_id}") from exc


def _normalize_inputs(task_class: TaskClass, inputs: Any) -> dict[str, Any]:
    if not isinstance(inputs, dict):
        raise TaskContractError("task inputs must be an object")
    if any(not isinstance(key, str) for key in inputs):
        raise TaskContractError("task input names must be strings")
    fields = {field.name: field for field in task_class.inputs}
    unknown = set(inputs) - set(fields)
    missing = {
        name for name, field in fields.items() if field.required and name not in inputs
    }
    if unknown:
        raise TaskContractError(f"unknown task input(s): {', '.join(sorted(unknown))}")
    if missing:
        raise TaskContractError(f"missing task input(s): {', '.join(sorted(missing))}")

    normalized: dict[str, Any] = {}
    for name, value in inputs.items():
        field = fields[name]
        if field.value_type in {"identifier", "string"}:
            if (
                not isinstance(value, str)
                or not value.strip()
                or len(value) > field.max_length
            ):
                raise TaskContractError(
                    f"{name} must be a non-empty string of at most {field.max_length} characters"
                )
            value = value.strip()
            if field.value_type == "identifier" and not _IDENTIFIER_RE.fullmatch(value):
                raise TaskContractError(
                    f"{name} must be a simple identifier/reference, not a path or URL"
                )
        elif field.value_type == "identifier_list":
            if not isinstance(value, list) or not 1 <= len(value) <= field.max_items:
                raise TaskContractError(
                    f"{name} must contain 1-{field.max_items} identifiers"
                )
            if any(
                not isinstance(item, str) or not _IDENTIFIER_RE.fullmatch(item)
                for item in value
            ):
                raise TaskContractError(
                    f"{name} contains an invalid identifier/reference"
                )
            if len(set(value)) != len(value):
                raise TaskContractError(f"{name} must not contain duplicate references")
            value = list(value)
        elif field.value_type == "boolean":
            if type(value) is not bool:
                raise TaskContractError(f"{name} must be a boolean")
        elif field.value_type == "private_ipv4":
            if not isinstance(value, str):
                raise TaskContractError(f"{name} must be one RFC1918 IPv4 address")
            try:
                address = ipaddress.ip_address(value.strip())
            except ValueError as exc:
                raise TaskContractError(
                    f"{name} must be one RFC1918 IPv4 address"
                ) from exc
            if (
                not isinstance(address, ipaddress.IPv4Address)
                or not any(address in network for network in _RFC1918_NETWORKS)
                or address.is_loopback
                or address.is_link_local
                or address.is_multicast
                or address.is_unspecified
                or address.is_reserved
            ):
                raise TaskContractError(
                    f"{name} must be one ordinary RFC1918 IPv4 host"
                )
            value = str(address)
        else:
            raise TaskContractError(
                f"registry contains an unsupported input type for {name}"
            )
        normalized[name] = value

    if (
        task_class.task_class_id == "service_inventory"
        and normalized.get("operator_authorized") is not True
    ):
        raise TaskContractError(
            "service inventory requires an explicit operator authorization attestation"
        )
    ctf_challenges = {
        "ctf_dynamic_paths_execution": "dynamic_paths",
        "ctf_crypto_blessed_execution": "crypto_blessed",
        "ctf_tunnelmadness_execution": "tunnelmadness",
    }
    if task_class.task_class_id in ctf_challenges:
        from .ctf_instance import CTFInstanceError, validate_ctf_endpoint

        challenge_id = ctf_challenges[task_class.task_class_id]
        if (
            normalized.get("challenge_id") != challenge_id
            or not str(normalized.get("port", "")).isdigit()
        ):
            raise TaskContractError(
                f"{challenge_id} contract must identify the registered challenge and one operator-supplied endpoint"
            )
        try:
            host, port = validate_ctf_endpoint(
                normalized.get("host"), int(normalized["port"])
            )
        except CTFInstanceError as exc:
            raise TaskContractError(str(exc)) from exc
        normalized["host"] = host
        normalized["port"] = str(port)
    return normalized


def _scope_for(task_class: TaskClass, inputs: dict[str, Any]) -> dict[str, Any]:
    if task_class.scope_kind == "verified_local_intake":
        return {"kind": task_class.scope_kind, "intake_id": inputs["intake_id"]}
    if task_class.scope_kind == "ctf_local_artifacts":
        return {
            "kind": task_class.scope_kind,
            "challenge_id": inputs["challenge_id"],
            "intake_id": inputs["intake_id"],
            "planning_preview_id": inputs["planning_preview_id"],
            "local_artifacts_only": True,
            "network_access": False,
            "code_execution": False,
            "archive_extraction": False,
        }
    if task_class.scope_kind == "python_local_sources":
        return {
            "kind": task_class.scope_kind,
            "intake_id": inputs["intake_id"],
            "planning_preview_id": inputs["planning_preview_id"],
            "python_sources_only": True,
            "network_access": False,
            "project_code_execution": False,
            "source_mutation": False,
            "dynamic_testing": False,
        }
    if task_class.scope_kind == "challenge_artifacts_only":
        return {
            "kind": task_class.scope_kind,
            "challenge_id": inputs["challenge_id"],
            "artifact_refs": inputs["artifact_refs"],
            "rules_ref": inputs["rules_ref"],
            "network_access": False,
        }
    if task_class.scope_kind == "program_documents_only":
        return {
            "kind": task_class.scope_kind,
            "program_id": inputs["program_id"],
            "policy_ref": inputs["policy_ref"],
            "asset_scope_ref": inputs["asset_scope_ref"],
            "evidence_refs": inputs["evidence_refs"],
            "active_testing": False,
        }
    if task_class.scope_kind == "single_private_lab_host":
        return {
            "kind": task_class.scope_kind,
            "target": inputs["target"],
            "operator_authorized": True,
            "network_access": True,
            "single_host_only": True,
        }
    if task_class.scope_kind == "operator_spawned_ctf_instance":
        return {
            "kind": task_class.scope_kind,
            "challenge_id": inputs["challenge_id"],
            "intake_id": inputs["intake_id"],
            "planning_preview_id": inputs["planning_preview_id"],
            "endpoint": {
                "host": inputs["host"],
                "port": int(inputs["port"]),
                "protocol": "TCP",
            },
            "connections": 1,
            "host_discovery": False,
            "port_scanning": False,
            "endpoint_expansion": False,
            "automatic_retry": False,
            "remote_command_execution": False,
        }
    raise TaskContractError(f"unsupported scope kind: {task_class.scope_kind}")


def _contract_body(
    task_class: TaskClass, inputs: dict[str, Any], task_id: str, created_at: str
) -> dict[str, Any]:
    return {
        "schema_version": TASK_CONTRACT_SCHEMA_VERSION,
        "task_id": task_id,
        "created_at": created_at,
        "task_class": {"id": task_class.task_class_id, "version": task_class.version},
        "objective": task_class.objective,
        "inputs": inputs,
        "scope": _scope_for(task_class, inputs),
        "capabilities": list(task_class.capabilities),
        "execution": {
            "mode": task_class.execution_mode,
            "executor_ref": task_class.executor_ref,
            "implementation_status": task_class.implementation_status,
            "validation_status": task_class.validation_status,
        },
        "resource_limits": {
            "max_runtime_seconds": task_class.max_runtime_seconds,
            "max_input_bytes": task_class.max_input_bytes,
            "max_artifacts": task_class.max_artifacts,
        },
        "approval": {
            "required": task_class.approval_required,
            "authority": "human_operator",
            "model_output_is_authorization": False,
            "contract_alone_authorizes_execution": False,
        },
        "required_outputs": list(task_class.required_outputs),
        "verification": {
            "required_checks": list(task_class.verification_checks),
            "all_checks_must_pass": True,
            "model_assertion_sufficient": False,
        },
        "state": "proposed",
    }


def create_task_envelope(
    task_class_id: str, *, inputs: dict[str, Any]
) -> dict[str, Any]:
    """Create a deterministic-policy task contract; this does not execute it."""
    task_class = get_task_class(task_class_id)
    normalized = _normalize_inputs(task_class, inputs)
    return _contract_body(
        task_class,
        normalized,
        f"task-{uuid.uuid4().hex}",
        datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    )


def validate_task_envelope(envelope: Any) -> dict[str, Any]:
    """Recompute every policy-owned field and reject altered scope/capabilities."""
    if not isinstance(envelope, dict):
        raise TaskContractError("task envelope must be an object")
    if set(envelope) != {
        "schema_version",
        "task_id",
        "created_at",
        "task_class",
        "objective",
        "inputs",
        "scope",
        "capabilities",
        "execution",
        "resource_limits",
        "approval",
        "required_outputs",
        "verification",
        "state",
    }:
        raise TaskContractError("task envelope has missing or unexpected fields")
    if (
        type(envelope.get("schema_version")) is not int
        or envelope.get("schema_version") != TASK_CONTRACT_SCHEMA_VERSION
    ):
        raise TaskContractError("task contract schema version is unsupported")
    task_id = envelope.get("task_id")
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
        raise TaskContractError("task ID is not MYTHIC-generated")
    created_at = envelope.get("created_at")
    if not isinstance(created_at, str):
        raise TaskContractError("task creation timestamp is invalid")
    try:
        timestamp = datetime.fromisoformat(created_at)
    except ValueError as exc:
        raise TaskContractError("task creation timestamp is invalid") from exc
    if timestamp.tzinfo is None:
        raise TaskContractError("task creation timestamp must include a timezone")
    task_class_ref = envelope.get("task_class")
    if not isinstance(task_class_ref, dict) or set(task_class_ref) != {"id", "version"}:
        raise TaskContractError("task class reference is invalid")
    task_class = get_task_class(task_class_ref.get("id"))
    if (
        type(task_class_ref.get("version")) is not int
        or task_class_ref.get("version") != task_class.version
    ):
        raise TaskContractError("task class version is unsupported")
    normalized = _normalize_inputs(task_class, envelope.get("inputs"))
    expected = _contract_body(task_class, normalized, task_id, created_at)
    if envelope != expected:
        raise TaskContractError(
            "task envelope differs from the registered policy contract"
        )
    return envelope


def registry_catalog() -> dict[str, Any]:
    """Return a JSON-safe read-only description of registered classes/capabilities."""
    return {
        "schema_version": TASK_CONTRACT_SCHEMA_VERSION,
        "task_classes": [
            {
                "id": item.task_class_id,
                "version": item.version,
                "name": item.name,
                "description": item.description,
                "objective": item.objective,
                "scope_kind": item.scope_kind,
                "input_schema": [
                    {
                        "name": field.name,
                        "type": field.value_type,
                        "required": field.required,
                        "max_length": (
                            field.max_length
                            if field.value_type in {"identifier", "string"}
                            else None
                        ),
                        "max_items": field.max_items or None,
                    }
                    for field in item.inputs
                ],
                "capabilities": list(item.capabilities),
                "execution_mode": item.execution_mode,
                "executor_ref": item.executor_ref,
                "implementation_status": item.implementation_status,
                "validation_status": item.validation_status,
                "approval_required": item.approval_required,
                "required_outputs": list(item.required_outputs),
                "verification_checks": list(item.verification_checks),
                "resource_limits": {
                    "max_runtime_seconds": item.max_runtime_seconds,
                    "max_input_bytes": item.max_input_bytes,
                    "max_artifacts": item.max_artifacts,
                },
            }
            for item in TASK_CLASSES.values()
        ],
        "capabilities": [
            {
                "id": item.capability_id,
                "description": item.description,
                "implementation_status": item.implementation_status,
                "validation_status": item.validation_status,
                "implementation_ref": item.implementation_ref,
                "network_access": item.network_access,
                "target_mutation": item.target_mutation,
                "operator_approval_required": item.operator_approval_required,
            }
            for item in CAPABILITIES.values()
        ],
    }


def validate_registry() -> None:
    """Fail fast if a code change creates dangling or inconsistent registry entries."""
    for key, task_class in TASK_CLASSES.items():
        if (
            key != task_class.task_class_id
            or type(task_class.version) is not int
            or task_class.version < 1
        ):
            raise TaskContractError("task registry key/version is inconsistent")
        if not task_class.capabilities or any(
            cap not in CAPABILITIES for cap in task_class.capabilities
        ):
            raise TaskContractError(
                f"task class {key} references an unknown capability"
            )
        if len(set(task_class.capabilities)) != len(task_class.capabilities):
            raise TaskContractError(f"task class {key} has duplicate capabilities")
        if task_class.scope_kind not in {
            "verified_local_intake",
            "challenge_artifacts_only",
            "program_documents_only",
            "single_private_lab_host",
            "operator_spawned_ctf_instance",
            "ctf_local_artifacts",
            "python_local_sources",
        }:
            raise TaskContractError(f"task class {key} has an unsupported scope kind")
        if task_class.execution_mode not in {
            "existing_static_planner",
            "contract_only",
            "existing_artex_adapter",
            "existing_ctf_adapter",
            "existing_local_read_only_adapter",
        }:
            raise TaskContractError(
                f"task class {key} has an unsupported execution mode"
            )
        if task_class.implementation_status not in {
            "planner_available_no_autonomous_executor",
            "contract_only_no_executor",
            "contract_only_no_active_testing_adapter",
            "implemented_bounded_adapter",
        }:
            raise TaskContractError(
                f"task class {key} has an unknown implementation status"
            )
        if task_class.validation_status not in {
            "not_implemented",
            "unit_and_regression_tested_no_autonomous_execution",
            "unit_and_regression_tested_no_live_tournament_validation",
            "unit_and_regression_tested_no_live_target_validation",
            "live_challenge_completed_and_independently_verified",
        }:
            raise TaskContractError(
                f"task class {key} has an unknown validation status"
            )
        if type(task_class.approval_required) is not bool:
            raise TaskContractError(f"task class {key} has invalid approval metadata")
        if (
            task_class.execution_mode == "contract_only"
            and task_class.executor_ref is not None
        ):
            raise TaskContractError(
                f"contract-only task class {key} cannot declare an executor"
            )
        if task_class.execution_mode != "contract_only" and not task_class.executor_ref:
            raise TaskContractError(
                f"task class {key} is missing its executor reference"
            )
        if len({field.name for field in task_class.inputs}) != len(task_class.inputs):
            raise TaskContractError(f"task class {key} has duplicate input names")
        for field in task_class.inputs:
            if (
                not _IDENTIFIER_RE.fullmatch(field.name)
                or field.value_type
                not in {
                    "identifier",
                    "string",
                    "identifier_list",
                    "boolean",
                    "private_ipv4",
                }
                or type(field.required) is not bool
                or type(field.max_length) is not int
                or field.max_length < 1
                or type(field.max_items) is not int
                or field.max_items < 0
                or (field.value_type == "identifier_list" and field.max_items < 1)
            ):
                raise TaskContractError(f"task class {key} has an invalid input schema")
        if any(
            CAPABILITIES[cap].target_mutation
            or (
                task_class.scope_kind
                in {"challenge_artifacts_only", "program_documents_only", "ctf_local_artifacts"}
                and CAPABILITIES[cap].network_access
            )
            for cap in task_class.capabilities
        ):
            raise TaskContractError(
                f"task class {key} exceeds its declared non-interactive scope"
            )
        if (
            any(
                CAPABILITIES[cap].operator_approval_required
                for cap in task_class.capabilities
            )
            and not task_class.approval_required
        ):
            raise TaskContractError(
                f"task class {key} omits required operator approval"
            )
        if min(
            task_class.max_runtime_seconds,
            task_class.max_input_bytes,
            task_class.max_artifacts,
        ) <= 0 or any(
            type(value) is not int
            for value in (
                task_class.max_runtime_seconds,
                task_class.max_input_bytes,
                task_class.max_artifacts,
            )
        ):
            raise TaskContractError(f"task class {key} has invalid resource limits")
        if (
            task_class.scope_kind == "single_private_lab_host"
            and not task_class.approval_required
        ):
            raise TaskContractError(
                "private lab inventory must require operator approval"
            )
    for key, capability in CAPABILITIES.items():
        if key != capability.capability_id:
            raise TaskContractError("capability registry key is inconsistent")
        if (
            capability.implementation_status == "contract_only"
            and capability.implementation_ref is not None
        ):
            raise TaskContractError(
                f"contract-only capability {key} cannot claim an implementation"
            )
        if capability.validation_status not in {
            "not_implemented",
            "unit_and_regression_tested",
            "unit_and_regression_tested_no_live_target_validation",
            "live_challenge_completed_and_independently_verified",
        }:
            raise TaskContractError(
                f"capability {key} has an unknown validation status"
            )
        if (
            capability.implementation_status != "contract_only"
            and not capability.implementation_ref
        ):
            raise TaskContractError(
                f"implemented capability {key} is missing its implementation reference"
            )
        if (
            capability.network_access or capability.target_mutation
        ) and not capability.operator_approval_required:
            raise TaskContractError(f"capability {key} requires operator approval")
        if any(
            type(value) is not bool
            for value in (
                capability.network_access,
                capability.target_mutation,
                capability.operator_approval_required,
            )
        ):
            raise TaskContractError(f"capability {key} has invalid effect metadata")


validate_registry()
