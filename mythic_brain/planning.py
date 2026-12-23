"""Deterministic, non-executing plan previews built from verified MYTHIC intake."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from mythic_paths import private_data_root
from typing import Any

from .intake import (
    MAX_FILES,
    MAX_TOTAL_ARCHIVE_MEMBERS,
    MAX_TOTAL_BYTES,
    IntakeError,
    load_intake,
)

PLAN_SCHEMA_VERSION = 1
PLANNER_POLICY_VERSION = "4D.1"
MAX_PLAN_TASKS = 24
MAX_PLAN_RECORD_BYTES = 8 * 1024 * 1024
MAX_PLAN_ARTIFACT_REFS = MAX_FILES + MAX_TOTAL_ARCHIVE_MEMBERS
PLAN_ID_PATTERN = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{10}")
PLAN_OBJECTIVE = (
    "Produce a human-reviewed, evidence-backed static defensive assessment "
    "of the supplied local artifacts."
)
PLAN_RECORD_FIELDS = frozenset(
    {
        "schema_version",
        "planner_policy_version",
        "plan_id",
        "created_at",
        "status",
        "approval_state",
        "execution_authorized",
        "intake_id",
        "intake_integrity_sha256",
        "intake_status",
        "intake_issues",
        "instruction_conflicts",
        "objective",
        "scope",
        "artifact_refs",
        "tasks",
        "task_count",
        "readiness",
        "resource_policy",
        "policy",
        "integrity_sha256",
    }
)

DOMAIN_TASKS: dict[str, dict[str, str]] = {
    "cryptography": {
        "capability": "cryptography_review",
        "title": "Review cryptographic design and key lifecycle",
        "purpose": "Statically assess algorithm selection, parameter handling, nonce and key lifecycle, error behavior, and documented assumptions.",
        "output": "Evidence-cited cryptographic design observations with unresolved assumptions clearly separated.",
    },
    "reverse_engineering": {
        "capability": "binary_format_and_static_analysis",
        "title": "Document binary structure and static evidence",
        "purpose": "Review supplied binary metadata and already-preserved static artifacts; document format boundaries and provenance without loading or executing binaries.",
        "output": "Static artifact inventory, format observations, and evidence provenance notes.",
    },
    "digital_forensics": {
        "capability": "digital_evidence_and_timeline_analysis",
        "title": "Assess forensic artifact provenance and timeline metadata",
        "purpose": "Review supplied forensic metadata, timestamps, source provenance, and consistency limits without contacting external systems or altering evidence.",
        "output": "Evidence provenance table, timeline caveats, and integrity observations.",
    },
    "programming": {
        "capability": "language_specific_code_review_and_testing",
        "title": "Map code structure and defensive control boundaries",
        "purpose": "Statically map modules, data flow, input validation, error handling, dependency boundaries, and existing test coverage.",
        "output": "Module map and evidence-cited defensive code-review observations.",
    },
    "web_security": {
        "capability": "secure_web_application_design_review",
        "title": "Review local web-application security design",
        "purpose": "Statically review authentication and authorization boundaries, request validation, output handling, session design, and security-control coverage in supplied source.",
        "output": "Trust-boundary map and evidence-cited secure-design observations.",
    },
    "data_analysis": {
        "capability": "data_quality_and_statistical_analysis",
        "title": "Assess local data quality and analytical reproducibility",
        "purpose": "Review supplied schemas, transformations, data lineage, missingness, and reproducibility metadata without exporting or modifying datasets.",
        "output": "Data-quality observations and reproducibility limitations.",
    },
}


class PlanError(ValueError):
    """Raised when a plan preview cannot be safely created or resumed."""


def _canonical_digest(value: dict[str, Any]) -> str:
    payload = {key: item for key, item in value.items() if key != "integrity_sha256"}
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _plan_store_default() -> Path:
    base = private_data_root()
    return Path(base) / "plans"


def _intake_store_default() -> Path:
    base = private_data_root()
    return Path(base) / "intake"


def _is_remote_path(path: Path) -> bool:
    raw = str(path)
    if raw.startswith(("\\\\", "//")):
        return True
    if os.name == "nt" and path.drive:
        try:
            import ctypes

            drive_root = path.drive + "\\"
            return ctypes.windll.kernel32.GetDriveTypeW(drive_root) == 4
        except (AttributeError, OSError):
            return False
    return False


def _path_has_link_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path.expanduser()))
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


def _safe_store_path(value: str | Path | None, default: Path, label: str) -> Path:
    candidate = Path(value).expanduser() if value is not None else default
    if _is_remote_path(candidate) or _path_has_link_component(candidate):
        raise PlanError(
            f"{label} must be a local path without symlink/junction components"
        )
    resolved = candidate.resolve(strict=False)
    if _is_remote_path(resolved):
        raise PlanError(f"{label} must be on a local filesystem")
    return resolved


def _task(
    task_id: str,
    capability: str,
    title: str,
    purpose: str,
    output: str,
    depends_on: list[str],
    *,
    status: str,
    priority: str,
    gate: str | None = None,
) -> dict[str, Any]:
    return {
        "task_id": task_id,
        "capability": capability,
        "title": title,
        "purpose": purpose,
        "expected_output": output,
        "depends_on": depends_on,
        "priority": priority,
        "status": status,
        "gate": gate,
        "execution_mode": "human_directed_static_review",
        "requires_code_execution": False,
        "requires_network_access": False,
        "requires_source_mutation": False,
    }


def _build_tasks(intake: dict[str, Any], gated: bool) -> list[dict[str, Any]]:
    active = "proposed" if not gated else "blocked"
    tasks: list[dict[str, Any]] = []
    tasks.append(
        _task(
            "P01",
            "intake_integrity_review",
            "Confirm intake scope and evidence completeness",
            "Review the verified intake summary, excluded entries, missing references, dependency observations, and operator-provided task scope before substantive analysis.",
            "Reviewed intake checklist with accepted scope and explicitly acknowledged gaps.",
            [],
            status="proposed",
            priority="P0",
        )
    )

    issues = list(intake.get("issues", []))
    conflicts = list(intake.get("instruction_conflicts", []))
    missing = list(intake.get("inventory", {}).get("missing_referenced_files", []))
    unresolved = list(
        intake.get("dependency_assessment", {}).get("unresolved_import_candidates", [])
    )
    if gated:
        gap_task = _task(
            "P02",
            "operator_gap_resolution",
            "Resolve or explicitly disposition intake gaps",
            "Determine whether missing inputs, exclusions, malformed metadata, unresolved dependency candidates, and contradictory instructions affect the requested review. Do not infer or fabricate absent evidence.",
            "Operator disposition for each intake issue and a corrected intake if required.",
            ["P01"],
            status="proposed",
            priority="P0",
            gate="Substantive review tasks remain blocked until a new or corrected intake passes review.",
        )
        gap_task["review_inputs"] = {
            "issues": issues,
            "instruction_conflicts": conflicts,
            "missing_referenced_files": missing,
            "unresolved_dependency_candidates": unresolved,
        }
        tasks.append(gap_task)
    gate_dependency = ["P02"] if gated else ["P01"]

    tasks.append(
        _task(
            "P03",
            "artifact_inventory_review",
            "Map preserved artifacts and repository boundaries",
            "Build a path- and hash-anchored map of preserved source files, manifests, archive members, and detected formats. Record what was excluded or not inspected.",
            "Artifact map with SHA-256 references, file roles, and coverage limitations.",
            gate_dependency,
            status=active,
            priority="P1",
            gate="Requires operator disposition of intake gaps." if gated else None,
        )
    )

    dependency = intake.get("dependency_assessment", {})
    if dependency or intake.get("inventory", {}).get("file_count", 0):
        tasks.append(
            _task(
                "P04",
                "dependency_and_build_review",
                "Review declared dependencies and build context",
                "Compare detected manifests, declared package names, static import candidates, and referenced manifest files. Treat unresolved imports as candidates, not confirmed missing packages; do not install dependencies.",
                "Dependency inventory, unresolved candidates, and build-context limitations.",
                ["P03"],
                status=active,
                priority="P1",
                gate="Requires operator disposition of intake gaps." if gated else None,
            )
        )

    domain_assessment = intake.get("domain_assessment", {})
    domains = domain_assessment.get("domains", [])
    domain_task_ids: list[str] = []
    for item in domains:
        domain = str(item.get("domain", ""))
        template = DOMAIN_TASKS.get(domain)
        if template is None:
            continue
        task_id = f"D{len(domain_task_ids) + 1:02d}"
        domain_task_ids.append(task_id)
        tasks.append(
            _task(
                task_id,
                template["capability"],
                template["title"],
                template["purpose"],
                template["output"],
                ["P03", "P04"]
                if any(t["task_id"] == "P04" for t in tasks)
                else ["P03"],
                status=active,
                priority="P2",
                gate="Requires operator disposition of intake gaps." if gated else None,
            )
        )
    if not domain_task_ids:
        task_id = "D01"
        domain_task_ids.append(task_id)
        tasks.append(
            _task(
                task_id,
                "general_static_review",
                "Perform a bounded general static review",
                "Review only the preserved local artifacts and document observable structure, defensive controls, provenance, and unknowns. Do not infer a specialist domain from insufficient signals.",
                "General static-review notes with explicit domain uncertainty.",
                ["P03"],
                status=active,
                priority="P2",
                gate="Requires operator disposition of intake gaps." if gated else None,
            )
        )

    dependency_ids = [task["task_id"] for task in tasks if task["task_id"] == "P04"]
    correlation_dependencies = domain_task_ids + dependency_ids
    tasks.append(
        _task(
            "P05",
            "cross_domain_evidence_correlation",
            "Correlate observations across review domains",
            "Compare specialist observations against the same artifact hashes and line/path provenance. Separate corroborated evidence, disagreement, assumptions, and unsupported hypotheses.",
            "Cross-domain evidence matrix with traceable sources and unresolved disagreements.",
            correlation_dependencies,
            status=active,
            priority="P3",
            gate="Requires operator disposition of intake gaps." if gated else None,
        )
    )
    tasks.append(
        _task(
            "P06",
            "human_evidence_validation",
            "Prepare the human verification and reporting handoff",
            "Check that each proposed observation has a source reference, that confidence and impact are not overstated, and that recommendations remain within the approved static-review scope.",
            "Human-review checklist and evidence-cited draft assessment; no finding is automatically accepted or verified.",
            ["P05"],
            status=active,
            priority="P4",
            gate="Requires operator disposition of intake gaps." if gated else None,
        )
    )
    if len(tasks) > MAX_PLAN_TASKS:
        raise PlanError("generated plan exceeds the configured task limit")
    return tasks


def _validate_task_graph(tasks: list[dict[str, Any]]) -> None:
    if not isinstance(tasks, list) or not tasks or len(tasks) > MAX_PLAN_TASKS:
        raise PlanError("plan task collection is invalid")
    identifiers = [item.get("task_id") for item in tasks if isinstance(item, dict)]
    if (
        len(identifiers) != len(tasks)
        or any(
            not isinstance(identifier, str)
            or not re.fullmatch(r"[A-Z]\d{2}", identifier)
            for identifier in identifiers
        )
        or len(set(identifiers)) != len(identifiers)
    ):
        raise PlanError("plan task identifiers are invalid or duplicated")
    seen: set[str] = set()
    for item in tasks:
        dependencies = item.get("depends_on")
        if not isinstance(dependencies, list) or any(
            not isinstance(dependency, str) or dependency not in seen
            for dependency in dependencies
        ):
            raise PlanError("plan task dependencies are not in valid topological order")
        if item.get("status") not in {"proposed", "blocked"}:
            raise PlanError("plan contains an unsupported task state")
        if (
            item.get("requires_code_execution") is not False
            or item.get("requires_network_access") is not False
            or item.get("requires_source_mutation") is not False
        ):
            raise PlanError("plan task violates the non-executing review policy")
        seen.add(str(item["task_id"]))


def _validate_intake_context(intake: dict[str, Any]) -> None:
    if intake.get("status") not in {
        "ready_for_planning_review",
        "incomplete",
        "needs_attention",
    }:
        raise PlanError("source intake has an unsupported readiness status")
    digest = intake.get("integrity_sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise PlanError("source intake integrity metadata is malformed")
    for field in ("issues", "instruction_conflicts"):
        value = intake.get(field)
        if not isinstance(value, list) or any(
            not isinstance(item, str) for item in value
        ):
            raise PlanError(f"source intake {field} collection is malformed")
    for field in (
        "inventory",
        "domain_assessment",
        "dependency_assessment",
        "policy",
        "assessment",
    ):
        if not isinstance(intake.get(field), dict):
            raise PlanError(f"source intake {field} object is malformed")
    domains = intake["domain_assessment"].get("domains")
    if not isinstance(domains, list) or any(
        not isinstance(item, dict) or not isinstance(item.get("domain"), str)
        for item in domains
    ):
        raise PlanError("source intake domain assessment is malformed")
    artifacts = intake.get("artifacts")
    if not isinstance(artifacts, list) or any(
        not isinstance(item, dict) for item in artifacts
    ):
        raise PlanError("source intake artifact inventory is malformed")
    if not isinstance(intake["inventory"].get("missing_referenced_files", []), list):
        raise PlanError("source intake missing-file inventory is malformed")
    candidates = intake["dependency_assessment"].get("unresolved_import_candidates", [])
    if not isinstance(candidates, list) or any(
        not isinstance(item, str) for item in candidates
    ):
        raise PlanError("source intake dependency candidates are malformed")
    policy = intake["policy"]
    if (
        policy.get("local_inputs_only") is not True
        or policy.get("read_only_source_handling") is not True
        or policy.get("code_execution") is not False
        or policy.get("network_access") is not False
        or policy.get("model_inference") is not False
        or policy.get("human_review_required") is not True
        or policy.get("intake_does_not_authorize_planning_or_execution") is not True
    ):
        raise PlanError("source intake does not satisfy MYTHIC's read-only policy")


def _artifact_references(intake: dict[str, Any]) -> list[dict[str, Any]]:
    references: list[dict[str, Any]] = []
    for artifact in intake.get("artifacts", []):
        if artifact.get("status") == "preserved":
            references.append(
                {
                    "relative_path": artifact.get("relative_path", ""),
                    "sha256": artifact.get("sha256", ""),
                    "blob": artifact.get("blob", ""),
                    "kind": "top_level_artifact",
                }
            )
        archive = artifact.get("archive", {})
        if not isinstance(archive, dict):
            raise PlanError("source intake archive inventory is malformed")
        members = archive.get("members", [])
        if not isinstance(members, list) or any(
            not isinstance(item, dict) for item in members
        ):
            raise PlanError("source intake archive member inventory is malformed")
        for member in members:
            if member.get("status") == "preserved":
                references.append(
                    {
                        "relative_path": member.get("name", ""),
                        "sha256": member.get("sha256", ""),
                        "blob": member.get("blob", ""),
                        "kind": "archive_member",
                    }
                )
    if len(references) > MAX_PLAN_ARTIFACT_REFS:
        raise PlanError("source intake exceeds the plan artifact-reference limit")
    for item in references:
        blob_path = Path(item["blob"]) if isinstance(item["blob"], str) else Path("..")
        if (
            not isinstance(item["relative_path"], str)
            or not isinstance(item["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
            or blob_path.is_absolute()
            or ".." in blob_path.parts
        ):
            raise PlanError(
                "source intake contains an invalid preserved-artifact reference"
            )
    return references


def _plan_scope(
    intake: dict[str, Any], artifact_refs: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "source": "verified_local_intake_only",
        "artifact_count": len(artifact_refs),
        "domains": [
            item.get("domain")
            for item in intake.get("domain_assessment", {}).get("domains", [])
        ],
        "primary_domain": intake.get("domain_assessment", {}).get(
            "primary_domain", "undetermined"
        ),
        "complexity_heuristic": intake.get("assessment", {}).get("complexity"),
        "uncertainty_heuristic": intake.get("assessment", {}).get("uncertainty"),
        "missing_referenced_files": list(
            intake.get("inventory", {}).get("missing_referenced_files", [])
        ),
        "unresolved_dependency_candidates": list(
            intake.get("dependency_assessment", {}).get(
                "unresolved_import_candidates", []
            )
        ),
    }


def _plan_policy() -> dict[str, bool]:
    return {
        "local_artifacts_only": True,
        "static_review_only": True,
        "no_agent_started": True,
        "no_scanner_started": True,
        "no_model_invoked": True,
        "no_artex_task_created": True,
        "no_execution_or_target_interaction": True,
        "plan_is_proposal_not_authorization": True,
    }


def _resource_policy() -> dict[str, int | bool]:
    return {
        "input_bytes_ceiling": MAX_TOTAL_BYTES,
        "artifact_count_ceiling": MAX_PLAN_ARTIFACT_REFS,
        "task_count_ceiling": MAX_PLAN_TASKS,
        "model_inference_required": False,
        "code_execution_allowed": False,
        "network_access_allowed": False,
        "source_mutation_allowed": False,
        "dynamic_testing_allowed": False,
    }


def create_plan(
    intake_id: str,
    *,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Create a persisted static-review plan preview from a verified intake."""
    try:
        verified_intake_store = _safe_store_path(
            intake_store_root, _intake_store_default(), "intake store"
        )
        intake = load_intake(intake_id, store_root=verified_intake_store)
    except IntakeError as exc:
        raise PlanError(f"source intake could not be verified: {exc}") from exc

    _validate_intake_context(intake)

    store = _safe_store_path(plan_store_root, _plan_store_default(), "plan store")
    store.mkdir(parents=True, exist_ok=True)

    issues = list(intake.get("issues", []))
    gated = intake.get("status") != "ready_for_planning_review" or bool(issues)
    tasks = _build_tasks(intake, gated)
    _validate_task_graph(tasks)

    artifact_refs = _artifact_references(intake)

    plan_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:10]
    record: dict[str, Any] = {
        "schema_version": PLAN_SCHEMA_VERSION,
        "planner_policy_version": PLANNER_POLICY_VERSION,
        "plan_id": plan_id,
        "created_at": datetime.now(UTC).isoformat(),
        "status": "needs_operator_review" if gated else "proposed_for_human_review",
        "approval_state": "not_approved",
        "execution_authorized": False,
        "intake_id": intake_id,
        "intake_integrity_sha256": intake["integrity_sha256"],
        "intake_status": intake.get("status"),
        "intake_issues": issues,
        "instruction_conflicts": list(intake.get("instruction_conflicts", [])),
        "objective": PLAN_OBJECTIVE,
        "scope": _plan_scope(intake, artifact_refs),
        "artifact_refs": artifact_refs,
        "tasks": tasks,
        "task_count": len(tasks),
        "readiness": {
            "substantive_review_ready": not gated,
            "operator_disposition_required": gated,
            "blocking_issues": issues,
            "human_review_required": True,
        },
        "resource_policy": _resource_policy(),
        "policy": _plan_policy(),
    }
    record["integrity_sha256"] = _canonical_digest(record)
    destination = store / "records" / f"{plan_id}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        if _path_has_link_component(destination.parent):
            raise PlanError("plan record directory contains a symlink/junction")
        destination.parent.resolve(strict=True).relative_to(store.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise PlanError(
            "plan record directory resolves outside the plan store"
        ) from exc
    temporary = destination.with_name(f".{plan_id}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    record["record_path"] = str(destination)
    return record


def load_plan(
    plan_id: str,
    *,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Load a plan only after verifying its own and its source intake's integrity."""
    if not PLAN_ID_PATTERN.fullmatch(plan_id):
        raise PlanError("invalid plan ID")
    store = _safe_store_path(plan_store_root, _plan_store_default(), "plan store")
    path = store / "records" / f"{plan_id}.json"
    try:
        if _path_has_link_component(path):
            raise PlanError("plan store or record path is not a safe local path")
        path.resolve(strict=True).relative_to(store.resolve(strict=True))
        if path.stat().st_size > MAX_PLAN_RECORD_BYTES:
            raise PlanError("saved plan exceeds the record size limit")
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise PlanError(f"cannot load plan record: {type(exc).__name__}") from exc
    if not isinstance(record, dict) or record.get("plan_id") != plan_id:
        raise PlanError("saved plan has an invalid structure or ID")
    if set(record) != PLAN_RECORD_FIELDS:
        raise PlanError("saved plan fields do not match the supported schema")
    if (
        type(record.get("schema_version")) is not int
        or record.get("schema_version") != PLAN_SCHEMA_VERSION
    ):
        raise PlanError("saved plan schema version is unsupported")
    if record.get("planner_policy_version") != PLANNER_POLICY_VERSION:
        raise PlanError(
            "saved plan was generated by a different planning-policy version"
        )
    created_at = record.get("created_at")
    if not isinstance(created_at, str):
        raise PlanError("saved plan timestamp is malformed")
    try:
        parsed_created_at = datetime.fromisoformat(created_at)
    except ValueError as exc:
        raise PlanError("saved plan timestamp is malformed") from exc
    if (
        parsed_created_at.utcoffset() is None
        or parsed_created_at.utcoffset().total_seconds() != 0
    ):
        raise PlanError("saved plan timestamp must include a UTC offset")
    if record.get("objective") != PLAN_OBJECTIVE:
        raise PlanError(
            "saved plan objective does not match the static-review contract"
        )
    digest = record.get("integrity_sha256")
    if not isinstance(digest, str) or not hmac.compare_digest(
        digest, _canonical_digest(record)
    ):
        raise PlanError("saved plan failed its integrity check")
    _validate_task_graph(record.get("tasks", []))
    if record.get("status") not in {
        "proposed_for_human_review",
        "needs_operator_review",
    }:
        raise PlanError("saved plan has an unsupported readiness state")
    if record.get("task_count") != len(record["tasks"]):
        raise PlanError("saved plan task count does not match its task collection")
    if (
        record.get("execution_authorized") is not False
        or record.get("approval_state") != "not_approved"
    ):
        raise PlanError("saved plan contains an invalid authorization state")
    if record.get("policy") != _plan_policy():
        raise PlanError("saved plan policy does not match the non-executing contract")
    if record.get("resource_policy") != _resource_policy():
        raise PlanError("saved plan resource policy does not match the current limits")
    try:
        verified_intake_store = _safe_store_path(
            intake_store_root, _intake_store_default(), "intake store"
        )
        intake = load_intake(
            str(record.get("intake_id", "")), store_root=verified_intake_store
        )
    except IntakeError as exc:
        raise PlanError(f"source intake could not be re-verified: {exc}") from exc
    if not hmac.compare_digest(
        str(record.get("intake_integrity_sha256", "")),
        str(intake.get("integrity_sha256", "")),
    ):
        raise PlanError("source intake changed since this plan was created")
    _validate_intake_context(intake)
    expected_gate = intake.get("status") != "ready_for_planning_review" or bool(
        intake.get("issues")
    )
    expected_status = (
        "needs_operator_review" if expected_gate else "proposed_for_human_review"
    )
    if record.get("status") != expected_status:
        raise PlanError("saved plan readiness does not match its source intake")
    if record.get("artifact_refs") != _artifact_references(intake):
        raise PlanError("saved plan artifact references do not match the source intake")
    if record.get("scope") != _plan_scope(intake, record["artifact_refs"]):
        raise PlanError("saved plan scope does not match the source intake")
    if record.get("tasks") != _build_tasks(intake, expected_gate):
        raise PlanError(
            "saved plan tasks do not match the deterministic planning policy"
        )
    if (
        record.get("intake_status") != intake.get("status")
        or record.get("intake_issues") != intake.get("issues")
        or record.get("instruction_conflicts") != intake.get("instruction_conflicts")
        or record.get("readiness")
        != {
            "substantive_review_ready": not expected_gate,
            "operator_disposition_required": expected_gate,
            "blocking_issues": intake.get("issues"),
            "human_review_required": True,
        }
    ):
        raise PlanError(
            "saved plan readiness metadata does not match the source intake"
        )
    record["record_path"] = str(path)
    return record
