"""Deterministic, offline defensive review of preserved Python project sources."""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path, PurePosixPath
from typing import Any

from mythic_paths import private_data_root

from mythic_defense.ast_scanner import (
    MAX_SCAN_FILES,
    MAX_SCAN_TOTAL_BYTES,
    MAX_SOURCE_BYTES,
    SCANNER_VERSION,
    scan_python_sources,
)

from .intake import (
    IntakeError,
    _store_root_default,
    _verify_blob,
    load_intake,
)
from .planning import PlanError, load_plan

ADAPTER_ID = "python_project_static_review"
ADAPTER_VERSION = 1
REPORT_SCHEMA_VERSION = 1
MAX_REPORT_BYTES = 8 * 1024 * 1024
_WORKFLOW_ID_RE = re.compile(r"^wf-[0-9a-f]{32}$")
_NONBLOCKING_PYTHON_REVIEW_ADVISORIES = frozenset(
    {
        "python_import_dependencies_not_declared",
        "dependency_manifest_not_detected",
    }
)


class PythonProjectReviewError(RuntimeError):
    """A local Python source review cannot safely proceed or verify."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _safe_relative_path(value: Any) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 1024:
        return None
    normalized = value.replace("\\", "/")
    path = PurePosixPath(normalized)
    if (
        path.is_absolute()
        or ".." in path.parts
        or re.match(r"^[A-Za-z]:", normalized)
        or not path.parts
    ):
        return None
    return path.as_posix()


def _is_link(path: Path) -> bool:
    junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(junction and junction())


def _has_link_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            if _is_link(current):
                return True
        except OSError:
            return True
    return False


def _review_root(workflow_id: str) -> Path:
    if not isinstance(workflow_id, str) or not _WORKFLOW_ID_RE.fullmatch(workflow_id):
        raise PythonProjectReviewError("invalid Python project review workflow ID")
    root = Path(private_data_root()) / "python-project-reviews" / workflow_id
    if _has_link_component(root):
        raise PythonProjectReviewError("Python project report store contains a symlink or junction")
    return root


def _read_json(path: Path) -> dict[str, Any]:
    if _has_link_component(path) or not path.is_file():
        raise PythonProjectReviewError("saved Python project report is missing or linked")
    try:
        if path.stat().st_size > MAX_REPORT_BYTES:
            raise PythonProjectReviewError("saved Python project report exceeds its size limit")
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise PythonProjectReviewError("saved Python project report cannot be parsed") from exc
    if not isinstance(value, dict):
        raise PythonProjectReviewError("saved Python project report has an invalid root")
    return value


def _write_json_once(path: Path, value: dict[str, Any]) -> None:
    root = path.parent
    if _has_link_component(root):
        raise PythonProjectReviewError("Python project report directory contains a link or junction")
    root.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path):
        raise PythonProjectReviewError("Python project report destination is linked")
    raw = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    if path.exists():
        existing = _read_json(path)
        if existing != value:
            raise PythonProjectReviewError("an immutable Python project report already exists with different content")
        return
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _load_inputs(
    intake_id: str, planning_preview_id: str
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    try:
        intake = load_intake(intake_id)
        plan = load_plan(planning_preview_id)
    except (IntakeError, PlanError, OSError, ValueError) as exc:
        raise PythonProjectReviewError(
            "preserved project intake or planning preview failed integrity validation"
        ) from exc

    intake_issues = intake.get("issues", [])
    if not isinstance(intake_issues, list) or any(
        not isinstance(issue, str) for issue in intake_issues
    ):
        raise PythonProjectReviewError("intake advisory list is malformed")
    advisory_only = bool(intake_issues) and set(intake_issues).issubset(
        _NONBLOCKING_PYTHON_REVIEW_ADVISORIES
    )
    intake_acceptable = (
        intake.get("status") == "ready_for_planning_review" and not intake_issues
    ) or (intake.get("status") == "incomplete" and advisory_only)
    plan_acceptable = (
        plan.get("status") == "proposed_for_human_review" and not intake_issues
    ) or (
        plan.get("status") == "needs_operator_review"
        and advisory_only
        and plan.get("intake_issues") == intake_issues
    )
    if (
        not intake_acceptable
        or plan.get("intake_id") != intake_id
        or plan.get("intake_integrity_sha256") != intake.get("integrity_sha256")
        or not plan_acceptable
        or plan.get("execution_authorized") is not False
        or plan.get("scope", {}).get("source") != "verified_local_intake_only"
    ):
        raise PythonProjectReviewError(
            "Python project review requires a complete, matching local intake and non-authorizing review plan"
        )
    policy = plan.get("resource_policy", {})
    if any(
        policy.get(key) is not False
        for key in (
            "code_execution_allowed",
            "network_access_allowed",
            "dynamic_testing_allowed",
            "source_mutation_allowed",
        )
    ):
        raise PythonProjectReviewError(
            "planning preview does not preserve the required offline read-only policy"
        )

    plan_refs = {
        (item.get("relative_path"), item.get("sha256"), item.get("kind"))
        for item in plan.get("artifact_refs", [])
        if isinstance(item, dict)
    }
    source_groups: dict[str, str] = {}
    for artifact in intake.get("artifacts", []):
        if isinstance(artifact, dict) and isinstance(artifact.get("source"), str):
            source = artifact["source"]
            if source not in source_groups:
                source_groups[source] = f"input-{len(source_groups) + 1:02d}"
    multiple_sources = len(source_groups) > 1
    sources: list[dict[str, Any]] = []
    for artifact in intake.get("artifacts", []):
        if not isinstance(artifact, dict):
            raise PythonProjectReviewError("intake contains a malformed artifact record")
        if artifact.get("status") == "preserved":
            relative = _safe_relative_path(artifact.get("relative_path"))
            if relative and PurePosixPath(relative).suffix.casefold() == ".py":
                sha = artifact.get("sha256")
                size = artifact.get("size_bytes")
                if (relative, sha, "top_level_artifact") not in plan_refs:
                    raise PythonProjectReviewError(
                        "planning preview does not bind a preserved Python source artifact"
                    )
                input_label = source_groups.get(str(artifact.get("source")), "input-01")
                sources.append(
                    {
                        "path": f"{input_label}/{relative}" if multiple_sources else relative,
                        "sha256": sha,
                        "size_bytes": size,
                        "blob": artifact.get("blob"),
                        "kind": "top_level_artifact",
                    }
                )

        archive = artifact.get("archive", {})
        if not isinstance(archive, dict):
            raise PythonProjectReviewError("intake contains a malformed archive inventory")
        for member in archive.get("members", []):
            if not isinstance(member, dict) or member.get("status") != "preserved":
                continue
            relative_member = _safe_relative_path(member.get("name"))
            if not relative_member or PurePosixPath(relative_member).suffix.casefold() != ".py":
                continue
            sha = member.get("sha256")
            if (relative_member, sha, "archive_member") not in plan_refs:
                raise PythonProjectReviewError(
                    "planning preview does not bind a preserved Python archive member"
                )
            input_label = source_groups.get(str(artifact.get("source")), "input-01")
            archive_label = _safe_relative_path(artifact.get("relative_path")) or "archive"
            source_path = (
                f"{input_label}/{archive_label}!/{relative_member}"
                if multiple_sources
                else f"{archive_label}!/{relative_member}"
            )
            if not any(
                ref_path == relative_member and ref_sha == sha
                for ref_path, ref_sha, _kind in plan_refs
            ):
                raise PythonProjectReviewError("Python archive member reference is not bound to its plan")
            sources.append(
                {
                    "path": source_path,
                    "sha256": sha,
                    "size_bytes": member.get("declared_size"),
                    "blob": member.get("blob"),
                    "kind": "preserved_archive_member",
                }
            )

    sources.sort(key=lambda item: item["path"].casefold())
    if len(sources) > 4096:
        raise PythonProjectReviewError("intake Python source inventory exceeds its hard count ceiling")
    if not sources:
        raise PythonProjectReviewError(
            "no preserved .py source files were found; this profile reviews Python source only"
        )
    return intake, plan, sources


def _source_manifest_and_bytes(
    sources: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[tuple[str, bytes]], dict[str, int]]:
    store = _store_root_default().resolve(strict=True)
    manifest: list[dict[str, Any]] = []
    data: list[tuple[str, bytes]] = []
    counters = {
        "oversized_files_skipped": 0,
        "files_skipped_by_total_byte_limit": 0,
        "omitted_files_by_file_limit": 0,
    }
    total_bytes = 0
    for index, item in enumerate(sources):
        relative = item["path"]
        size = item.get("size_bytes")
        digest = item.get("sha256")
        blob = item.get("blob")
        if (
            type(size) is not int
            or size < 0
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(blob, str)
        ):
            raise PythonProjectReviewError("preserved Python source metadata is malformed")

        state = "ready_to_scan"
        if index >= MAX_SCAN_FILES:
            state = "file_count_limit"
            counters["omitted_files_by_file_limit"] += 1
        elif size > MAX_SOURCE_BYTES:
            state = "file_size_limit"
            counters["oversized_files_skipped"] += 1
        elif total_bytes + size > MAX_SCAN_TOTAL_BYTES:
            state = "total_byte_limit"
            counters["files_skipped_by_total_byte_limit"] += 1
        else:
            _verify_blob(store, blob, digest, size)
            blob_path = (store / blob).resolve(strict=True)
            blob_path.relative_to(store)
            raw = blob_path.read_bytes()
            if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
                raise PythonProjectReviewError("preserved Python source blob changed during review")
            data.append((relative, raw))
            total_bytes += size

        manifest.append(
            {
                "path": relative,
                "sha256": digest,
                "size_bytes": size,
                "kind": item.get("kind"),
                "scan_status": state,
            }
        )
    return manifest, data, counters


def preflight_python_project_review(
    intake_id: str, planning_preview_id: str
) -> dict[str, Any]:
    intake, plan, sources = _load_inputs(intake_id, planning_preview_id)
    manifest, _data, counters = _source_manifest_and_bytes(sources)
    source_manifest_sha256 = _sha(manifest)
    return {
        "schema_version": 1,
        "adapter_id": f"{ADAPTER_ID}_preflight",
        "adapter_version": ADAPTER_VERSION,
        "intake_id": intake_id,
        "intake_integrity_sha256": intake["integrity_sha256"],
        "planning_preview_id": planning_preview_id,
        "planning_preview_integrity_sha256": plan["integrity_sha256"],
        "source_file_count": len(sources),
        "source_manifest_sha256": source_manifest_sha256,
        "intake_advisories": list(intake.get("issues", [])),
        "operator_acknowledgement_required": bool(intake.get("issues")),
        "scan_limits": {
            "max_files": MAX_SCAN_FILES,
            "max_total_bytes": MAX_SCAN_TOTAL_BYTES,
            "max_file_bytes": MAX_SOURCE_BYTES,
        },
        "coverage_limits": counters,
        "network_access": False,
        "source_mutation": False,
        "project_code_executed": False,
    }


def _build_analysis_report(
    intake_id: str, planning_preview_id: str, workflow_id: str
) -> dict[str, Any]:
    intake, plan, sources = _load_inputs(intake_id, planning_preview_id)
    manifest, source_data, external_limits = _source_manifest_and_bytes(sources)
    scan = scan_python_sources(
        source_data,
        max_files=MAX_SCAN_FILES,
        max_total_bytes=MAX_SCAN_TOTAL_BYTES,
        max_file_bytes=MAX_SOURCE_BYTES,
    )
    # Normalize tuple-backed dataclass fields to their persisted JSON arrays
    # before hashing/reproduction; verification compares the exact stored form.
    scan = json.loads(json.dumps(scan, ensure_ascii=False))
    scan["source_files_provided"] = len(sources)
    for key, value in external_limits.items():
        scan[key] = max(scan.get(key, 0), value)
    if any(external_limits.values()):
        scan["status"] = "completed_with_limits"
    preserved_top_level = [
        item
        for item in intake.get("artifacts", [])
        if isinstance(item, dict) and item.get("status") == "preserved"
    ]
    non_python_top_level = sum(
        1
        for item in preserved_top_level
        if PurePosixPath(str(item.get("relative_path", ""))).suffix.casefold() != ".py"
    )
    preserved_archive_members: list[dict[str, Any]] = []
    for artifact in preserved_top_level:
        archive = artifact.get("archive", {})
        if not isinstance(archive, dict):
            continue
        preserved_archive_members.extend(
            member
            for member in archive.get("members", [])
            if isinstance(member, dict) and member.get("status") == "preserved"
        )
    non_python_archive_members = sum(
        1
        for member in preserved_archive_members
        if PurePosixPath(str(member.get("name", ""))).suffix.casefold() != ".py"
    )
    input_coverage = {
        "preserved_top_level_artifact_count": len(preserved_top_level),
        "preserved_non_python_top_level_artifacts_not_scanned": non_python_top_level,
        "preserved_archive_member_count": len(preserved_archive_members),
        "preserved_non_python_archive_members_not_scanned": non_python_archive_members,
        "intake_skipped_entry_count": len(intake.get("skipped_entries", [])),
        "dependency_or_manifest_advisories": list(intake.get("issues", [])),
        "advisory_effect": "Static source review does not resolve runtime dependencies or prove project buildability.",
    }
    policy = {
        "network_access": False,
        "source_mutation": False,
        "project_code_executed": False,
        "project_code_imported": False,
        "dynamic_testing": False,
        "scanner": "stdlib_ast_only",
    }
    report: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "adapter_id": ADAPTER_ID,
        "adapter_version": ADAPTER_VERSION,
        "task_class_id": "python_project_static_review",
        "workflow_id": workflow_id,
        "intake_id": intake_id,
        "intake_integrity_sha256": intake["integrity_sha256"],
        "planning_preview_id": planning_preview_id,
        "planning_preview_integrity_sha256": plan["integrity_sha256"],
        "intake_advisories": list(intake.get("issues", [])),
        "source_manifest": manifest,
        "source_manifest_sha256": _sha(manifest),
        "scanner": scan,
        "input_coverage": input_coverage,
        "policy": policy,
        "human_review_required": True,
        "interpretation": (
            "AST rule matches are static indicators only. They do not establish reachability, "
            "attacker control, exploitability, severity in context, or impact. The rules match "
            "direct syntax patterns only; imports/aliases, indirect calls, variable propagation, "
            "interprocedural flow and runtime reachability are not analyzed. The absence of a "
            "finding is not evidence that the project is safe. Human review is required."
        ),
    }
    report["report_sha256"] = _sha(report)
    return report


def analyze_python_project_review(
    intake_id: str, planning_preview_id: str, workflow_id: str
) -> dict[str, Any]:
    report = _build_analysis_report(intake_id, planning_preview_id, workflow_id)
    report_path = _review_root(workflow_id) / "report.json"
    _write_json_once(report_path, report)
    return {
        "status": report["scanner"]["status"],
        "workflow_id": workflow_id,
        "report_path": str(report_path),
        "report_sha256": report["report_sha256"],
        "source_file_count": report["scanner"]["source_files_provided"],
        "scanned_files": report["scanner"]["scanned_files"],
        "finding_count": report["scanner"]["finding_count"],
        "coverage_limits": {
            key: report["scanner"].get(key, 0)
            for key in (
                "parse_errors",
                "oversized_files_skipped",
                "ast_node_limit_files",
                "omitted_files_by_file_limit",
                "files_skipped_by_total_byte_limit",
            )
        },
        "network_access": False,
        "source_mutation": False,
        "project_code_executed": False,
    }


def verify_python_project_review(workflow_id: str) -> dict[str, Any]:
    report_path = _review_root(workflow_id) / "report.json"
    report = _read_json(report_path)
    intake_id = report.get("intake_id")
    planning_preview_id = report.get("planning_preview_id")
    if not isinstance(intake_id, str) or not isinstance(planning_preview_id, str):
        raise PythonProjectReviewError("saved Python project report lacks its intake/plan binding")
    reproduced = _build_analysis_report(intake_id, planning_preview_id, workflow_id)
    if report != reproduced:
        raise PythonProjectReviewError(
            "saved Python project report differs from independent AST reproduction"
        )
    if report.get("report_sha256") != _sha(
        {key: value for key, value in report.items() if key != "report_sha256"}
    ):
        raise PythonProjectReviewError("saved Python project report digest is invalid")
    return {
        "status": "independently_verified_python_source_review",
        "workflow_id": workflow_id,
        "report_sha256": report["report_sha256"],
        "source_manifest_sha256": report["source_manifest_sha256"],
        "scanned_files": report["scanner"]["scanned_files"],
        "finding_count": report["scanner"]["finding_count"],
        "source_artifacts_valid": True,
        "independent_reproduction_valid": True,
        "event_chain_validated_by_supervisor": False,
        "network_access": False,
        "source_mutation": False,
        "project_code_executed": False,
        "human_review_required": True,
    }


def python_project_report_path(workflow_id: str) -> Path:
    """Return the validated immutable report path for the registered workflow."""
    return _review_root(workflow_id) / "report.json"


def load_python_project_review_summary(workflow_id: str) -> dict[str, Any]:
    """Load the validated, user-displayable summary from an immutable review report."""
    report = _read_json(python_project_report_path(workflow_id))
    scanner = report.get("scanner", {})
    if not isinstance(scanner, dict):
        raise PythonProjectReviewError("Python project report has a malformed scanner summary")
    return {
        "report_path": str(python_project_report_path(workflow_id)),
        "source_file_count": scanner.get("source_files_provided", 0),
        "scanned_files": scanner.get("scanned_files", 0),
        "finding_count": scanner.get("finding_count", 0),
        "scanner_status": scanner.get("status", "unknown"),
        "coverage_limits": {
            key: scanner.get(key, 0)
            for key in (
                "parse_errors",
                "oversized_files_skipped",
                "ast_node_limit_files",
                "omitted_files_by_file_limit",
                "files_skipped_by_total_byte_limit",
                "findings_truncated",
            )
        },
        "input_coverage": report.get("input_coverage", {}),
        "intake_advisories": list(report.get("intake_advisories", [])),
        "human_review_required": report.get("human_review_required") is True,
    }
