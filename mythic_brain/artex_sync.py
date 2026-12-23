"""Import ARTEX findings into MYTHIC's canonical, human-reviewed report format.

The source system's verification and triage claims are preserved as provenance,
but never copied into MYTHIC's own review/verification state. Imported records
always begin pending and unverified.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mythic_defense import SCHEMA_VERSION, __version__
from mythic_defense.cli import _default_output_root, _markdown_report, _write_json, _write_text
from mythic_defense.models import Evidence, make_finding
from mythic_defense.normalize import redact_text, sanitize_raw

from .artex_adapter import ArtexClient, ArtexError

MAX_IMPORTED_ASSETS = 100
MAX_IMPORT_WARNINGS = 50


def _text(value: Any, maximum: int = 12_000) -> str:
    if value is None:
        return ""
    return redact_text(str(value)).strip()[:maximum]


def _severity(value: Any) -> str:
    normalized = str(value or "").strip().casefold()
    return normalized if normalized in {"critical", "high", "medium", "low"} else "unknown"


def normalize_artex_finding(item: dict[str, Any], *, scanner_version: str) -> dict[str, Any]:
    """Convert one ARTEX DTO without treating its verification as MYTHIC verification."""
    external_id = _text(item.get("finding_id") or item.get("id"), 80)
    if not external_id:
        raise ValueError("ARTEX finding is missing both finding_id and id")

    vulnclass = _text(item.get("vulnclass"), 200)
    name = _text(item.get("name"), 300)
    title = name or vulnclass or f"ARTEX finding {external_id}"
    summary = _text(item.get("summary"), 4_000)
    raw_evidence = item.get("evidence")
    if isinstance(raw_evidence, str):
        evidence_text = _text(raw_evidence, 12_000)
    elif raw_evidence is None:
        evidence_text = ""
    else:
        evidence_text = _text(
            json.dumps(sanitize_raw(raw_evidence), ensure_ascii=False, sort_keys=True),
            12_000,
        )
    description = summary or evidence_text or "ARTEX recorded a finding without a summary."
    severity = _severity(item.get("severity"))
    task_id = _text(item.get("task_id"), 80)
    task_description = _text(item.get("task_description"), 500)
    external_status = _text(item.get("status"), 80)
    external_report_state = _text(item.get("report_state"), 80)
    external_verification = _text(item.get("verification_status"), 80)
    verification_note = _text(item.get("verification_note"), 2_000)
    counterevidence = _text(item.get("counterevidence"), 2_000)
    confidence_rationale = _text(item.get("confidence_rationale"), 2_000)
    assets_raw = item.get("assets")
    assets = []
    if isinstance(assets_raw, list):
        for asset in assets_raw[:MAX_IMPORTED_ASSETS]:
            if not isinstance(asset, dict):
                continue
            assets.append(
                {
                    "id": _text(asset.get("id"), 80),
                    "type": _text(asset.get("type"), 80),
                    "label": _text(asset.get("label"), 500),
                }
            )

    evidence = Evidence(
        kind="unknown",
        source_id=f"ARTEX:{external_id}",
        message=summary[:2_000],
        snippet=evidence_text or None,
    )
    finding = make_finding(
        scanner="artex",
        scanner_version=scanner_version,
        rule_id=external_id,
        title=title,
        description=description,
        severity=severity,
        # ARTEX's list DTO does not supply a calibrated confidence probability.
        # 0.50 is only a schema placeholder, explicitly labelled as unrated below.
        confidence=0.50,
        evidence=evidence,
    ).to_dict()

    finding.update(
        {
            "confidence_note": (
                "ARTEX did not supply a calibrated confidence probability in its finding-list API; "
                "0.50 is a schema placeholder, not a MYTHIC confidence assessment."
            ),
            "external_source": {
                "system": "ARTEX",
                "finding_id": external_id,
                "node_id": _text(item.get("id"), 80),
                "task_id": task_id,
                "task_description": task_description,
                "status": external_status,
                "report_state": external_report_state,
                "verification_status": external_verification,
                "verification_note": verification_note,
                "counterevidence": counterevidence,
                "confidence_rationale": confidence_rationale,
                "poe_level": item.get("poe_level") if isinstance(item.get("poe_level"), int) else None,
                "traffic_count": item.get("traffic_count") if isinstance(item.get("traffic_count"), int) else 0,
                "evidence_version": item.get("evidence_version") if isinstance(item.get("evidence_version"), int) else None,
                "report_evidence_version": item.get("report_evidence_version") if isinstance(item.get("report_evidence_version"), int) else None,
                "report_stale": item.get("report_stale") is True,
                "assets": assets,
                "timestamp": _text(item.get("ts"), 100),
            },
            # MYTHIC's independent review lifecycle always begins closed to trust.
            "verification_status": "not_verified",
            "human_review_status": "pending",
        }
    )
    return finding


def run_artex_sync(
    client: ArtexClient,
    *,
    output_root: str | Path | None = None,
    scanner_version: str = "v0.7.2",
) -> tuple[int, Path, dict[str, Any]]:
    """Read ARTEX's task/finding indexes and write a normal MYTHIC review package."""
    findings_result = client.findings()
    tasks_result = client.tasks()
    if not isinstance(findings_result, dict) or not isinstance(tasks_result, dict):
        raise ArtexError("ARTEX returned an unexpected task/findings index")

    source_items = findings_result.get("items")
    if not isinstance(source_items, list):
        raise ArtexError("ARTEX findings snapshot has no items collection")
    total = findings_result.get("total")
    retrieved = findings_result.get("retrieved")
    complete = findings_result.get("complete") is True
    if type(total) is not int or type(retrieved) is not int or retrieved != len(source_items):
        raise ArtexError("ARTEX findings snapshot has inconsistent pagination metadata")

    tasks = tasks_result.get("tasks")
    if not isinstance(tasks, list):
        raise ArtexError("ARTEX task index has no tasks collection")
    task_index = {
        str(item.get("id")): item
        for item in tasks
        if isinstance(item, dict) and item.get("id") is not None
    }

    imported: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen_external_ids: set[str] = set()
    if not complete:
        warnings.append(
            f"ARTEX findings snapshot is incomplete: retrieved {retrieved} of {total}; "
            "the import cap or a changing source collection may have prevented a full snapshot."
        )
    for index, source_item in enumerate(source_items):
        if not isinstance(source_item, dict):
            if len(warnings) < MAX_IMPORT_WARNINGS:
                warnings.append(f"Skipped malformed finding at API index {index}.")
            continue
        external_id = _text(source_item.get("finding_id") or source_item.get("id"), 80)
        if external_id and external_id in seen_external_ids:
            if len(warnings) < MAX_IMPORT_WARNINGS:
                warnings.append(f"Skipped duplicate ARTEX finding ID {external_id}.")
            continue
        try:
            finding = normalize_artex_finding(source_item, scanner_version=scanner_version)
        except (TypeError, ValueError) as exc:
            if len(warnings) < MAX_IMPORT_WARNINGS:
                warnings.append(f"Skipped ARTEX finding at API index {index}: {redact_text(str(exc))[:200]}")
            continue
        external_id = finding["external_source"]["finding_id"]
        seen_external_ids.add(external_id)
        linked_task_id = finding["external_source"].get("task_id")
        if linked_task_id and linked_task_id in task_index:
            task = task_index[linked_task_id]
            finding["external_source"]["task_name"] = _text(task.get("name"), 200)
            finding["external_source"]["task_status"] = _text(task.get("status"), 80)
            finding["external_source"]["task_target_gate"] = task.get("target_gate") is True
            finding["external_source"]["task_turbo"] = task.get("turbo") is True
        imported.append(finding)

    generated_at = datetime.now(timezone.utc).isoformat()
    scan_id = "ARTEX-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    severity_counts: dict[str, int] = {}
    for finding in imported:
        severity = finding["severity"]
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    root = Path(output_root).expanduser() if output_root is not None else _default_output_root()
    root = root.resolve(strict=False)
    report_dir = root / scan_id
    report_dir.mkdir(parents=True, exist_ok=False)

    raw_snapshot = sanitize_raw(
        {
            "source": "ARTEX",
            "source_version": scanner_version,
            "findings": findings_result,
            "tasks": tasks_result,
        }
    )
    raw_hash = _write_json(report_dir / "raw" / "artex-snapshot.redacted.json", raw_snapshot)
    scanner_status = "completed" if complete and not warnings else "partial"
    scanner_record = {
        "scanner": "ARTEX",
        "status": scanner_status,
        "version": scanner_version,
        "finding_count": len(imported),
        "findings": imported,
        "source_total": total,
        "source_retrieved": retrieved,
        "source_complete": complete,
        "artifact": "raw/artex-snapshot.redacted.json",
        "artifact_sha256": raw_hash,
    }
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mythic_defense_version": __version__,
        "scan_id": scan_id,
        "generated_at": generated_at,
        "project_label": "ARTEX findings import",
        "analysis_mode": "external_source_import",
        "network_policy": "authenticated_loopback_api_read_only; no target interaction or task execution during sync",
        "human_review_required": True,
        "summary": {
            "finding_count": len(imported),
            "severity_counts": severity_counts,
            "scanner_count": 1,
            "scanner_errors": 0 if complete and not warnings else 1,
        },
        "source": {
            "system": "ARTEX",
            "version": scanner_version,
            "api_origin": client.base_url,
            "findings_total": total,
            "findings_retrieved": retrieved,
            "findings_imported": len(imported),
            "findings_complete": complete,
            "task_count": len(task_index),
        },
        "import_warnings": warnings,
        "scanners": [scanner_record],
        "findings": imported,
        "review_history": [],
    }

    _write_json(report_dir / "report.json", report)
    _write_json(
        report_dir / "findings.json",
        {"schema_version": SCHEMA_VERSION, "scan_id": scan_id, "findings": imported},
    )
    _write_text(report_dir / "report.md", _markdown_report(report))
    exit_code = 0 if complete and not warnings else 2
    return exit_code, report_dir, report

