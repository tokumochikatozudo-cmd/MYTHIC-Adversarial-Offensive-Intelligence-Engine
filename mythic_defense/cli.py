"""MYTHIC authorized source-reconnaissance CLI and reproducible report writer."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from mythic_paths import private_data_root

from . import SCHEMA_VERSION, __version__
from .runner import SCANNER_NAMES, execute_scanner


def _default_output_root() -> Path:
    return private_data_root() / "reports"


def _inside(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _validate_paths(target_value: str, output_value: str | None) -> tuple[Path, Path]:
    requested_target = Path(target_value).expanduser()
    if str(requested_target).startswith("\\\\"):
        raise ValueError("Network/UNC paths are not accepted; use a local workspace")
    target = requested_target.resolve(strict=True)
    if not target.is_dir():
        raise ValueError("--path must point to an existing local directory")
    requested_output = (
        Path(output_value).expanduser() if output_value else _default_output_root()
    )
    if str(requested_output).startswith("\\\\"):
        raise ValueError(
            "Network/UNC report paths are not accepted; use a local directory"
        )
    output_root = requested_output
    output_root = output_root.resolve(strict=False)
    if _inside(output_root, target):
        raise ValueError("Report output must be outside the scanned workspace")
    return target, output_root


def _write_json(path: Path, value: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    payload = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    temporary.write_text(payload, encoding="utf-8")
    os.replace(temporary, path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return digest


def _write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(value, encoding="utf-8")
    os.replace(temporary, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _markdown_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"# MYTHIC Red-Team Source Reconnaissance — {report['project_label']}",
        "",
        f"- Scan ID: `{report['scan_id']}`",
        f"- Generated: `{report['generated_at']}`",
        f"- Mode: `{report['analysis_mode']}`",
        f"- Findings: **{summary['finding_count']}**",
        "- Human review: **required** (all findings begin as pending)",
        "",
        "## Severity summary",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for severity in ("critical", "high", "medium", "low", "unknown"):
        lines.append(
            f"| {severity.title()} | {summary['severity_counts'].get(severity, 0)} |"
        )
    lines.extend(
        [
            "",
            "## Scanner results",
            "",
            "| Scanner | Status | Findings | Version |",
            "|---|---|---:|---|",
        ]
    )
    for scanner in report["scanners"]:
        lines.append(
            f"| {scanner['scanner']} | {scanner['status']} | "
            f"{len(scanner.get('findings', []))} | {scanner.get('version') or 'not installed'} |"
        )
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings were returned by the selected scanners.")
    for finding in report["findings"]:
        evidence = finding["evidence"]
        location = evidence.get("path") or "workspace-level"
        if evidence.get("line_start"):
            location += f":{evidence['line_start']}"
            if (
                evidence.get("line_end")
                and evidence["line_end"] != evidence["line_start"]
            ):
                location += f"-{evidence['line_end']}"
        lines.extend(
            [
                f"### [{finding['severity'].upper()}] {finding['title']}",
                "",
                f"- Finding ID: `{finding['finding_id']}`",
                f"- Scanner: `{finding['scanner']} {finding['scanner_version']}`",
                f"- Location: `{location}`",
                f"- Confidence: `{finding['confidence']:.2f}`",
                f"- Verification: `{finding['verification_status']}`",
                f"- Human review: `{finding['human_review_status']}`",
            ]
        )
        if finding.get("affected_component"):
            component = finding["affected_component"]
            if finding.get("affected_version"):
                component += f" @ {finding['affected_version']}"
            lines.append(f"- Component: `{component}`")
        if finding.get("fixed_version"):
            lines.append(f"- Fixed version: `{finding['fixed_version']}`")
        if finding.get("weakness_ids"):
            lines.append(f"- CWE: {', '.join(finding['weakness_ids'])}")
        lines.extend(["", finding["description"] or evidence.get("message", ""), ""])
        if finding.get("remediation"):
            lines.extend([f"**Remediation:** {finding['remediation']}", ""])
        if finding.get("reviewed_at"):
            lines.append(f"- Reviewed at: `{finding['reviewed_at']}`")
        if finding.get("review_note"):
            lines.append(f"- Review note: {finding['review_note']}")
        for reference in finding.get("references", []):
            lines.append(f"- Reference: {reference}")
        lines.append("")
    lines.extend(
        [
            "---",
            "Scanner evidence is not a confirmed exploit or proof of impact. Verify each finding in its "
            "authorized context and record a human review before treating it as confirmed.",
            "",
        ]
    )
    return "\n".join(lines)


def run_assessment(
    target_value: str,
    output_value: str | None = None,
    scanners: Sequence[str] | None = None,
    timeout: int = 900,
) -> tuple[int, Path, dict[str, Any]]:
    target, output_root = _validate_paths(target_value, output_value)
    selected = list(dict.fromkeys(scanners or ("python-ast", "osv", "trivy")))
    if not selected or any(name not in SCANNER_NAMES for name in selected):
        raise ValueError(f"Choose scanners from: {', '.join(SCANNER_NAMES)}")
    if timeout < 15 or timeout > 3600:
        raise ValueError("--timeout must be between 15 and 3600 seconds")

    scan_id = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "-"
        + uuid.uuid4().hex[:8]
    )
    results: list[dict[str, Any]] = []
    finding_index: dict[str, dict[str, Any]] = {}
    for name in selected:
        result = execute_scanner(name, target, timeout)
        raw = result.pop("raw", None)
        if raw is not None:
            result["artifact"] = f"raw/{name}.redacted.json"
            result["_raw"] = raw
        for finding in result.get("findings", []):
            finding_index.setdefault(finding["finding_id"], finding)
        results.append(result)

    findings = sorted(
        finding_index.values(),
        key=lambda item: (
            {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}.get(
                item["severity"], 5
            ),
            item["evidence"].get("path") or "",
            item["finding_id"],
        ),
    )
    severity_counts = dict(Counter(item["severity"] for item in findings))
    summary: dict[str, Any] = {
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "scanner_count": len(results),
        "scanner_errors": sum(
            item["status"] in {"error", "missing_tool"} for item in results
        ),
    }
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mythic_defense_version": __version__,
        "scan_id": scan_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project_label": target.name or "local-workspace",
        "analysis_mode": "local_read_only",
        "network_policy": "scanner_database_updates_disabled; OSV offline mode; no target interaction",
        "human_review_required": True,
        "summary": summary,
        "scanners": [
            {key: value for key, value in item.items() if key != "_raw"}
            for item in results
        ],
        "findings": findings,
        "review_history": [],
    }

    report_dir = output_root / scan_id
    report_dir.mkdir(parents=True, exist_ok=False)
    for item in results:
        raw = item.pop("_raw", None)
        if raw is not None:
            raw_path = report_dir / "raw" / f"{item['scanner']}.redacted.json"
            item["artifact_sha256"] = _write_json(raw_path, raw)
    # Refresh scanner records after removing private in-memory artifact payloads.
    report["scanners"] = results
    _write_json(report_dir / "report.json", report)
    _write_json(
        report_dir / "findings.json",
        {
            "schema_version": SCHEMA_VERSION,
            "scan_id": scan_id,
            "findings": findings,
        },
    )
    _write_text(report_dir / "report.md", _markdown_report(report))
    return (2 if summary["scanner_errors"] else 0), report_dir, report


def review_finding(
    report_value: str,
    finding_id: str,
    review_status: str,
    verification_status: str | None = None,
    note: str | None = None,
) -> Path:
    """Record a human review in the report, findings export and append-only review history."""

    from .models import REVIEW_STATES, VERIFICATION_STATES
    from .normalize import redact_text

    requested_report = Path(report_value).expanduser()
    if requested_report.is_symlink():
        raise ValueError("Symbolic-link report paths are not accepted")
    report_path = requested_report.resolve(strict=True)
    if report_path.name.casefold() != "report.json":
        raise ValueError("--report must point to a generated report.json file")
    if review_status not in REVIEW_STATES:
        raise ValueError("Unsupported human review status")
    if (
        verification_status is not None
        and verification_status not in VERIFICATION_STATES
    ):
        raise ValueError("Unsupported verification status")
    if not finding_id or len(finding_id) > 80:
        raise ValueError("A valid finding ID is required")

    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings_path = report_path.parent / "findings.json"
    findings_document = json.loads(findings_path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(findings_document, dict):
        raise ValueError("Report files must contain JSON objects")
    if report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported report schema version")
    if report.get("scan_id") != findings_document.get("scan_id"):
        raise ValueError("Report and findings export scan IDs do not match")
    report_findings = report.get("findings")
    export_findings = findings_document.get("findings")
    if not isinstance(report_findings, list) or not isinstance(export_findings, list):
        raise ValueError("Report findings collections are invalid")

    matching_report = [
        item for item in report_findings if item.get("finding_id") == finding_id
    ]
    matching_export = [
        item for item in export_findings if item.get("finding_id") == finding_id
    ]
    if len(matching_report) != 1 or len(matching_export) != 1:
        raise ValueError("Finding ID must match exactly one entry in both report files")

    finding = matching_report[0]
    export_finding = matching_export[0]
    previous_review = finding.get("human_review_status", "pending")
    previous_verification = finding.get("verification_status", "not_verified")
    next_verification = verification_status or previous_verification
    reviewed_at = datetime.now(timezone.utc).isoformat()
    clean_note = redact_text(note.strip())[:2000] if note and note.strip() else None
    history_entry = {
        "finding_id": finding_id,
        "timestamp": reviewed_at,
        "previous_review_status": previous_review,
        "review_status": review_status,
        "previous_verification_status": previous_verification,
        "verification_status": next_verification,
        "note": clean_note,
    }

    for item in (finding, export_finding):
        item["human_review_status"] = review_status
        item["verification_status"] = next_verification
        item["reviewed_at"] = reviewed_at
        item["review_note"] = clean_note
    history = report.setdefault("review_history", [])
    if not isinstance(history, list):
        raise ValueError("Report review history is invalid")
    history.append(history_entry)

    _write_json(findings_path, findings_document)
    _write_json(report_path, report)
    _write_text(report_path.parent / "report.md", _markdown_report(report))
    return report_path.parent


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mythic assess", description="Read-only source and dependency reconnaissance for authorized red-team preparation"
    )
    parser.add_argument(
        "--path", required=True, help="Existing local source/dependency workspace"
    )
    parser.add_argument(
        "--output", help="Report directory outside the scanned workspace"
    )
    parser.add_argument(
        "--scanner",
        action="append",
        choices=SCANNER_NAMES,
        help="Scanner to run; repeat to select multiple (default: osv and trivy)",
    )
    parser.add_argument(
        "--timeout", type=int, default=900, help="Per-scanner timeout in seconds"
    )
    args = parser.parse_args(argv)
    try:
        code, report_dir, report = run_assessment(
            args.path, args.output, args.scanner, args.timeout
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"MYTHIC red-team source reconnaissance: {report['project_label']}")
    print(
        f"Findings: {report['summary']['finding_count']} | Scanners: {report['summary']['scanner_count']}"
    )
    for result in report["scanners"]:
        print(
            f"  {result['scanner']}: {result['status']} ({len(result.get('findings', []))} findings)"
        )
    print(f"Report: {report_dir / 'report.json'}")
    return code
