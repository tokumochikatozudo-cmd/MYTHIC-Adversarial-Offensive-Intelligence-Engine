"""Deterministic local evidence adapters shared by both reasoning components."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mythic_defense.ast_scanner import scan_python_tree

MAX_MODEL_EVIDENCE_FINDINGS = 50


def run_python_ast_evidence(workspace: Path) -> dict[str, Any]:
    """Run MYTHIC's local Python AST checks and return bounded, path-relative evidence.

    This parses Python source only. It does not import or execute repository code, and
    scanner matches remain unverified pattern detections rather than confirmed findings.
    """
    root = workspace.resolve(strict=True)
    result = scan_python_tree(root)
    raw_findings = result.get("findings", [])
    if not isinstance(raw_findings, list):
        raise TypeError(
            "MYTHIC Python AST scanner returned an invalid findings collection"
        )

    findings: list[dict[str, Any]] = []
    for item in raw_findings[:MAX_MODEL_EVIDENCE_FINDINGS]:
        if not isinstance(item, dict):
            continue
        evidence = item.get("evidence")
        if not isinstance(evidence, dict):
            evidence = {}
        findings.append(
            {
                "finding_id": str(item.get("finding_id", "")),
                "rule_id": str(evidence.get("source_id", "")),
                "title": str(item.get("title", "")),
                "description": str(item.get("description", "")),
                "severity": str(item.get("severity", "unknown")),
                "confidence": item.get("confidence"),
                "path": str(evidence.get("path", "")),
                "line_start": evidence.get("line_start"),
                "line_end": evidence.get("line_end"),
                "cwe": list(item.get("weakness_ids", [])),
                "verification_status": str(
                    item.get("verification_status", "not_verified")
                ),
                "human_review_status": str(item.get("human_review_status", "pending")),
            }
        )

    return {
        "scanner": "MYTHIC Python AST",
        "scanner_version": result.get("version", "unknown"),
        "status": result.get("status", "unknown"),
        "scanned_files": int(result.get("scanned_files", 0)),
        "parse_errors": int(result.get("parse_errors", 0)),
        "oversized_files_skipped": int(result.get("oversized_files_skipped", 0)),
        "finding_count": len(raw_findings),
        "findings_included": len(findings),
        "truncated": len(raw_findings) > len(findings),
        "verification": "pattern_matches_only; human_review_required",
        "findings": findings,
    }
