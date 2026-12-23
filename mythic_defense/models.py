"""Validated, scanner-independent finding and evidence records."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any

SEVERITIES = {"unknown", "low", "medium", "high", "critical"}
REVIEW_STATES = {"pending", "accepted", "rejected", "needs_investigation"}
VERIFICATION_STATES = {
    "not_verified",
    "reproduced",
    "not_reproducible",
    "fixed",
    "not_applicable",
}


@dataclass(frozen=True, slots=True)
class Evidence:
    """A bounded pointer to scanner-produced evidence; never an LLM-authored proof."""

    kind: str
    path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    source_id: str | None = None
    message: str = ""
    snippet: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in {
            "code",
            "dependency",
            "configuration",
            "secret",
            "unknown",
        }:
            raise ValueError(f"Unsupported evidence kind: {self.kind}")
        if self.line_start is not None and self.line_start < 1:
            raise ValueError("line_start must be positive")
        if self.line_end is not None and self.line_end < 1:
            raise ValueError("line_end must be positive")
        if self.line_start and self.line_end and self.line_end < self.line_start:
            raise ValueError("line_end cannot precede line_start")
        if self.path and (
            self.path.startswith(("/", "\\"))
            or re.match(r"^[A-Za-z]:", self.path) is not None
            or ".." in PurePosixPath(self.path.replace("\\", "/")).parts
        ):
            raise ValueError(
                "Evidence paths must remain relative to the scanned workspace"
            )


@dataclass(frozen=True, slots=True)
class Finding:
    """Canonical finding with provenance and an explicit human-review lifecycle."""

    finding_id: str
    title: str
    description: str
    severity: str
    confidence: float
    scanner: str
    scanner_version: str
    detected_at: str
    evidence: Evidence
    affected_component: str | None = None
    affected_version: str | None = None
    fixed_version: str | None = None
    weakness_ids: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    impact: str | None = None
    remediation: str | None = None
    source_database: str | None = None
    source_database_version: str | None = None
    verification_status: str = "not_verified"
    human_review_status: str = "pending"

    def __post_init__(self) -> None:
        if not self.finding_id or len(self.finding_id) > 80:
            raise ValueError("finding_id must be present and at most 80 characters")
        if not self.title.strip():
            raise ValueError("Finding title cannot be empty")
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unsupported severity: {self.severity}")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        if self.human_review_status not in REVIEW_STATES:
            raise ValueError("Invalid human_review_status")
        if self.verification_status not in VERIFICATION_STATES:
            raise ValueError("Invalid verification_status")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_finding(
    *,
    scanner: str,
    scanner_version: str,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: float,
    evidence: Evidence,
    affected_component: str | None = None,
    affected_version: str | None = None,
    fixed_version: str | None = None,
    weakness_ids: tuple[str, ...] = (),
    references: tuple[str, ...] = (),
    impact: str | None = None,
    remediation: str | None = None,
    source_database: str | None = None,
    source_database_version: str | None = None,
) -> Finding:
    """Create a stable identifier from provenance and location, not mutable prose alone."""

    identity = {
        "scanner": scanner,
        "rule_id": rule_id,
        "path": evidence.path,
        "line_start": evidence.line_start,
        "component": affected_component,
        "version": affected_version,
    }
    digest = hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:24]
    return Finding(
        finding_id=f"MYTHIC-{digest}",
        title=title[:300],
        description=description[:12000],
        severity=severity if severity in SEVERITIES else "unknown",
        confidence=max(0.0, min(1.0, confidence)),
        scanner=scanner,
        scanner_version=scanner_version or "unknown",
        detected_at=datetime.now(timezone.utc).isoformat(),
        evidence=evidence,
        affected_component=affected_component,
        affected_version=affected_version,
        fixed_version=fixed_version,
        weakness_ids=tuple(dict.fromkeys(weakness_ids)),
        references=tuple(dict.fromkeys(references)),
        impact=impact[:4000] if impact else None,
        remediation=remediation[:4000] if remediation else None,
        source_database=source_database,
        source_database_version=source_database_version,
    )
