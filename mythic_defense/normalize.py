"""Deterministic normalizers for Semgrep JSON, SARIF, OSV-Scanner and Trivy."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .models import Evidence, Finding, make_finding

_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)


def redact_text(value: str) -> str:
    """Remove common credential shapes before snippets or scanner artifacts are persisted."""

    value = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        value,
        flags=re.IGNORECASE | re.DOTALL,
    )
    patterns = (
        (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_ACCESS_KEY]"),
        (r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b", "[REDACTED_GITHUB_TOKEN]"),
        (r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", "[REDACTED_GITHUB_TOKEN]"),
        (r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "[REDACTED_SLACK_TOKEN]"),
        (
            r"(?i)(\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|secret)\b\s*[:=]\s*[\"']?)[A-Za-z0-9_./+=:-]{10,}",
            r"\1[REDACTED]",
        ),
    )
    for pattern, replacement in patterns:
        value = re.sub(pattern, replacement, value)
    return value[:12000]


def sanitize_raw(value: Any, key: str = "") -> Any:
    """Recursively sanitize scanner JSON; sensitive fields are omitted from stored artifacts."""

    sensitive = {
        "match",
        "secret",
        "secretvalue",
        "privatekey",
        "password",
        "passwd",
        "authorization",
        "credential",
        "credentials",
        "token",
        "tokenvalue",
        "accesstoken",
        "clientsecret",
        "apikey",
        "secretkey",
        "content",
        "snippet",
        "code",
    }
    normalized_key = re.sub(r"[^a-z0-9]", "", key.casefold())
    if normalized_key in sensitive:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): sanitize_raw(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_raw(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value))


def _text(value: Any, limit: int = 12000) -> str:
    if value is None:
        return ""
    return redact_text(str(value))[:limit]


def _severity(value: Any) -> str:
    raw = str(value or "unknown").strip().casefold()
    aliases = {
        "error": "high",
        "warning": "medium",
        "note": "low",
        "info": "low",
        "informational": "low",
        "moderate": "medium",
        "negligible": "low",
    }
    if raw in aliases:
        return aliases[raw]
    if raw in {"low", "medium", "high", "critical"}:
        return raw
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return "unknown"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def _confidence(value: Any, default: float = 0.7) -> float:
    if isinstance(value, (int, float)):
        return max(0.0, min(1.0, float(value)))
    labels = {"high": 0.9, "medium": 0.7, "low": 0.45}
    return labels.get(str(value or "").casefold(), default)


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list):
        values = value
    else:
        values = []
    return tuple(_text(item, 1000) for item in values if isinstance(item, (str, int)))


def _cwes(*values: Any) -> tuple[str, ...]:
    found: list[str] = []

    def visit(value: Any) -> None:
        if isinstance(value, str):
            found.extend(match.upper() for match in _CWE_RE.findall(value))
        elif isinstance(value, dict):
            for nested in value.values():
                visit(nested)
        elif isinstance(value, list):
            for nested in value:
                visit(nested)

    for item in values:
        visit(item)
    return tuple(dict.fromkeys(found))


def _relative_path(raw_path: Any, root: Path) -> str | None:
    if not raw_path:
        return None
    raw = unquote(str(raw_path).replace("\\", "/"))
    if raw.startswith("file://"):
        raw = urlparse(raw).path
    if os.name == "nt" and re.match(r"^/[A-Za-z]:/", raw):
        raw = raw[1:]
    candidate = Path(raw)
    windows_absolute = re.match(r"^[A-Za-z]:/", raw) is not None
    if windows_absolute and os.name != "nt":
        return None
    if raw.startswith("/") and os.name == "nt" and not candidate.is_absolute():
        return None
    if not candidate.is_absolute():
        candidate = root / raw.lstrip("/")
    try:
        return candidate.resolve(strict=False).relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return None


def _safe_urls(value: Any) -> tuple[str, ...]:
    urls = _strings(value)
    return tuple(url for url in urls if _URL_RE.match(url))


def normalize_semgrep(data: dict[str, Any], root: Path, version: str) -> list[Finding]:
    findings: list[Finding] = []
    for result in data.get("results") or []:
        extra = result.get("extra") or {}
        metadata = extra.get("metadata") or {}
        start = (result.get("start") or {}).get("line")
        end = (result.get("end") or {}).get("line")
        path = _relative_path(result.get("path"), root)
        rule_id = _text(result.get("check_id") or "semgrep.unknown", 300)
        message = _text(extra.get("message") or rule_id)
        snippet = _text(extra.get("lines")) or None
        evidence = Evidence(
            kind="code",
            path=path,
            line_start=start if isinstance(start, int) else None,
            line_end=end if isinstance(end, int) else None,
            source_id=rule_id,
            message=message,
            snippet=snippet,
        )
        findings.append(
            make_finding(
                scanner="semgrep",
                scanner_version=version,
                rule_id=rule_id,
                title=_text(metadata.get("shortDescription") or rule_id, 300),
                description=message,
                severity=_severity(extra.get("severity")),
                confidence=_confidence(metadata.get("confidence")),
                evidence=evidence,
                weakness_ids=_cwes(metadata),
                references=_safe_urls(metadata.get("references")),
                impact=_text(metadata.get("impact")) or None,
                remediation=_text(extra.get("fix")) or None,
            )
        )
    return findings


def normalize_sarif(data: dict[str, Any], root: Path, version: str) -> list[Finding]:
    findings: list[Finding] = []
    for run in data.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        scanner = _text(driver.get("name") or "sarif", 80).casefold()
        tool_version = _text(driver.get("version") or version, 80)
        rules = {r.get("id"): r for r in driver.get("rules") or [] if r.get("id")}
        for result in run.get("results") or []:
            rule_id = _text(result.get("ruleId") or "sarif.unknown", 300)
            rule = rules.get(result.get("ruleId"), {})
            props = rule.get("properties") or {}
            result_props = result.get("properties") or {}
            locations = result.get("locations") or []
            physical = (locations[0].get("physicalLocation") or {}) if locations else {}
            artifact = physical.get("artifactLocation") or {}
            region = physical.get("region") or {}
            path = _relative_path(artifact.get("uri"), root)
            message = _text((result.get("message") or {}).get("text") or rule_id)
            level = result.get("level") or props.get("level")
            score = result_props.get("security-severity") or props.get(
                "security-severity"
            )
            severity = _severity(score if score is not None else level)
            start = region.get("startLine")
            end = region.get("endLine")
            evidence = Evidence(
                kind="code",
                path=path,
                line_start=start if isinstance(start, int) else None,
                line_end=end if isinstance(end, int) else None,
                source_id=rule_id,
                message=message,
            )
            description = (rule.get("fullDescription") or {}).get("text") or message
            title = (rule.get("shortDescription") or {}).get("text") or rule_id
            findings.append(
                make_finding(
                    scanner=scanner,
                    scanner_version=tool_version,
                    rule_id=rule_id,
                    title=_text(title, 300),
                    description=_text(description),
                    severity=severity,
                    confidence=_confidence(
                        result_props.get("confidence") or props.get("confidence")
                    ),
                    evidence=evidence,
                    weakness_ids=_cwes(props, result_props),
                    references=_safe_urls(props.get("helpUri"))
                    + _safe_urls(props.get("references")),
                    remediation=_text((rule.get("help") or {}).get("text")) or None,
                )
            )
    return findings


def normalize_osv(data: dict[str, Any], root: Path, version: str) -> list[Finding]:
    findings: list[Finding] = []
    for result in data.get("results") or []:
        source = result.get("source") or {}
        path = _relative_path(source.get("path"), root)
        for package_result in result.get("packages") or []:
            package = package_result.get("package") or {}
            name = _text(package.get("name") or "unknown-package", 500)
            installed = _text(package.get("version"), 120) or None
            ecosystem = _text(package.get("ecosystem"), 100)
            group_severity: dict[str, str] = {}
            for group in package_result.get("groups") or []:
                group_level = _severity(group.get("max_severity"))
                for grouped_id in _strings(group.get("ids")) + _strings(
                    group.get("aliases")
                ):
                    if group_level != "unknown":
                        group_severity[grouped_id.casefold()] = group_level
            for vulnerability in package_result.get("vulnerabilities") or []:
                vuln_id = _text(vulnerability.get("id") or "OSV-UNKNOWN", 200)
                aliases = _strings(vulnerability.get("aliases"))
                canonical_id = next(
                    (a for a in aliases if a.upper().startswith("CVE-")), None
                )
                canonical_id = (
                    canonical_id
                    or next((a for a in aliases if a.upper().startswith("GHSA-")), None)
                    or vuln_id
                )
                details = _text(
                    vulnerability.get("details") or vulnerability.get("summary")
                )
                summary = _text(vulnerability.get("summary") or vuln_id, 300)
                db_specific = vulnerability.get("database_specific") or {}
                severity_value: Any = db_specific.get("severity")
                if not severity_value:
                    severity_value = next(
                        (
                            group_severity[key.casefold()]
                            for key in (vuln_id, *aliases)
                            if key.casefold() in group_severity
                        ),
                        None,
                    )
                if not severity_value:
                    severities = vulnerability.get("severity") or []
                    severity_value = next(
                        (
                            s.get("score")
                            for s in severities
                            if s.get("type", "").casefold().startswith("cvss")
                            and isinstance(s.get("score"), str)
                            and not s["score"].startswith("CVSS:")
                        ),
                        None,
                    )
                refs = tuple(
                    _text(ref.get("url"), 1000)
                    for ref in vulnerability.get("references") or []
                    if isinstance(ref, dict) and _URL_RE.match(str(ref.get("url", "")))
                )
                fixed_versions: list[str] = []
                for affected in vulnerability.get("affected") or []:
                    for rng in affected.get("ranges") or []:
                        if rng.get("type") not in (None, "ECOSYSTEM"):
                            continue
                        for event in rng.get("events", []):
                            if event.get("fixed"):
                                fixed_versions.append(str(event["fixed"]))
                evidence = Evidence(
                    kind="dependency",
                    path=path,
                    source_id=canonical_id,
                    message=f"{ecosystem}:{name}@{installed or 'unknown'} ({canonical_id})",
                )
                findings.append(
                    make_finding(
                        scanner="osv-scanner",
                        scanner_version=version,
                        rule_id=canonical_id,
                        title=summary,
                        description=details,
                        severity=_severity(severity_value),
                        confidence=0.85,
                        evidence=evidence,
                        affected_component=f"{ecosystem}:{name}",
                        affected_version=installed,
                        fixed_version=", ".join(dict.fromkeys(fixed_versions)) or None,
                        weakness_ids=_cwes(vulnerability),
                        references=refs,
                        remediation=(
                            f"Upgrade to a fixed version: {', '.join(dict.fromkeys(fixed_versions))}"
                            if fixed_versions
                            else None
                        ),
                        source_database="OSV.dev",
                    )
                )
    return findings


def normalize_trivy(data: dict[str, Any], root: Path, version: str) -> list[Finding]:
    findings: list[Finding] = []
    metadata = data.get("Metadata") or {}
    db = metadata.get("VulnerabilityDB") or metadata.get("DB") or {}
    db_version = _text(db.get("Version") or db.get("UpdatedAt"), 120) or None

    for result in data.get("Results") or []:
        target_path = _relative_path(result.get("Target"), root)
        for vuln in result.get("Vulnerabilities") or []:
            vuln_id = _text(vuln.get("VulnerabilityID") or "TRIVY-UNKNOWN", 200)
            pkg = _text(vuln.get("PkgName") or "unknown-package", 500)
            installed = _text(vuln.get("InstalledVersion"), 120) or None
            fixed = _text(vuln.get("FixedVersion"), 300) or None
            evidence = Evidence(
                kind="dependency",
                path=target_path,
                source_id=vuln_id,
                message=f"{pkg}@{installed or 'unknown'} ({vuln_id})",
            )
            findings.append(
                make_finding(
                    scanner="trivy",
                    scanner_version=version,
                    rule_id=vuln_id,
                    title=_text(vuln.get("Title") or vuln_id, 300),
                    description=_text(vuln.get("Description")),
                    severity=_severity(vuln.get("Severity")),
                    confidence=0.85,
                    evidence=evidence,
                    affected_component=pkg,
                    affected_version=installed,
                    fixed_version=fixed,
                    references=_safe_urls(
                        [vuln.get("PrimaryURL")] + (vuln.get("References") or [])
                    ),
                    remediation=(f"Upgrade to {fixed}" if fixed else None),
                    source_database="Trivy vulnerability DB",
                    source_database_version=db_version,
                )
            )

        for key, kind in (
            ("Misconfigurations", "configuration"),
            ("Secrets", "secret"),
        ):
            for issue in result.get(key) or []:
                rule_id = _text(
                    issue.get("ID") or issue.get("RuleID") or f"TRIVY-{kind}", 200
                )
                cause = issue.get("CauseMetadata") or {}
                code = cause.get("Code") or {}
                start = cause.get("StartLine") or (issue.get("StartLine"))
                end = cause.get("EndLine") or (issue.get("EndLine"))
                content = (
                    "\n".join(
                        _text(line.get("Content"))
                        for line in code.get("Lines") or []
                        if isinstance(line, dict)
                    )
                    or None
                )
                message = _text(issue.get("Message") or issue.get("Title") or rule_id)
                title = _text(
                    issue.get("Title") or issue.get("Category") or rule_id, 300
                )
                evidence = Evidence(
                    kind=kind,
                    path=target_path,
                    line_start=start if isinstance(start, int) else None,
                    line_end=end if isinstance(end, int) else None,
                    source_id=rule_id,
                    message=message,
                    # Trivy secret matches are intentionally never copied into evidence snippets.
                    snippet=content if kind != "secret" else None,
                )
                findings.append(
                    make_finding(
                        scanner="trivy",
                        scanner_version=version,
                        rule_id=rule_id,
                        title=title,
                        description=message,
                        severity=_severity(issue.get("Severity")),
                        confidence=0.85,
                        evidence=evidence,
                        references=_safe_urls(
                            [issue.get("PrimaryURL")] + (issue.get("References") or [])
                        ),
                        remediation=_text(issue.get("Resolution")) or None,
                        source_database="Trivy checks DB"
                        if kind == "configuration"
                        else None,
                        source_database_version=db_version,
                    )
                )
    return findings


def normalize(
    scanner: str, data: dict[str, Any], root: Path, version: str
) -> list[Finding]:
    """Normalize one supported scanner JSON document into canonical findings."""

    if scanner == "semgrep":
        return normalize_semgrep(data, root, version)
    if scanner == "osv":
        return normalize_osv(data, root, version)
    if scanner == "trivy":
        return normalize_trivy(data, root, version)
    if scanner == "sarif":
        return normalize_sarif(data, root, version)
    raise ValueError(f"Unsupported scanner format: {scanner}")
