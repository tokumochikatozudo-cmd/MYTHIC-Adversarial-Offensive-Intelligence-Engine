"""Deterministic conservative gate for local defensive-review intent."""

import re

_REVIEW_ACTIONS = {
    "review", "audit", "assess", "analyze", "analyse", "inspect", "check",
    "evaluate", "scan", "validate", "examine", "look for",
}
_LOCAL_CODE_CONTEXT = {
    "local", "repository", "repo", "source", "code", "codebase", "project",
    "workspace", "application", "app", "package", "dependency", "dependencies",
    "python", "configuration", "config", "file", "files",
}
_SECURITY_CONTEXT = {
    "defensive", "security", "vulnerability", "vulnerabilities", "vulnerable",
    "insecure", "unsafe", "weakness", "weaknesses", "hardening", "secure",
    "authentication", "authorization", "tls", "ssl", "cve", "cves", "injection",
    "deserialization", "cryptography", "secret", "secrets", "risk", "threat",
}


def is_local_defensive_review_request(text: str) -> bool:
    """Require an explicit review action, code context, and defensive-security intent."""
    normalized = text.casefold().replace("-", " ").replace("_", " ")
    words = set(re.findall(r"[a-z0-9]+", normalized))
    has_action = bool(words & (_REVIEW_ACTIONS - {"look for"})) or "look for" in normalized
    return (
        has_action
        and bool(words & _LOCAL_CODE_CONTEXT)
        and bool(words & _SECURITY_CONTEXT)
    )
