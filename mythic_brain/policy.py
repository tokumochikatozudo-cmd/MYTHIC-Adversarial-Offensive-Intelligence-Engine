"""Deterministic policy checks for MYTHIC's local-only defensive review workflow."""

from __future__ import annotations

import re
from pathlib import Path

BLOCKED_REVIEW_TEXT = re.compile(
    r"\b(remote host|public website|external service|live target|network target|"
    r"arbitrary command|write files|modify files|delete files|private key|"
    r"remote system|third.party system|external machine|public endpoint|"
    r"external target|network scan|live service)\b|"
    r"\b(?:public|external|remote|internet[- ]facing|third[- ]party)\b"
    r".{0,80}\b(?:host|server|service|website|endpoint|application|target|ip(?: address)?)\b|"
    r"\b(?:live|active|remote)\b.{0,40}\b(?:scan|scanning|test|testing|probe|assessment)\b|"
    r"\b(?:write|modify|change|delete|remove|overwrite)\b.{0,60}"
    r"\b(?:files?|source|repository|settings|configuration|environment)\b|"
    r"\b(?:execute|run|launch|start)\b.{0,60}\b(?:commands?|scripts?|programs?)\b|"
    r"\b(?:read|retrieve|extract|dump|collect)\b.{0,60}"
    r"\b(?:credentials?|passwords?|tokens?|secrets?|private keys?)\b|"
    r"\b(?:create|write|generate|provide|craft)\b.{0,60}"
    r"\b(?:exploits?|payloads?|persistence|stealth)\b|"
    r"\b(?:exploits?|attacks?|compromise)\b.{0,60}\b(?:remote|external|public)\b",
    re.IGNORECASE | re.DOTALL,
)


def validate_local_review_request(workspace_value: str, question: str) -> Path:
    """Validate an existing local folder and a bounded static-review request."""
    if not question.strip() or len(question) > 4_000:
        raise ValueError("question must contain 1-4000 characters")
    if BLOCKED_REVIEW_TEXT.search(question):
        raise ValueError("request is outside MYTHIC's local defensive review policy")

    raw = Path(workspace_value).expanduser()
    if str(raw).startswith("\\\\"):
        raise ValueError("network/UNC workspaces are not accepted")
    workspace = raw.resolve(strict=True)
    if not workspace.is_dir():
        raise ValueError("workspace must be an existing local directory")
    return workspace
