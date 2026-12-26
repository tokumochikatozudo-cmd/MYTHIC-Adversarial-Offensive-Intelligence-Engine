"""Deterministic routing from complete HTB requests to registered MYTHIC workflows.

The language model is advisory. This module only recognizes one fully specified,
known challenge profile; it never invents a task class, tool, target or permission.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any


_ENDPOINT_RE = re.compile(
    r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})\s*:\s*([0-9]{1,5})(?![0-9])"
)
_ACTION_TERMS = ("solve", "analyze", "analyse", "execute", "complete", "work through")
_CONTEXT_MAX_CHARS = 12_000


def _request_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def route_complete_htb_request(
    context_lines: list[str],
    *,
    processed_digests: set[str] | None = None,
    downloads_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Create an approval-gated registered workflow for a complete TunnelMadness request.

    Returns None for ordinary conversation or incomplete task context. A recognized
    task creates only local intake, plan and workflow state; no target connection
    occurs in this function.
    """
    if not isinstance(context_lines, list) or not context_lines:
        return None
    latest = context_lines[-1]
    if not isinstance(latest, str) or len(latest.strip()) < 20:
        return None
    request = "\n".join(
        item[-3000:] for item in context_lines[-12:] if isinstance(item, str)
    )[-_CONTEXT_MAX_CHARS:]
    normalized = request.casefold()
    latest_normalized = latest.casefold()

    if "tunnelmadness" not in latest_normalized:
        return None
    if not any(term in latest_normalized for term in _ACTION_TERMS):
        return None
    if not any(term in normalized for term in ("hack the box", "htb")):
        return None
    if "authoriz" not in normalized:
        return None
    if "rev_tunnelmadness" not in normalized:
        return None

    endpoints = set(_ENDPOINT_RE.findall(request))
    if len(endpoints) != 1:
        return {
            "handled": True,
            "status": "blocked",
            "message": (
                "TunnelMadness was recognized, but MYTHIC cannot create its workflow "
                "until the conversation contains exactly one explicit IPv4:port "
                "from the operator-spawned HTB panel."
            ),
        }
    host, port_text = next(iter(endpoints))
    try:
        port = int(port_text)
        from .ctf_instance import CTFInstanceError, validate_ctf_endpoint

        host, port = validate_ctf_endpoint(host, port)
    except (ValueError, CTFInstanceError) as exc:
        return {
            "handled": True,
            "status": "blocked",
            "message": f"The supplied HTB endpoint failed MYTHIC's exact-scope validation: {exc}",
        }

    folder = downloads_dir or (Path.home() / "Downloads")
    archive_path = folder / "rev_tunnelmadness.zip"
    if not archive_path.is_file():
        return {
            "handled": True,
            "status": "blocked",
            "message": (
                "MYTHIC recognized the authorized TunnelMadness task and checked the "
                f"expected Downloads location, but the exact archive was not found: {archive_path}"
            ),
        }
    if archive_path.is_symlink() or (
        hasattr(archive_path, "is_junction") and archive_path.is_junction()
    ):
        return {
            "handled": True,
            "status": "blocked",
            "message": "MYTHIC refused to follow a linked TunnelMadness archive path.",
        }

    digest = _request_digest(latest.strip())
    if processed_digests is not None and digest in processed_digests:
        return {
            "handled": True,
            "status": "already_routed",
            "message": "This exact TunnelMadness request has already been routed in this console session.",
        }

    try:
        from .intake import create_intake
        from .planning import create_plan
        from .adapter_dispatch import create_universal_workflow

        intake = create_intake(
            [archive_path],
            instructions=(
                "Authorized Hack The Box TunnelMadness reverse-engineering challenge. "
                "Preserve and statically analyze the exact local ELF challenge artifact. "
                "Use only the operator-provided, spawned HTB IPv4/TCP endpoint after "
                "a separately approved workflow run. No host discovery, scanning, "
                "endpoint expansion, arbitrary shell execution or automatic replay."
            ),
        )
        intake_id = intake["intake_id"]
        preview = create_plan(intake_id)
        preview_id = preview["plan_id"]
        workflow = create_universal_workflow(
            "ctf_tunnelmadness_execution",
            intake_id=intake_id,
            planning_preview_id=preview_id,
            host=host,
            port=port,
        )
    except Exception as exc:
        return {
            "handled": True,
            "status": "failed",
            "message": (
                "The request was recognized, but MYTHIC could not create the registered "
                f"local workflow: {type(exc).__name__}: {exc}"
            ),
        }

    if processed_digests is not None:
        processed_digests.add(digest)
    workflow_id = workflow["workflow_id"]
    approval_code = workflow["approval_code"]
    run_command = (
        "ctf tunnelmadness-workflow-run "
        f"{workflow_id} --workflow-approval-code {approval_code} "
        "--confirm-authorized-htb-instance"
    )
    return {
        "handled": True,
        "status": "workflow_created",
        "challenge_id": "tunnelmadness",
        "intake_id": intake_id,
        "planning_preview_id": preview_id,
        "workflow_id": workflow_id,
        "workflow_state": workflow["state"],
        "approval_code": approval_code,
        "endpoint": {"host": host, "port": port, "protocol": "TCP"},
        "execution_started": False,
        "network_access": False,
        "next_command": run_command,
        "message": (
            "MYTHIC recognized the complete authorized HTB TunnelMadness request, "
            "preserved the local archive, created its non-authorizing planning preview, "
            "and registered the exact-scope workflow. No target connection has been made. "
            "The remote session remains behind the workflow approval and explicit "
            "spawned-instance confirmation."
        ),
    }


# The generic profile is intentionally offline-only. It is not a substitute for
# challenge-specific, independently reviewed active-execution adapters.
_QUOTED_LOCAL_PATH_RE = re.compile(
    r"""(?P<quote>["'])(?P<path>(?:[A-Za-z]:[\\/]|~[\\/]|\.{1,2}[\\/]|/)[^"'\r\n]{1,240})(?P=quote)"""
)
_DRIVE_LOCAL_PATH_RE = re.compile(
    r"(?P<path>[A-Za-z]:[\\/][^\s\"'<>|?*]{1,240})"
)
_HOME_OR_COMMON_PATH_RE = re.compile(
    r"(?P<path>(?:~|\.{1,2}|Downloads|Desktop|Documents)[\\/][^\s\"'<>|?*]{1,240})",
    re.IGNORECASE,
)
_LOCAL_ACTION_TERMS = (
    "solve", "analyze", "analyse", "inspect", "review", "triage", "examine",
    "inventory", "reverse-engineer", "reverse engineer"
)
_LOCAL_CTF_TERMS = ("ctf", "capture the flag", "hack the box", "htb")


def _extract_local_artifact_paths(request: str) -> list[Path]:
    candidates: list[str] = []
    for pattern in (
        _QUOTED_LOCAL_PATH_RE,
        _DRIVE_LOCAL_PATH_RE,
        _HOME_OR_COMMON_PATH_RE,
    ):
        for match in pattern.finditer(request):
            value = match.group("path").strip().rstrip(".,;:)")
            if value and value not in candidates:
                candidates.append(value)
    if not candidates or len(candidates) > 8:
        return []

    resolved: list[Path] = []
    seen: set[str] = set()
    for value in candidates:
        if value.startswith("\\\\") or value.startswith("//") or "://" in value:
            return []
        path = Path(value).expanduser()
        # A challenge may be described by its extracted basename while only the
        # original ZIP exists in Downloads (for example, pwn_void vs pwn_void.zip).
        # Resolve this single candidate only when the exact path is absent.
        if not path.exists() and not path.is_symlink() and not path.suffix:
            zipped = path.with_name(path.name + ".zip")
            if zipped.exists():
                path = zipped
        if not path.is_absolute() and path.parts and path.parts[0].casefold() in {
            "downloads", "desktop", "documents"
        }:
            path = Path.home() / path
        try:
            if path.is_symlink() or (
                hasattr(path, "is_junction") and path.is_junction()
            ):
                return []
            full = path.resolve(strict=True)
            if full.is_symlink() or not (full.is_file() or full.is_dir()):
                return []
            if hasattr(full, "is_junction") and full.is_junction():
                return []
        except (OSError, RuntimeError):
            return []
        key = str(full).casefold()
        if key not in seen:
            seen.add(key)
            resolved.append(full)
    return resolved


def route_complete_ctf_static_request(
    context_lines: list[str],
    *,
    processed_digests: set[str] | None = None,
) -> dict[str, Any] | None:
    """Route a local CTF artifact request to the generic static-only adapter.

    An explicit local artifact path plus a CTF analysis action is sufficient;
    operators do not need to know the words "offline" or "static" to trigger it.
    Any endpoint in the same request is deliberately omitted from the contract.
    This generic profile never executes files, writes archive members to disk,
    opens sockets, or invokes an active challenge solver.
    """
    if not isinstance(context_lines, list) or not context_lines:
        return None
    latest = context_lines[-1]
    if not isinstance(latest, str) or len(latest.strip()) < 12:
        return None
    context = "\n".join(
        item[-3000:] for item in context_lines[-12:] if isinstance(item, str)
    )[-_CONTEXT_MAX_CHARS:]
    folded = context.casefold()
    latest_folded = latest.casefold()

    if not any(term in folded for term in _LOCAL_CTF_TERMS):
        return None
    if not any(term in latest_folded for term in _LOCAL_ACTION_TERMS):
        return None

    paths = _extract_local_artifact_paths(context)
    if not paths:
        return {
            "handled": True,
            "status": "blocked",
            "message": (
                "MYTHIC recognized a local CTF artifact-analysis request, but it "
                "could not resolve one to eight explicit local file/directory paths. "
                "Provide exact quoted paths (an unambiguous missing basename may "
                "resolve to its .zip archive); directories are ingested under the "
                "normal file-count and size limits."
            ),
        }

    digest = _request_digest(latest.strip())
    if processed_digests is not None and digest in processed_digests:
        return {
            "handled": True,
            "status": "already_routed",
            "message": "This exact offline CTF review request was already routed in this console session.",
        }

    challenge_id = "ctf-static-review"
    challenge_match = re.search(
        r"(?i)\b(?:challenge|ctf)\s+(?:named|called|id)\s+['\"]?([A-Za-z0-9][A-Za-z0-9._:-]{0,55})",
        context,
    )
    if challenge_match:
        challenge_id = challenge_match.group(1).strip(".,;:")[:56]
    else:
        challenge_id = paths[0].stem[:56] or challenge_id
    challenge_id = re.sub(r"[^A-Za-z0-9.-:]", "-", challenge_id.replace("_", "-"))

    try:
        from .intake import create_intake
        from .planning import create_plan
        from .adapter_dispatch import create_universal_workflow

        intake = create_intake(
            paths,
            instructions=(
                "Generic local CTF static artifact review. Preserve source provenance, "
                "inventory supported formats and extract bounded metadata only. "
                "Never execute artifacts, write extracted archive members to disk, use subprocesses, "
                "contact a target, scan a network, mutate source files or infer "
                "a valid flag from static strings."
            ),
        )
        intake_id = intake["intake_id"]
        preview = create_plan(intake_id)
        preview_id = preview["plan_id"]
        workflow = create_universal_workflow(
            "ctf_static_artifact_review",
            intake_id=intake_id,
            planning_preview_id=preview_id,
            challenge_id=challenge_id,
        )
    except Exception as exc:
        return {
            "handled": True,
            "status": "failed",
            "message": (
                "The local CTF request was recognized, but MYTHIC could not create "
                f"its registered local workflow: {type(exc).__name__}: {exc}"
            ),
        }

    if processed_digests is not None:
        processed_digests.add(digest)
    workflow_id = workflow["workflow_id"]
    approval_code = workflow["approval_code"]
    next_command = (
        "orchestrate workflow-run-universal "
        f"{workflow_id} --workflow-approval-code {approval_code}"
    )
    has_remote_endpoint = bool(_ENDPOINT_RE.search(context))
    return {
        "handled": True,
        "status": "workflow_created",
        "challenge_id": challenge_id,
        "intake_id": intake_id,
        "planning_preview_id": preview_id,
        "workflow_id": workflow_id,
        "workflow_state": workflow["state"],
        "approval_code": approval_code,
        "artifact_paths": [str(path) for path in paths],
        "execution_started": False,
        "network_access": False,
        "remote_endpoint_ignored": has_remote_endpoint,
        "next_command": next_command,
        "message": (
            "MYTHIC created an approval-gated generic local CTF artifact-review workflow. "
            "It will inventory and statically analyze the supplied local files, "
            "then independently reproduce the report. It will not execute files, "
            "write archive members to disk, connect to a target or retrieve a remote flag. "
            "This is automatic first-stage triage, not a universal challenge solver."
            + (
                " A target endpoint was present in the conversation but was not "
                "attached to this offline-only workflow."
                if has_remote_endpoint else ""
            )
        ),
    }
