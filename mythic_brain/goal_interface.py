"""Universal, deterministic goal and local-artifact intake for MYTHIC.

Stage 7A gives operators a natural-language entry point without asking them to
select internal task IDs. It records a normalized goal, resolves only explicit
or unambiguously named local inputs, and binds the result to MYTHIC's existing
content-addressed intake and non-authorizing planning preview.

This module does not select an adapter, grant authority, execute code, contact a
network, mutate source files, or claim that a task has been completed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Any, Iterable

from mythic_paths import private_data_root

GOAL_SCHEMA_VERSION = 1
MAX_GOAL_CHARS = 8_000
MAX_REFERENCES = 32
MAX_CONTEXT_CHARS = 24_000
MAX_GOAL_RECORD_BYTES = 2 * 1024 * 1024

GOAL_RECORD_FIELDS = frozenset(
    {
        "schema_version",
        "goal_id",
        "created_at",
        "status",
        "objective",
        "objective_sha256",
        "request_fingerprint_sha256",
        "input_resolution",
        "artifact_inputs",
        "intake_id",
        "intake_integrity_sha256",
        "planning_preview_id",
        "planning_preview_integrity_sha256",
        "domain_signals",
        "capability_hypotheses",
        "candidate_task_classes",
        "required_outputs",
        "completion_criteria",
        "issues",
        "authority",
        "execution",
        "integrity_sha256",
    }
)

_KNOWN_FILE_SUFFIXES = (
    ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz",
    ".py", ".js", ".ts", ".json", ".txt", ".md", ".csv", ".tsv",
    ".pdf", ".docx", ".xlsx", ".pptx", ".html", ".htm", ".xml",
    ".yaml", ".yml", ".toml", ".ini", ".conf", ".log", ".pcap",
    ".pcapng", ".evtx", ".dmp", ".mem", ".elf", ".bin", ".img",
    ".iso", ".dll", ".exe", ".so", ".o", ".wasm", ".apk",
)
_QUOTED_REFERENCE_RE = re.compile(r"(?P<quote>['\"])(?P<value>[^\r\n]{1,2048}?)(?P=quote)")
_DRIVE_REFERENCE_RE = re.compile(r"(?P<value>[A-Za-z]:[\\/][^\s\"'<>|?*]{1,2048})")
_ENV_REFERENCE_RE = re.compile(
    r"(?P<value>(?:\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%|~)[\\/][^\s\"'<>|?*]{1,2048})",
    re.IGNORECASE,
)
_POSIX_REFERENCE_RE = re.compile(r"(?<![:\w])(?P<value>/(?:mnt|home|tmp|var|opt|workspace|workspaces)/[^\s\"'<>|?*]{1,2048})")
_RELATIVE_REFERENCE_RE = re.compile(
    r"(?P<value>(?:\.{1,2}[\\/]|(?:Downloads|Desktop|Documents)[\\/])[^\s\"'<>|?*]{1,2048})",
    re.IGNORECASE,
)
_BARE_FILENAME_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])(?P<value>[A-Za-z0-9][A-Za-z0-9_.-]{0,127}(?:"
    + "|".join(re.escape(item) for item in sorted(_KNOWN_FILE_SUFFIXES, key=len, reverse=True))
    + r"))(?=$|[\s,;:!?)}\]]|\.(?=\s|$))",
    re.IGNORECASE,
)
_UNRESOLVED_VARIABLE_RE = re.compile(r"(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%)")
_TASK_INTENT_RE = re.compile(
    r"\b(?:solve|analy[sz]e|inspect|review|debug|fix|build|implement|investigate|"
    r"triage|examine|test|complete|process|work through|work on|handle|create|design|"
    r"draft|write|generate|prepare)\b",
    re.IGNORECASE,
)
_FILE_CONTEXT_RE = re.compile(
    r"\b(?:file|files|folder|directory|archive|zip|challenge|project|repository|repo|"
    r"attachment|attached|uploaded|download(?:s)?|artifact|firmware|source code)\b",
    re.IGNORECASE,
)
_CONTINUATION_RE = re.compile(
    r"^(?:proceed|continue|go ahead|do it|start|handle it|work on it|now solve it)[.! ]*$",
    re.IGNORECASE,
)


class GoalInterfaceError(ValueError):
    """Raised when a goal cannot be safely represented or reloaded."""


@dataclass(frozen=True)
class ArtifactResolution:
    paths: tuple[Path, ...]
    references: tuple[str, ...]
    issues: tuple[dict[str, str], ...]
    discovery: str


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_digest(record: dict[str, Any]) -> str:
    payload = {key: value for key, value in record.items() if key != "integrity_sha256"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _goal_store_default() -> Path:
    return Path(private_data_root()) / "goals"


def _is_link(path: Path) -> bool:
    junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(junction and junction())


def _has_link_component(path: Path) -> bool:
    """Reject a path whose existing components include a symlink or junction."""
    absolute = path.absolute()
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            if _is_link(current):
                return True
        except OSError:
            return True
    return False


def _native_path(value: str) -> Path:
    """Translate the common Windows/WSL spellings into this process's path form."""
    text = value.strip().strip("\"'")
    if not text:
        raise GoalInterfaceError("empty path reference")
    if text.startswith(("\\\\", "//")) or "://" in text:
        raise GoalInterfaceError("network paths and URLs are not accepted as local artifacts")

    if os.name == "nt":
        match = re.match(r"^/mnt/([A-Za-z])/(.*)$", text, re.IGNORECASE)
        if match:
            text = f"{match.group(1).upper()}:\\{match.group(2).replace('/', chr(92))}"
        return Path(text)

    windows = re.match(r"^([A-Za-z]):[\\/](.*)$", text)
    if windows:
        drive = windows.group(1).lower()
        tail = windows.group(2).replace("\\", "/")
        text = f"/mnt/{drive}/{tail}"
    return Path(text)


def _expand_known_variables(value: str, environ: dict[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    home_value = env.get("HOME") or env.get("USERPROFILE") or str(Path.home())
    user_profile = env.get("USERPROFILE") or home_value

    def replacement(match: re.Match[str]) -> str:
        token = match.group(0).casefold()
        if token in {"$home", "${home}"}:
            return home_value
        if token in {"$userprofile", "${userprofile}", "%userprofile%"}:
            return user_profile
        return match.group(0)

    expanded = re.sub(
        r"\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%",
        replacement,
        value,
        flags=re.IGNORECASE,
    )
    if expanded.startswith("~"):
        expanded = str(Path.home()) + expanded[1:]
    if _UNRESOLVED_VARIABLE_RE.search(expanded):
        raise GoalInterfaceError("path contains an unsupported or unresolved environment variable")
    return expanded


def _known_search_roots(
    *, cwd: Path | None = None, environ: dict[str, str] | None = None
) -> list[Path]:
    env = os.environ if environ is None else environ
    candidates: list[Path] = []
    homes = [Path.home()]
    for key in ("HOME", "USERPROFILE"):
        value = env.get(key)
        if value:
            try:
                homes.append(_native_path(value))
            except GoalInterfaceError:
                continue
    if cwd is not None:
        candidates.append(cwd)
    for home in homes:
        candidates.extend(home / name for name in ("Downloads", "Desktop", "Documents"))
    roots: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        try:
            if not candidate.is_dir() or _has_link_component(candidate):
                continue
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        key = str(resolved).casefold()
        if key not in seen:
            seen.add(key)
            roots.append(resolved)
    return roots


def _extract_references(text: str) -> list[str]:
    found: list[str] = []
    quoted_spans: list[tuple[int, int]] = []

    def add(value: str, *, quoted: bool = False) -> None:
        candidate = value.strip().rstrip(".,;:)")
        if not candidate or len(candidate) > 2048:
            return
        pathlike = (
            candidate.startswith(("~", "$", "%", ".", "/"))
            or bool(re.match(r"^[A-Za-z]:[\\/]", candidate))
            or "/" in candidate
            or "\\" in candidate
            or Path(candidate).suffix.casefold() in _KNOWN_FILE_SUFFIXES
        )
        if quoted and not pathlike:
            pathlike = False
        if pathlike and candidate.casefold() not in {item.casefold() for item in found}:
            found.append(candidate)

    for match in _QUOTED_REFERENCE_RE.finditer(text):
        quoted_spans.append(match.span())
        add(match.group("value"), quoted=True)
    for pattern in (
        _ENV_REFERENCE_RE,
        _DRIVE_REFERENCE_RE,
        _POSIX_REFERENCE_RE,
        _RELATIVE_REFERENCE_RE,
        _BARE_FILENAME_RE,
    ):
        for match in pattern.finditer(text):
            if any(match.start() < end and match.end() > start for start, end in quoted_spans):
                continue
            add(match.group("value"))
    return found


def _resolve_one_reference(
    reference: str,
    *,
    cwd: Path,
    search_roots: list[Path],
    environ: dict[str, str] | None = None,
) -> tuple[Path | None, dict[str, str] | None]:
    try:
        expanded = _expand_known_variables(reference, environ)
        path = _native_path(expanded)
    except GoalInterfaceError as exc:
        return None, {"code": "unsafe_path_reference", "reference": reference, "message": str(exc)}

    if not path.is_absolute():
        if path.parts and path.parts[0].casefold() in {"downloads", "desktop", "documents"}:
            path = Path.home() / path
        else:
            path = cwd / path

    candidates = [path]
    if not path.exists() and not path.suffix:
        candidates.append(path.with_name(path.name + ".zip"))

    existing = [candidate for candidate in candidates if candidate.exists()]
    if not existing and Path(reference).name == reference:
        # A bare filename is searched only in the current directory and the
        # user's three conventional folders, never recursively across the disk.
        matches: list[Path] = []
        for root in search_roots:
            exact = root / reference
            zipped = root / f"{reference}.zip" if not Path(reference).suffix else None
            if exact.exists():
                matches.append(exact)
            elif zipped is not None and zipped.exists():
                matches.append(zipped)
        unique_matches: dict[str, Path] = {}
        for match in matches:
            try:
                unique_matches[str(match.resolve(strict=True)).casefold()] = match
            except (OSError, RuntimeError):
                continue
        if len(unique_matches) > 1:
            return None, {
                "code": "ambiguous_filename",
                "reference": reference,
                "message": "The filename exists in more than one known local folder; provide its full path.",
            }
        if unique_matches:
            existing = [next(iter(unique_matches.values()))]

    if len(existing) > 1:
        return None, {
            "code": "ambiguous_path",
            "reference": reference,
            "message": "Both the exact path and its .zip alternative exist; provide the exact intended file.",
        }
    if not existing:
        return None, {
            "code": "path_not_found",
            "reference": reference,
            "message": "No matching local file or folder was found in the supplied path or the bounded known-folder search.",
        }

    selected = existing[0]
    try:
        if selected.is_absolute() and str(selected).startswith(("\\\\", "//")):
            raise GoalInterfaceError("network paths are not accepted")
        if _has_link_component(selected):
            raise GoalInterfaceError("the path contains a symlink or junction; MYTHIC will not follow it")
        resolved = selected.resolve(strict=True)
        if not (resolved.is_file() or resolved.is_dir()):
            raise GoalInterfaceError("the path is not a regular file or directory")
        if _has_link_component(resolved):
            raise GoalInterfaceError("the resolved path contains a symlink or junction")
        from .intake import _is_remote_path

        if _is_remote_path(resolved):
            raise GoalInterfaceError("network-mounted drives are not accepted as local artifacts")
        return resolved, None
    except (OSError, RuntimeError, GoalInterfaceError) as exc:
        return None, {"code": "unsafe_or_unreadable_path", "reference": reference, "message": str(exc)}


def resolve_artifact_inputs(
    request_text: str,
    explicit_paths: Iterable[str | Path] | None = None,
    *,
    cwd: str | Path | None = None,
    search_roots: Iterable[str | Path] | None = None,
    environ: dict[str, str] | None = None,
) -> ArtifactResolution:
    """Resolve explicit local paths and exact filenames with bounded lookup only."""
    if not isinstance(request_text, str) or len(request_text) > MAX_CONTEXT_CHARS:
        raise GoalInterfaceError("request context is invalid or exceeds its size limit")
    working = Path(cwd or Path.cwd()).expanduser().resolve(strict=False)
    roots = (
        [Path(item).expanduser().resolve(strict=False) for item in search_roots]
        if search_roots is not None
        else _known_search_roots(cwd=working, environ=environ)
    )
    requested = [str(item) for item in (explicit_paths or [])]
    requested.extend(_extract_references(request_text))
    deduplicated: list[str] = []
    seen_refs: set[str] = set()
    for reference in requested:
        key = reference.strip().casefold()
        if key and key not in seen_refs:
            seen_refs.add(key)
            deduplicated.append(reference.strip())
    if len(deduplicated) > MAX_REFERENCES:
        return ArtifactResolution(
            (), tuple(deduplicated[:MAX_REFERENCES]),
            ({"code": "too_many_references", "reference": "", "message": f"At most {MAX_REFERENCES} local inputs can be submitted at once."},),
            "explicit_references",
        )
    if not deduplicated:
        return ArtifactResolution((), (), (), "no_reference")

    resolved: list[Path] = []
    issues: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    for reference in deduplicated:
        path, issue = _resolve_one_reference(
            reference, cwd=working, search_roots=roots, environ=environ
        )
        if issue:
            issues.append(issue)
            continue
        assert path is not None
        key = str(path).casefold()
        if key not in seen_paths:
            seen_paths.add(key)
            resolved.append(path)
    if issues:
        # Never silently drop a missing or ambiguous item and process only a subset.
        resolved = []
    return ArtifactResolution(
        tuple(resolved), tuple(deduplicated), tuple(issues),
        "explicit_references" if explicit_paths else "natural_language_path_discovery",
    )


def _request_fingerprint(objective: str, inputs: list[dict[str, Any]]) -> str:
    payload = {"objective": objective, "inputs": inputs}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _source_fingerprints(paths: tuple[Path, ...]) -> list[dict[str, Any]]:
    """Hash source files and a bounded manifest of directory contents for idempotency."""
    from .intake import (
        MAX_FILE_BYTES,
        MAX_TOTAL_BYTES,
        _hash_file,
        _iter_directory_files,
    )

    result: list[dict[str, Any]] = []
    total_hashed = 0
    for path in paths:
        stat_result = path.stat()
        if path.is_file():
            item: dict[str, Any] = {
                "path": str(path),
                "kind": "file",
                "size_bytes": stat_result.st_size,
                "modified_ns": stat_result.st_mtime_ns,
            }
            if stat_result.st_size <= MAX_FILE_BYTES and total_hashed + stat_result.st_size <= MAX_TOTAL_BYTES:
                digest, actual_size = _hash_file(path)
                if actual_size != stat_result.st_size:
                    raise GoalInterfaceError("source file changed while its content fingerprint was being computed")
                item["sha256"] = digest
                total_hashed += actual_size
            else:
                item["content_hash_state"] = "outside_bounded_hash_budget"
            result.append(item)
            continue

        children, skipped = _iter_directory_files(path)
        entries: list[dict[str, Any]] = []
        for child in children:
            child_stat = child.stat()
            entry: dict[str, Any] = {
                "relative_path": child.relative_to(path).as_posix(),
                "size_bytes": child_stat.st_size,
                "modified_ns": child_stat.st_mtime_ns,
            }
            if child_stat.st_size <= MAX_FILE_BYTES and total_hashed + child_stat.st_size <= MAX_TOTAL_BYTES:
                digest, actual_size = _hash_file(child)
                if actual_size != child_stat.st_size:
                    raise GoalInterfaceError("a directory input changed while its content fingerprint was being computed")
                entry["sha256"] = digest
                total_hashed += actual_size
            else:
                entry["content_hash_state"] = "outside_bounded_hash_budget"
            entries.append(entry)
        manifest = {
            "root": str(path),
            "file_count": len(entries),
            "entries": entries,
            "skipped": skipped,
        }
        encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        result.append(
            {
                "path": str(path),
                "kind": "directory",
                "size_bytes": stat_result.st_size,
                "modified_ns": stat_result.st_mtime_ns,
                "manifest_sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
                "file_count": len(entries),
                "skipped_count": len(skipped),
            }
        )
    return result


def _candidate_task_classes(objective: str) -> list[dict[str, Any]]:
    from .task_registry import TASK_CLASSES

    folded = objective.casefold()
    selected_ids = ["local_artifact_review"]
    if any(term in folded for term in ("ctf", "capture the flag", "hack the box", "htb", "challenge")):
        selected_ids.append("ctf_static_artifact_review")
    if "python" in folded and any(
        term in folded for term in ("project", "repository", "repo", "source", "code")
    ):
        selected_ids.append("python_project_static_review")
    elif any(term in folded for term in ("project", "repository", "repo", "source code")):
        selected_ids.append("python_project_static_review")
    if "bug bounty" in folded or "bug-bounty" in folded:
        selected_ids.append("bug_bounty_scope_review")
    result: list[dict[str, Any]] = []
    for task_class_id in dict.fromkeys(selected_ids):
        task = TASK_CLASSES.get(task_class_id)
        if task is None:
            continue
        result.append(
            {
                "task_class_id": task.task_class_id,
                "version": task.version,
                "name": task.name,
                "execution_mode": task.execution_mode,
                "implementation_status": task.implementation_status,
                "validation_status": task.validation_status,
                "required_outputs": list(task.required_outputs),
                "verification_checks": list(task.verification_checks),
                "selected": False,
                "selection_authority": "reserved_for_stage_7b_deterministic_resolver",
            }
        )
    return result


def _capability_hypotheses(intake: dict[str, Any] | None) -> list[dict[str, str]]:
    if not intake:
        return []
    from .intake import SPECIALISTS

    domains = intake.get("domain_assessment", {}).get("domains", [])
    result: list[dict[str, str]] = []
    for item in domains:
        domain = item.get("domain") if isinstance(item, dict) else None
        if not isinstance(domain, str):
            continue
        result.append(
            {
                "domain": domain,
                "specialist_hint": SPECIALISTS.get(domain, "general_evidence_review"),
                "authority": "advisory_domain_signal_only",
            }
        )
    return result


def _artifact_provenance(intake: dict[str, Any]) -> list[dict[str, Any]]:
    provenance: list[dict[str, Any]] = []
    for artifact in intake.get("artifacts", []):
        if not isinstance(artifact, dict) or artifact.get("status") != "preserved":
            continue
        provenance.append(
            {
                "source": artifact.get("source"),
                "relative_path": artifact.get("relative_path"),
                "sha256": artifact.get("sha256"),
                "size_bytes": artifact.get("size_bytes"),
                "kind": "top_level_artifact",
            }
        )
        archive = artifact.get("archive", {})
        for member in archive.get("members", []) if isinstance(archive, dict) else []:
            if isinstance(member, dict) and member.get("status") == "preserved":
                provenance.append(
                    {
                        "source": artifact.get("source"),
                        "relative_path": member.get("name"),
                        "sha256": member.get("sha256"),
                        "size_bytes": member.get("declared_size"),
                        "kind": "preserved_archive_member",
                    }
                )
    return provenance


def _read_goal_record(path: Path, store: Path) -> dict[str, Any]:
    try:
        if _has_link_component(path):
            raise GoalInterfaceError("goal record path contains a symlink or junction")
        path.resolve(strict=True).relative_to(store.resolve(strict=True))
        if path.stat().st_size > MAX_GOAL_RECORD_BYTES:
            raise GoalInterfaceError("goal record exceeds the supported size limit")
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise GoalInterfaceError(f"cannot read goal record: {type(exc).__name__}") from exc
    if not isinstance(record, dict) or set(record) != GOAL_RECORD_FIELDS:
        raise GoalInterfaceError("goal record fields do not match the supported schema")
    if type(record.get("schema_version")) is not int or record.get("schema_version") != GOAL_SCHEMA_VERSION:
        raise GoalInterfaceError("goal record schema version is unsupported")
    if record.get("goal_id") != path.stem or not re.fullmatch(r"goal-[0-9a-f]{32}", path.stem):
        raise GoalInterfaceError("goal record ID is invalid")
    if not isinstance(record.get("integrity_sha256"), str) or record["integrity_sha256"] != _canonical_digest(record):
        raise GoalInterfaceError("goal record failed its integrity check")
    objective = record.get("objective")
    if (
        not isinstance(objective, str)
        or not objective.strip()
        or len(objective) > MAX_GOAL_CHARS
        or record.get("objective_sha256") != hashlib.sha256(objective.encode("utf-8")).hexdigest()
    ):
        raise GoalInterfaceError("goal objective or its digest is malformed")
    fingerprint = record.get("request_fingerprint_sha256")
    input_resolution = record.get("input_resolution")
    if not isinstance(input_resolution, dict) or set(input_resolution) != {
        "discovery", "references", "resolved_paths", "issues", "source_fingerprints"
    }:
        raise GoalInterfaceError("goal input-resolution record is malformed")
    if (
        input_resolution.get("discovery") not in {
            "explicit_references", "natural_language_path_discovery", "no_reference"
        }
        or not isinstance(input_resolution.get("references"), list)
        or len(input_resolution["references"]) > MAX_REFERENCES
        or not isinstance(input_resolution.get("resolved_paths"), list)
        or not isinstance(input_resolution.get("issues"), list)
        or any(not isinstance(item, dict) for item in input_resolution["issues"])
    ):
        raise GoalInterfaceError("goal input-resolution values are malformed")
    source_fingerprints = input_resolution.get("source_fingerprints")
    if (
        not isinstance(fingerprint, str)
        or not re.fullmatch(r"[0-9a-f]{64}", fingerprint)
        or not isinstance(source_fingerprints, list)
        or len(source_fingerprints) > MAX_REFERENCES
        or fingerprint != _request_fingerprint(objective, source_fingerprints)
        or path.stem != f"goal-{fingerprint[:32]}"
    ):
        raise GoalInterfaceError("goal ID does not match its objective and source snapshot")
    expected_outputs = [
        "goal_aligned_result",
        "source_linked_evidence",
        "limitations_and_unresolved_questions",
        "independently_verifiable_completion_receipt",
    ]
    expected_criteria = [
        "all_submitted_inputs_resolved_and_preserved",
        "source_hashes_reverified_before_analysis",
        "a_registered_capability_contract_matches_the_goal",
        "every_result_claim_is_bound_to_preserved_evidence",
        "an_independent_verifier_confirms_the_required_outputs",
    ]
    if record.get("required_outputs") != expected_outputs or record.get("completion_criteria") != expected_criteria:
        raise GoalInterfaceError("goal deliverable contract differs from the supported schema")
    if record.get("status") not in {
        "needs_artifact_input",
        "input_resolution_failed",
        "intake_needs_review",
        "intake_failed",
        "awaiting_capability_resolution",
    }:
        raise GoalInterfaceError("goal record contains an unsupported lifecycle state")
    if record.get("authority") != {
        "operator_goal_is_intent_not_authorization": True,
        "model_output_can_select_or_authorize_capabilities": False,
        "target_scope_granted": False,
        "approval_state": "not_approved",
    }:
        raise GoalInterfaceError("goal record contains an invalid authority state")
    if record.get("execution") != {
        "execution_started": False,
        "code_execution": False,
        "network_access": False,
        "source_mutation": False,
        "adapter_selected": False,
        "completion_verified": False,
    }:
        raise GoalInterfaceError("goal record contains an invalid authority or execution state")
    if not isinstance(record.get("candidate_task_classes"), list) or any(
        not isinstance(item, dict) or item.get("selected") is not False
        for item in record["candidate_task_classes"]
    ):
        raise GoalInterfaceError("goal record contains a malformed or selected task candidate")
    if bool(record.get("intake_id")) != bool(record.get("planning_preview_id")):
        raise GoalInterfaceError("goal must bind both intake and planning preview, or neither")
    if not isinstance(record.get("issues"), list) or any(
        not isinstance(item, dict) for item in record["issues"]
    ):
        raise GoalInterfaceError("goal issues list is malformed")
    return record


def create_goal(
    objective: str,
    *,
    artifact_paths: Iterable[str | Path] | None = None,
    context_text: str | None = None,
    cwd: str | Path | None = None,
    search_roots: Iterable[str | Path] | None = None,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Persist a non-authorizing goal contract and verified artifact provenance."""
    if not isinstance(objective, str) or not objective.strip() or len(objective) > MAX_GOAL_CHARS:
        raise GoalInterfaceError(f"objective must contain 1-{MAX_GOAL_CHARS} characters")
    normalized_objective = " ".join(objective.strip().split())
    resolution_text = context_text if isinstance(context_text, str) else objective
    resolution = resolve_artifact_inputs(
        resolution_text,
        artifact_paths,
        cwd=cwd,
        search_roots=search_roots,
    )
    source_fingerprints = _source_fingerprints(resolution.paths)
    fingerprint = _request_fingerprint(normalized_objective, source_fingerprints)
    goal_id = f"goal-{fingerprint[:32]}"
    store = Path(goal_store_root).expanduser().resolve(strict=False) if goal_store_root else _goal_store_default().resolve(strict=False)
    if store == Path.cwd().resolve(strict=False):
        raise GoalInterfaceError("goal records must be stored outside the active working directory")
    destination = store / "records" / f"{goal_id}.json"
    if destination.exists():
        existing = load_goal(
            goal_id,
            goal_store_root=store,
            intake_store_root=intake_store_root,
            plan_store_root=plan_store_root,
        )
        existing["idempotent_reuse"] = True
        existing["message"] = "MYTHIC has already received this same goal and input snapshot; the preserved intake was reused."
        return existing

    # A caller-supplied goal store must not be created inside, or above, any
    # submitted folder. Intake performs the same check for its own content store.
    for source_path in resolution.paths:
        if not source_path.is_dir():
            continue
        input_root = source_path
        if store == input_root or input_root in store.parents or store in input_root.parents:
            raise GoalInterfaceError("goal record store must be separate from every input directory")

    intake: dict[str, Any] | None = None
    plan: dict[str, Any] | None = None
    issues = [dict(item) for item in resolution.issues]
    if not resolution.references:
        # A goal may be a creation or research task that does not need local
        # source material. Keep it recorded for Stage 7B rather than forcing a
        # file upload or misclassifying the request as an intake failure.
        status = "awaiting_capability_resolution"
    elif issues:
        status = "input_resolution_failed"
    else:
        try:
            from .intake import create_intake
            from .planning import create_plan

            intake = create_intake(
                list(resolution.paths),
                instructions=normalized_objective,
                store_root=intake_store_root,
            )
            plan = create_plan(
                intake["intake_id"],
                intake_store_root=intake_store_root,
                plan_store_root=plan_store_root,
            )
            if intake.get("status") != "ready_for_planning_review" or intake.get("issues"):
                status = "intake_needs_review"
                issues.extend(
                    {"code": str(code), "reference": "", "message": str(code).replace("_", " ")}
                    for code in intake.get("issues", [])
                )
            else:
                status = "awaiting_capability_resolution"
        except Exception as exc:
            status = "intake_failed"
            issues.append(
                {
                    "code": "intake_or_planning_failed",
                    "reference": "",
                    "message": f"{type(exc).__name__}: {exc}",
                }
            )

    artifacts = _artifact_provenance(intake) if intake else []
    domain_signals = intake.get("domain_assessment", {}) if intake else {}
    capabilities = _capability_hypotheses(intake)
    candidates = _candidate_task_classes(normalized_objective) if intake else []
    record: dict[str, Any] = {
        "schema_version": GOAL_SCHEMA_VERSION,
        "goal_id": goal_id,
        "created_at": _utc_now(),
        "status": status,
        "objective": normalized_objective,
        "objective_sha256": hashlib.sha256(normalized_objective.encode("utf-8")).hexdigest(),
        "request_fingerprint_sha256": fingerprint,
        "input_resolution": {
            "discovery": resolution.discovery,
            "references": list(resolution.references),
            "resolved_paths": [str(path) for path in resolution.paths],
            "issues": [dict(item) for item in resolution.issues],
            "source_fingerprints": source_fingerprints,
        },
        "artifact_inputs": artifacts,
        "intake_id": intake.get("intake_id") if intake else None,
        "intake_integrity_sha256": intake.get("integrity_sha256") if intake else None,
        "planning_preview_id": plan.get("plan_id") if plan else None,
        "planning_preview_integrity_sha256": plan.get("integrity_sha256") if plan else None,
        "domain_signals": domain_signals,
        "capability_hypotheses": capabilities,
        "candidate_task_classes": candidates,
        "required_outputs": [
            "goal_aligned_result",
            "source_linked_evidence",
            "limitations_and_unresolved_questions",
            "independently_verifiable_completion_receipt",
        ],
        "completion_criteria": [
            "all_submitted_inputs_resolved_and_preserved",
            "source_hashes_reverified_before_analysis",
            "a_registered_capability_contract_matches_the_goal",
            "every_result_claim_is_bound_to_preserved_evidence",
            "an_independent_verifier_confirms_the_required_outputs",
        ],
        "issues": issues,
        "authority": {
            "operator_goal_is_intent_not_authorization": True,
            "model_output_can_select_or_authorize_capabilities": False,
            "target_scope_granted": False,
            "approval_state": "not_approved",
        },
        "execution": {
            "execution_started": False,
            "code_execution": False,
            "network_access": False,
            "source_mutation": False,
            "adapter_selected": False,
            "completion_verified": False,
        },
    }
    record["integrity_sha256"] = _canonical_digest(record)
    store.mkdir(parents=True, exist_ok=True)
    records_dir = store / "records"
    records_dir.mkdir(parents=True, exist_ok=True)
    if _has_link_component(records_dir):
        raise GoalInterfaceError("goal record directory contains a symlink or junction")
    try:
        records_dir.resolve(strict=True).relative_to(store.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise GoalInterfaceError("goal record directory resolves outside its store") from exc
    temporary = destination.with_name(f".{goal_id}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    record["record_path"] = str(destination)
    record["idempotent_reuse"] = False
    record["message"] = _status_message(record)
    return record


def _status_message(record: dict[str, Any]) -> str:
    status = record.get("status")
    count = len(record.get("artifact_inputs", []))
    if status == "awaiting_capability_resolution":
        return (
            f"Goal recorded and {count} source artifact(s) preserved with SHA-256 provenance. "
            "MYTHIC created a non-authorizing planning preview. No adapter was selected and no execution or network activity started."
        )
    if status == "intake_needs_review":
        return (
            f"Goal recorded and {count} source artifact(s) preserved with SHA-256 provenance, "
            "but intake needs review. MYTHIC has not selected an adapter or started execution."
        )
    if status == "input_resolution_failed":
        return "Goal recorded, but one or more file references were missing, ambiguous or unsafe. MYTHIC did not process a partial subset."
    if status == "intake_failed":
        return "Goal recorded, but local artifact intake or planning failed. No execution or network activity started."
    return (
        "Goal recorded. No local file or folder was referenced, so no artifact intake was needed. "
        "The goal is pending deterministic capability resolution; this stage has not started any work."
    )


def load_goal(
    goal_id: str,
    *,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Reload a goal only after verifying its own record and linked source records."""
    if not isinstance(goal_id, str) or not re.fullmatch(r"goal-[0-9a-f]{32}", goal_id):
        raise GoalInterfaceError("invalid goal ID")
    store = Path(goal_store_root).expanduser().resolve(strict=False) if goal_store_root else _goal_store_default().resolve(strict=False)
    record = _read_goal_record(store / "records" / f"{goal_id}.json", store)
    if record.get("intake_id"):
        from .intake import load_intake

        intake = load_intake(record["intake_id"], store_root=intake_store_root)
        if intake.get("integrity_sha256") != record.get("intake_integrity_sha256"):
            raise GoalInterfaceError("linked source intake no longer matches the goal provenance")
        if _artifact_provenance(intake) != record.get("artifact_inputs"):
            raise GoalInterfaceError("goal artifact provenance differs from its preserved intake")
        if (
            record.get("domain_signals") != intake.get("domain_assessment")
            or record.get("capability_hypotheses") != _capability_hypotheses(intake)
            or record.get("candidate_task_classes") != _candidate_task_classes(record["objective"])
        ):
            raise GoalInterfaceError("goal capability hypotheses differ from the verified registry/intake")
    elif (
        record.get("artifact_inputs") != []
        or record.get("domain_signals") != {}
        or record.get("capability_hypotheses") != []
        or record.get("candidate_task_classes") != []
        or record.get("planning_preview_integrity_sha256") is not None
        or record.get("intake_integrity_sha256") is not None
    ):
        raise GoalInterfaceError("goal without a verified intake contains unsupported artifact or capability data")
    if record.get("planning_preview_id"):
        from .planning import load_plan

        plan = load_plan(
            record["planning_preview_id"],
            intake_store_root=intake_store_root,
            plan_store_root=plan_store_root,
        )
        if plan.get("integrity_sha256") != record.get("planning_preview_integrity_sha256"):
            raise GoalInterfaceError("linked planning preview no longer matches the goal provenance")
    record["record_path"] = str(store / "records" / f"{goal_id}.json")
    return record


def route_goal_request(
    context_lines: list[str],
    *,
    processed_digests: set[str] | None = None,
) -> dict[str, Any] | None:
    """Recognize a natural-language work request and record its goal, never execute it."""
    if not isinstance(context_lines, list) or not context_lines:
        return None
    latest = context_lines[-1]
    if not isinstance(latest, str) or not latest.strip():
        return None
    bounded_items = [
        item[-3000:] for item in context_lines[-8:] if isinstance(item, str)
    ]
    bounded_context = "\n".join(bounded_items)[-MAX_CONTEXT_CHARS:]
    actionable = _TASK_INTENT_RE.search(latest)
    is_continuation = not actionable and bool(_CONTINUATION_RE.fullmatch(latest.strip()))
    objective = latest
    relevant_items = bounded_items
    if is_continuation:
        prior_index = next(
            (index for index in range(len(bounded_items) - 2, -1, -1) if _TASK_INTENT_RE.search(bounded_items[index])),
            None,
        )
        if prior_index is not None:
            objective = bounded_items[prior_index]
            start_index = prior_index
            for index in range(prior_index - 1, -1, -1):
                if _TASK_INTENT_RE.search(bounded_items[index]):
                    break
                if _FILE_CONTEXT_RE.search(bounded_items[index]) or _extract_references(bounded_items[index]):
                    start_index = index
            relevant_items = bounded_items[start_index:]
            actionable = _TASK_INTENT_RE.search(objective)
    if not actionable:
        return None
    if not is_continuation:
        # Include the nearest preceding file/attachment context, stopping at the
        # previous unrelated actionable request so stale paths are not reused.
        start_index = len(bounded_items) - 1
        for index in range(len(bounded_items) - 2, -1, -1):
            if _TASK_INTENT_RE.search(bounded_items[index]):
                break
            if _FILE_CONTEXT_RE.search(bounded_items[index]) or _extract_references(bounded_items[index]):
                start_index = index
        relevant_items = bounded_items[start_index:]
    relevant_context = "\n".join(relevant_items)[-MAX_CONTEXT_CHARS:]
    digest = hashlib.sha256((objective.strip() + "\n" + relevant_context).encode("utf-8", "replace")).hexdigest()
    if processed_digests is not None and digest in processed_digests:
        return {"handled": True, "status": "already_received", "message": "MYTHIC has already received this request in the current console session."}
    try:
        record = create_goal(objective, context_text=relevant_context)
    except (GoalInterfaceError, OSError, ValueError, RuntimeError) as exc:
        return {
            "handled": True,
            "status": "failed",
            "message": f"MYTHIC could not record this goal safely: {type(exc).__name__}: {exc}",
        }
    if processed_digests is not None:
        processed_digests.add(digest)
    return {
        "handled": True,
        "status": "goal_recorded",
        "goal_status": record["status"],
        "goal_id": record["goal_id"],
        "artifact_count": len(record.get("artifact_inputs", [])),
        "candidate_count": len(record.get("candidate_task_classes", [])),
        "message": record.get("message") or _status_message(record),
        "issues": record.get("issues", []),
        "execution_started": False,
        "network_access": False,
        "adapter_selected": False,
        "idempotent_reuse": bool(record.get("idempotent_reuse")),
        "request_digest": digest,
    }
