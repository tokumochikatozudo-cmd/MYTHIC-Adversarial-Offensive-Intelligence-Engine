"""Read-only, provenance-bound firmware analysis for HTB Router Web.

This module never boots firmware, executes challenge files, reads flag files, or
contacts the remote instance. It uses e2fsprogs ``debugfs`` in read-only command
mode to inspect a preserved ext2 image and emits a content-addressed report.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import uuid
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mythic_paths import private_data_root

from .intake import IntakeError, load_intake
from .planning import PlanError, load_plan

CHALLENGE_ID = "router_web"
EXPECTED_ARCHIVE_NAME = "router_web.zip"
EXPECTED_MEMBERS = {
    "router_web/rootfs.ext2",
    "router_web/versatile-pb.dtb",
    "router_web/zImage",
    "router_web/run.sh",
}
MAX_TEXT_FILE_BYTES = 256 * 1024
MAX_DEBUGFS_OUTPUT_BYTES = 1024 * 1024
MAX_DEBUGFS_SECONDS = 20
_SAFE_MEMBER_NAME = re.compile(r"^[A-Za-z0-9._/-]{1,240}$")
_SAFE_BASENAME = re.compile(r"^[A-Za-z0-9._-]{1,120}$")


class RouterWebFirmwareError(RuntimeError):
    """The Router Web firmware analysis cannot safely proceed or verify."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _store_root() -> Path:
    base = private_data_root()
    return base / "intake"


def _analysis_root() -> Path:
    base = private_data_root()
    return base / "ctf" / CHALLENGE_ID / "analysis"


def _has_link_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            if current.is_symlink() or (
                hasattr(current, "is_junction") and current.is_junction()
            ):
                return True
        except OSError:
            return True
    return False


def _blob_path(relative_blob: str, expected_sha256: str) -> Path:
    if not isinstance(relative_blob, str) or not relative_blob:
        raise RouterWebFirmwareError("intake blob reference is malformed")
    store = _store_root().resolve(strict=True)
    path = store / relative_blob
    if _has_link_component(path):
        raise RouterWebFirmwareError("intake blob path contains a link or junction")
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(store)
    except (OSError, ValueError) as exc:
        raise RouterWebFirmwareError("intake blob escapes the content store") from exc
    if not resolved.is_file():
        raise RouterWebFirmwareError("intake blob is not a regular file")
    if _sha(resolved.read_bytes()) != expected_sha256:
        raise RouterWebFirmwareError("intake blob failed SHA-256 verification")
    return resolved


def _artifact_map(intake: dict[str, Any]) -> dict[str, dict[str, Any]]:
    archive_record = next(
        (
            item
            for item in intake.get("artifacts", [])
            if item.get("relative_path") == EXPECTED_ARCHIVE_NAME
        ),
        None,
    )
    if not isinstance(archive_record, dict) or archive_record.get("status") != "preserved":
        raise RouterWebFirmwareError("verified intake lacks router_web.zip")
    members = {
        str(item.get("name")): item
        for item in archive_record.get("archive", {}).get("members", [])
        if isinstance(item, dict) and item.get("status") == "preserved"
    }
    if set(members) != EXPECTED_MEMBERS:
        raise RouterWebFirmwareError(
            "preserved Router Web archive member inventory differs from the registered profile"
        )
    return {EXPECTED_ARCHIVE_NAME: archive_record, **members}


def _verified_inputs(
    intake_id: str, planning_preview_id: str
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Path]]:
    try:
        intake = load_intake(intake_id)
        preview = load_plan(planning_preview_id)
    except (IntakeError, PlanError, OSError, ValueError) as exc:
        raise RouterWebFirmwareError(
            "MYTHIC intake or planning preview failed integrity validation"
        ) from exc
    if (
        intake.get("status") != "ready_for_planning_review"
        or intake.get("issues")
        or preview.get("intake_id") != intake_id
        or preview.get("status") != "proposed_for_human_review"
        or preview.get("execution_authorized") is not False
        or preview.get("scope", {}).get("source") != "verified_local_intake_only"
    ):
        raise RouterWebFirmwareError(
            "Router Web requires a complete matching intake and non-authorizing local review plan"
        )
    policy = preview.get("resource_policy", {})
    if any(
        policy.get(key) is not False
        for key in (
            "code_execution_allowed",
            "network_access_allowed",
            "dynamic_testing_allowed",
            "source_mutation_allowed",
        )
    ):
        raise RouterWebFirmwareError(
            "planning preview does not preserve the required static-only policy"
        )
    records = _artifact_map(intake)
    refs = {
        item.get("relative_path"): item
        for item in preview.get("artifact_refs", [])
        if isinstance(item, dict)
    }
    paths: dict[str, Path] = {}
    for name, record in records.items():
        ref = refs.get(name)
        digest = record.get("sha256")
        if (
            not isinstance(ref, dict)
            or ref.get("sha256") != digest
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise RouterWebFirmwareError(
                f"planning preview does not bind the preserved artifact {name}"
            )
        paths[name] = _blob_path(str(record.get("blob", "")), digest)

    archive_path = paths[EXPECTED_ARCHIVE_NAME]
    try:
        with zipfile.ZipFile(archive_path) as archive:
            if archive.testzip() is not None:
                raise RouterWebFirmwareError("Router Web ZIP CRC validation failed")
            names = {item.filename for item in archive.infolist() if not item.is_dir()}
            if names != EXPECTED_MEMBERS:
                raise RouterWebFirmwareError("Router Web ZIP member list changed after intake")
            for name in EXPECTED_MEMBERS:
                if archive.read(name) != paths[name].read_bytes():
                    raise RouterWebFirmwareError(
                        f"archive member {name} differs from its preserved intake blob"
                    )
    except (OSError, zipfile.BadZipFile, KeyError) as exc:
        raise RouterWebFirmwareError("preserved Router Web archive is unreadable") from exc

    rootfs = paths["router_web/rootfs.ext2"].read_bytes()
    if len(rootfs) < 1082 or rootfs[1080:1082] != b"\x53\xef":
        raise RouterWebFirmwareError("rootfs.ext2 does not contain the ext filesystem magic")
    dtb = paths["router_web/versatile-pb.dtb"].read_bytes()
    if not dtb.startswith(bytes.fromhex("d00dfeed")):
        raise RouterWebFirmwareError("device-tree artifact lacks the FDT magic")
    return intake, preview, paths


def preflight_router_web_firmware(
    intake_id: str, planning_preview_id: str
) -> dict[str, Any]:
    """Verify immutable local inputs; this function performs no external action."""
    intake, preview, paths = _verified_inputs(intake_id, planning_preview_id)
    return {
        "challenge_id": CHALLENGE_ID,
        "intake_id": intake_id,
        "intake_integrity_sha256": intake["integrity_sha256"],
        "planning_preview_id": planning_preview_id,
        "planning_preview_integrity_sha256": preview["integrity_sha256"],
        "artifacts": {
            name: {"sha256": _sha(path.read_bytes()), "size_bytes": path.stat().st_size}
            for name, path in sorted(paths.items())
        },
        "execution_policy": {
            "filesystem_access": "read_only_debugfs",
            "execute_firmware_or_scripts": False,
            "read_flag_files": False,
            "network_access": False,
            "remote_target_interaction": False,
            "source_mutation": False,
        },
    }


def _run_debugfs(image_path: Path, command: str) -> str:
    """Run one fixed read-only debugfs command with strict time/output bounds."""
    allowed_directories = {
        "/opt/router-web-panel",
        "/opt/router-web-panel/templates",
        "/opt/router-management",
    }
    if not isinstance(command, str):
        raise RouterWebFirmwareError("debugfs command is outside the read-only allowlist")
    if command.startswith("ls -l "):
        if command[6:] not in allowed_directories:
            raise RouterWebFirmwareError("debugfs directory is outside the read-only allowlist")
    elif command.startswith("cat "):
        virtual_path = command[4:]
        parent, separator, basename = virtual_path.rpartition("/")
        if (
            not separator
            or parent not in allowed_directories
            or not _SAFE_BASENAME.fullmatch(basename)
            or basename == "flag.txt"
        ):
            raise RouterWebFirmwareError("debugfs file is outside the read-only allowlist")
    else:
        raise RouterWebFirmwareError("debugfs command is outside the read-only allowlist")
    if any(token in command for token in (";", "&&", "||", "`", "$", "\\", "\n")):
        raise RouterWebFirmwareError("debugfs command contains forbidden syntax")

    if os.name == "nt":
        wsl = shutil.which("wsl.exe") or "wsl.exe"
        path_result = subprocess.run(
            [wsl, "-e", "wslpath", "-a", str(image_path)],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if path_result.returncode != 0:
            raise RouterWebFirmwareError("WSL could not resolve the preserved ext2 image path")
        image_arg = path_result.stdout.decode("utf-8", "replace").strip()
        tool_result = subprocess.run(
            [wsl, "-e", "sh", "-lc", "command -v debugfs"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if tool_result.returncode != 0:
            raise RouterWebFirmwareError("WSL does not provide the optional e2fsprogs debugfs tool")
        debugfs = tool_result.stdout.decode("utf-8", "replace").strip()
        if not debugfs.startswith("/") or "\n" in debugfs:
            raise RouterWebFirmwareError("WSL returned an invalid debugfs executable path")
        argv = [wsl, "-e", debugfs, "-R", command, image_arg]
    else:
        debugfs = shutil.which("debugfs")
        if not debugfs:
            raise RouterWebFirmwareError("debugfs is not installed; install e2fsprogs")
        argv = [debugfs, "-R", command, str(image_path)]

    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            timeout=MAX_DEBUGFS_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RouterWebFirmwareError("read-only debugfs inspection failed or timed out") from exc
    stdout = result.stdout or b""
    stderr = result.stderr or b""
    if len(stdout) + len(stderr) > MAX_DEBUGFS_OUTPUT_BYTES:
        raise RouterWebFirmwareError("debugfs output exceeded the configured size limit")
    text = stdout.decode("utf-8", "replace")
    if result.returncode != 0 or any(
        marker in text.casefold()
        for marker in ("filesystem not open", "file not found", "command not found")
    ):
        raise RouterWebFirmwareError("debugfs could not read the requested filesystem path")
    return text


def _directory_files(output: str) -> list[tuple[str, int]]:
    files: list[tuple[str, int]] = []
    for line in output.splitlines():
        match = re.match(r"^\s*\d+\s+(\d{5,6})\s+\(\d+\).*?\s+([A-Za-z0-9._-]+)\s*$", line)
        if not match:
            continue
        mode, name = match.groups()
        if mode.startswith("100") and _SAFE_BASENAME.fullmatch(name):
            files.append((name, int(mode)))
    return files


def _strip_debugfs_banner(output: str) -> str:
    lines = output.splitlines(keepends=True)
    if lines and lines[0].startswith("debugfs "):
        return "".join(lines[1:])
    return output


def _redact_text(value: str) -> str:
    value = re.sub(
        r"(?im)^(\s*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)\s*[=:]\s*).+$",
        r"\1[REDACTED]",
        value,
    )
    return re.sub(r"HTB\{[^}\r\n]{1,200}\}", "HTB{[REDACTED]}", value)


def _static_findings(path: str, content: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    rules = (
        (
            "MUSTACHE_UNESCAPED_OUTPUT",
            re.compile(r"\{\{\{\s*[^{}]+\s*\}\}\}|\{\{&\s*[^{}]+\}\}"),
            "Template contains an unescaped Mustache output expression; review the data source and output context.",
        ),
        (
            "SHELL_DYNAMIC_EVALUATION",
            re.compile(r"(?i)\b(?:eval|sh\s+-c|bash\s+-c)\b|\$\([^)]{1,160}\)"),
            "Shell source contains dynamic command evaluation syntax; trace whether untrusted input can reach it.",
        ),
        (
            "COMMAND_EXECUTION_API",
            re.compile(r"(?i)\b(?:os\.system|subprocess\.(?:Popen|run|call)|child_process\.exec)\b"),
            "Source references a command-execution API; determine whether arguments are controlled by request data.",
        ),
        (
            "PATH_TRAVERSAL_LITERAL",
            re.compile(r"(?:\.\./|%2e%2e%2f|%2e%2e/)"),
            "Source contains a path-traversal-like literal; this is a review lead, not proof of a vulnerability.",
        ),
    )
    for line_number, line in enumerate(content.splitlines(), 1):
        safe_line = _redact_text(line)[:240]
        for rule_id, pattern, description in rules:
            if pattern.search(line):
                findings.append(
                    {
                        "rule_id": rule_id,
                        "path": path,
                        "line": line_number,
                        "classification": "review_candidate",
                        "confidence": "low",
                        "description": description,
                        "evidence_excerpt": safe_line,
                    }
                )
    return findings


def _text_observations(path: str, content: str) -> dict[str, Any]:
    """Extract structure only; never copy configuration values into the report."""
    suffix = Path(path).suffix.lower()
    observations: dict[str, Any] = {}
    if suffix == ".mustache":
        observations["template_variables"] = sorted(
            set(
                re.findall(
                    r"\{\{\{?\s*&?\s*([A-Za-z_][A-Za-z0-9_.-]{0,80})",
                    content,
                )
            )
        )[:128]
        observations["template_sections"] = sorted(
            set(
                re.findall(
                    r"\{\{[#/^]\s*([A-Za-z_][A-Za-z0-9_.-]{0,80})\s*\}\}",
                    content,
                )
            )
        )[:128]
    elif suffix == ".cfg":
        sections: set[str] = set()
        keys: set[str] = set()
        for line in content.splitlines():
            stripped = line.strip()
            section = re.fullmatch(r"\[([A-Za-z0-9_. -]{1,80})\]", stripped)
            if section:
                sections.add(section.group(1))
                continue
            setting = re.match(r"^([A-Za-z_][A-Za-z0-9_.-]{0,80})\s*[=:]", stripped)
            if setting:
                keys.add(setting.group(1))
        observations["config_sections"] = sorted(sections)[:64]
        observations["config_keys"] = sorted(keys)[:128]
        observations["sensitive_setting_names"] = sorted(
            key
            for key in keys
            if re.search(r"(?i)password|passwd|secret|token|api[_-]?key|private[_-]?key", key)
        )[:64]
    elif suffix == ".sh":
        commands: set[str] = set()
        shell_builtins = {
            "break",
            "case",
            "continue",
            "done",
            "echo",
            "esac",
            "exit",
            "fi",
            "for",
            "in",
            "read",
            "shift",
            "then",
            "while",
        }
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", stripped):
                continue
            match = re.match(r"^(?:exec\s+)?([A-Za-z0-9_.-]{1,80})\b", stripped)
            if match:
                command = match.group(1)
                if command not in shell_builtins and not command.startswith("-"):
                    commands.add(command)
        observations["shell_command_names"] = sorted(commands)[:64]
    return observations


def _atomic_write(path: Path, raw: bytes) -> None:
    if _has_link_component(path.parent) or path.is_symlink():
        raise RouterWebFirmwareError("analysis artifact path contains a link or junction")
    path.parent.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path.parent) or path.is_symlink():
        raise RouterWebFirmwareError("analysis artifact path changed during creation")
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists() and path.read_bytes() != raw:
            raise RouterWebFirmwareError("refusing to overwrite a conflicting analysis artifact")
        if not path.exists():
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _append_event(path: Path, run_id: str, payload: dict[str, Any]) -> None:
    previous = "0" * 64
    sequence = 1
    if path.exists():
        existing = _verify_events(path, run_id)
        previous = existing[-1]["event_sha256"]
        sequence = len(existing) + 1
    body = {
        "sequence": sequence,
        "run_id": run_id,
        "event_type": "firmware_analysis_preserved",
        "captured_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "payload": payload,
        "previous_sha256": previous,
    }
    event = {**body, "event_sha256": _sha(_canonical(body))}
    with path.open("ab") as handle:
        handle.write(_canonical(event) + b"\n")
        handle.flush()
        os.fsync(handle.fileno())


def _verify_events(path: Path, run_id: str) -> list[dict[str, Any]]:
    if _has_link_component(path.parent) or path.is_symlink():
        raise RouterWebFirmwareError("analysis event history contains a link or junction")
    events: list[dict[str, Any]] = []
    previous = "0" * 64
    for expected, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RouterWebFirmwareError("analysis event history contains invalid JSON") from exc
        body = {key: value for key, value in event.items() if key != "event_sha256"}
        if (
            event.get("sequence") != expected
            or event.get("run_id") != run_id
            or event.get("previous_sha256") != previous
            or event.get("event_sha256") != _sha(_canonical(body))
        ):
            raise RouterWebFirmwareError("analysis event hash chain or sequence is invalid")
        previous = event["event_sha256"]
        events.append(event)
    return events


def analyze_router_web_firmware(
    intake_id: str,
    *,
    planning_preview_id: str,
    debugfs_runner: Callable[[Path, str], str] | None = None,
) -> dict[str, Any]:
    """Analyze the preserved ext2 image without executing firmware or contacting a target."""
    _intake, preview, paths = _verified_inputs(intake_id, planning_preview_id)
    runner = debugfs_runner or _run_debugfs
    rootfs = paths["router_web/rootfs.ext2"]
    directories = (
        "/opt/router-web-panel",
        "/opt/router-web-panel/templates",
        "/opt/router-management",
    )
    file_inventory: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    inspected_text_files = 0
    for directory in directories:
        listing = runner(rootfs, f"ls -l {directory}")
        for name, _mode in _directory_files(listing):
            if name in {".", "..", "flag.txt"}:
                continue
            virtual_path = f"{directory}/{name}"
            if not _SAFE_MEMBER_NAME.fullmatch(virtual_path):
                continue
            if Path(name).suffix.lower() not in {
                ".sh", ".cfg", ".mustache", ".html", ".js", ".json", ".py", ".txt"
            }:
                continue
            raw_text = _strip_debugfs_banner(
                runner(rootfs, f"cat {virtual_path}")
            ).encode("utf-8")
            if len(raw_text) > MAX_TEXT_FILE_BYTES:
                file_inventory.append(
                    {"path": virtual_path, "status": "skipped_size_limit", "size_bytes": len(raw_text)}
                )
                continue
            content = raw_text.decode("utf-8", "replace")
            sanitized = _redact_text(content)
            digest = _sha(raw_text)
            file_inventory.append(
                {
                    "path": virtual_path,
                    "status": "read_only_inspected",
                    "size_bytes": len(raw_text),
                    "sha256": digest,
                    "line_count": len(content.splitlines()),
                    "redactions_applied": sanitized != content,
                    "structural_observations": _text_observations(
                        virtual_path, content
                    ),
                }
            )
            findings.extend(_static_findings(virtual_path, content))
            inspected_text_files += 1

    launcher = paths["router_web/run.sh"].read_text(encoding="utf-8", errors="replace")
    launcher_findings = _static_findings("router_web/run.sh", launcher)
    findings.extend(launcher_findings)
    run_id = f"rweb-{uuid.uuid4().hex}"
    report_body = {
        "schema_version": 1,
        "run_id": run_id,
        "challenge_id": CHALLENGE_ID,
        "created_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "intake_id": intake_id,
        "planning_preview_id": planning_preview_id,
        "planning_preview_integrity_sha256": preview["integrity_sha256"],
        "source_artifacts": {
            name: {"sha256": _sha(path.read_bytes()), "size_bytes": path.stat().st_size}
            for name, path in sorted(paths.items())
        },
        "filesystem": {
            "format": "ext2",
            "inspection_tool": "debugfs_read_only",
            "directories_inspected": list(directories),
            "text_files_inspected": inspected_text_files,
            "files": file_inventory,
            "flag_files_read": False,
        },
        "firmware_launcher": {
            "path": "router_web/run.sh",
            "sha256": _sha(paths["router_web/run.sh"].read_bytes()),
            "executed": False,
            "static_findings": launcher_findings,
            "structural_observations": _text_observations(
                "router_web/run.sh", launcher
            ),
        },
        "findings": findings,
        "limitations": [
            "Static indicators are review candidates, not confirmed vulnerabilities.",
            "No firmware, shell script, service, or binary was executed.",
            "No remote endpoint was contacted.",
            "No local flag file was read or accepted as proof of remote completion.",
            "QEMU boot and dynamic behavior remain unvalidated.",
        ],
        "policy": {
            "network_access": False,
            "code_execution": False,
            "source_mutation": False,
            "flag_file_access": False,
        },
    }
    report_sha256 = _sha(_canonical(report_body))
    report = {**report_body, "report_sha256": report_sha256}
    run_dir = _analysis_root() / run_id
    if run_dir.exists():
        raise RouterWebFirmwareError("analysis run ID collision")
    run_dir.mkdir(parents=True, exist_ok=False)
    if _has_link_component(run_dir):
        raise RouterWebFirmwareError("analysis run directory contains a link or junction")
    _atomic_write(run_dir / "report.json", _canonical(report) + b"\n")
    _append_event(
        run_dir / "events.jsonl",
        run_id,
        {"report_sha256": report_sha256, "intake_id": intake_id},
    )
    return {
        "status": "analysis_preserved",
        "run_id": run_id,
        "report_sha256": report_sha256,
        "report_path": str(run_dir / "report.json"),
        "files_inspected": inspected_text_files,
        "finding_count": len(findings),
        "network_access": False,
    }


def verify_router_web_firmware_analysis(run_id: str) -> dict[str, Any]:
    """Independently verify report, source bindings and append-only event chain."""
    if not isinstance(run_id, str) or not re.fullmatch(r"rweb-[0-9a-f]{32}", run_id):
        raise RouterWebFirmwareError("Router Web analysis run ID is malformed")
    root = _analysis_root().resolve(strict=True)
    run_dir = root / run_id
    if _has_link_component(run_dir) or not run_dir.is_dir():
        raise RouterWebFirmwareError("analysis run directory is missing or linked")
    try:
        run_dir.resolve(strict=True).relative_to(root)
        report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise RouterWebFirmwareError("preserved firmware analysis report is unreadable") from exc
    supplied_digest = report.pop("report_sha256", None)
    if (
        report.get("run_id") != run_id
        or report.get("challenge_id") != CHALLENGE_ID
        or not isinstance(supplied_digest, str)
        or supplied_digest != _sha(_canonical(report))
    ):
        raise RouterWebFirmwareError("firmware analysis report integrity validation failed")
    _intake, _preview, paths = _verified_inputs(
        report.get("intake_id"), report.get("planning_preview_id")
    )
    current_hashes = {
        name: _sha(path.read_bytes()) for name, path in sorted(paths.items())
    }
    recorded_hashes = {
        name: value.get("sha256")
        for name, value in report.get("source_artifacts", {}).items()
        if isinstance(value, dict)
    }
    if current_hashes != recorded_hashes:
        raise RouterWebFirmwareError("source artifact hashes differ from the analysis report")
    events = _verify_events(run_dir / "events.jsonl", run_id)
    if (
        len(events) != 1
        or events[0].get("payload", {}).get("report_sha256") != supplied_digest
    ):
        raise RouterWebFirmwareError("analysis event chain does not bind the preserved report")
    return {
        "status": "verified_static_analysis",
        "run_id": run_id,
        "report_sha256": supplied_digest,
        "source_artifacts_valid": True,
        "event_chain_valid": True,
        "network_access": False,
        "remote_challenge_solved": False,
    }
