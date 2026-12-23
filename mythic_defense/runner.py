"""Local scanner process boundary. All commands are argument arrays; shell execution is disabled."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .ast_scanner import scan_python_tree
from .normalize import normalize, redact_text, sanitize_raw

SCANNER_NAMES = ("python-ast", "osv", "trivy", "semgrep")
EXCLUDED_DIRS = (
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
)


def tool_path(name: str) -> str | None:
    executable_name = {"osv": "osv-scanner", "trivy": "trivy", "semgrep": "semgrep"}[
        name
    ]
    discovered = shutil.which(executable_name)
    if discovered:
        return discovered
    # WinGet can update the user PATH after the long-lived workspace process started.
    # Resolve only the two known package locations instead of searching the whole disk.
    if os.name == "nt" and name in {"osv", "trivy"}:
        package_prefix = {"osv": "Google.OSVScanner_", "trivy": "AquaSecurity.Trivy_"}[
            name
        ]
        package_root = (
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Microsoft"
            / "WinGet"
            / "Packages"
        )
        if package_root.is_dir():
            for package in package_root.glob(package_prefix + "*"):
                candidate = package / f"{executable_name}.exe"
                if candidate.is_file():
                    return str(candidate)
    return None


def tool_version(name: str, executable: str) -> str:
    try:
        result = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            shell=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    output = (result.stdout or result.stderr).strip().splitlines()
    return redact_text(output[0])[:120] if output else "unknown"


def build_command(name: str, executable: str, target: Path, rules: Path) -> list[str]:
    if name == "osv":
        command = [
            executable,
            "scan",
            "source",
            "--format",
            "json",
            "--offline",
            "--recursive",
            str(target),
        ]
        for directory in EXCLUDED_DIRS:
            command.extend(["--x-exclude", directory])
        return command
    if name == "trivy":
        return [
            executable,
            "fs",
            "--format",
            "json",
            "--no-progress",
            "--offline-scan",
            "--skip-db-update",
            "--skip-java-db-update",
            "--skip-check-update",
            "--skip-version-check",
            "--scanners",
            "vuln,misconfig,secret",
            "--skip-dirs",
            ",".join(f"**/{directory}" for directory in EXCLUDED_DIRS),
            str(target),
        ]
    if name == "semgrep":
        command = [
            executable,
            "scan",
            "--json",
            "--metrics=off",
            "--config",
            str(rules),
        ]
        for directory in EXCLUDED_DIRS:
            command.extend(["--exclude", directory])
        command.append(str(target))
        return command
    raise ValueError(f"Unsupported scanner: {name}")


def execute_scanner(name: str, target: Path, timeout: int) -> dict[str, Any]:
    if name == "python-ast":
        return scan_python_tree(target)
    executable = tool_path(name)
    if not executable:
        return {
            "scanner": name,
            "status": "missing_tool",
            "version": None,
            "findings": [],
        }

    rules = Path(__file__).parent / "rules" / "python-security.yml"
    command = build_command(name, executable, target, rules)
    version = tool_version(name, executable)
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SEMGREP_SEND_METRICS"] = "off"
    try:
        result = subprocess.run(
            command,
            cwd=str(target),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return {
            "scanner": name,
            "status": "error",
            "version": version,
            "error": f"Timed out after {timeout} seconds",
            "findings": [],
        }
    except OSError as exc:
        return {
            "scanner": name,
            "status": "error",
            "version": version,
            "error": redact_text(str(exc)),
            "findings": [],
        }

    stdout = result.stdout.strip()
    if not stdout and name == "osv" and result.returncode == 128:
        return {
            "scanner": name,
            "status": "no_supported_artifacts",
            "version": version,
            "return_code": result.returncode,
            "findings": [],
            "raw": {"results": []},
        }
    try:
        document = json.loads(stdout) if stdout else {}
        if not isinstance(document, dict):
            raise ValueError("Scanner output root must be a JSON object")
    except (json.JSONDecodeError, ValueError) as exc:
        return {
            "scanner": name,
            "status": "error",
            "version": version,
            "return_code": result.returncode,
            "error": f"Invalid JSON scanner output: {redact_text(str(exc))}; stderr: {redact_text(result.stderr)[-1000:]}",
            "findings": [],
        }

    # OSV-Scanner and Semgrep use exit status 1 for findings. Trivy's configured
    # default is exit 0 for findings, so a non-zero Trivy code is an execution error.
    valid_return_codes = {0, 1} if name in {"osv", "semgrep"} else {0}
    if result.returncode not in valid_return_codes:
        return {
            "scanner": name,
            "status": "error",
            "version": version,
            "return_code": result.returncode,
            "error": redact_text(
                result.stderr or f"Scanner exited with status {result.returncode}"
            )[-1500:],
            "findings": [],
            "raw": sanitize_raw(document),
        }
    findings = normalize(name, document, target, version)
    return {
        "scanner": name,
        "status": "completed",
        "version": version,
        "return_code": result.returncode,
        "findings": [finding.to_dict() for finding in findings],
        "raw": sanitize_raw(document),
    }
