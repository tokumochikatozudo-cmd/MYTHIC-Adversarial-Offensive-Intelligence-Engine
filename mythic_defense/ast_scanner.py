"""Small deterministic Python AST checks; scanned source is parsed but never executed."""

from __future__ import annotations

import ast
import os
import sys
from pathlib import Path
from typing import Any

from .models import Evidence, Finding, make_finding

SCANNER_VERSION = f"stdlib-ast-{sys.version_info.major}.{sys.version_info.minor}"
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "runs",
    "agent-workspaces",
    "sessions",
    "logs",
}
MAX_SOURCE_BYTES = 2 * 1024 * 1024


def _call_name(node: ast.expr) -> str:
    parts: list[str] = []
    current: ast.expr = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))


class _RuleVisitor(ast.NodeVisitor):
    def __init__(self, path: str, source: str) -> None:
        self.path = path
        self.source_lines = source.splitlines()
        self.findings: list[Finding] = []

    def _add(
        self,
        node: ast.Call,
        *,
        rule_id: str,
        title: str,
        description: str,
        severity: str,
        cwe: str,
    ) -> None:
        line = getattr(node, "lineno", None)
        end_line = getattr(node, "end_lineno", line)
        evidence = Evidence(
            kind="code",
            path=self.path,
            line_start=line if isinstance(line, int) else None,
            line_end=end_line if isinstance(end_line, int) else None,
            source_id=rule_id,
            message=title,
        )
        self.findings.append(
            make_finding(
                scanner="mythic-python-ast",
                scanner_version=SCANNER_VERSION,
                rule_id=rule_id,
                title=title,
                description=description,
                severity=severity,
                confidence=0.8,
                evidence=evidence,
                weakness_ids=(cwe,),
            )
        )

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802 - ast visitor API
        name = _call_name(node.func)
        if name in {"eval", "exec"}:
            self._add(
                node,
                rule_id="PY-DYNAMIC-EVAL",
                title="Dynamic code evaluation",
                description=(
                    "This call evaluates dynamically supplied Python code. Confirm the input is "
                    "trusted and prefer a constrained parser or explicit dispatch table."
                ),
                severity="high",
                cwe="CWE-95",
            )
        elif name in {
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_call",
            "subprocess.check_output",
        } and any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        ):
            self._add(
                node,
                rule_id="PY-SUBPROCESS-SHELL-TRUE",
                title="Subprocess enables shell parsing",
                description=(
                    "This subprocess call enables shell parsing. Prefer an argument list with "
                    "shell disabled and validate any values that enter the command."
                ),
                severity="medium",
                cwe="CWE-78",
            )
        elif name.startswith("requests.") and any(
            keyword.arg == "verify"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is False
            for keyword in node.keywords
        ):
            self._add(
                node,
                rule_id="PY-TLS-VERIFY-FALSE",
                title="TLS certificate verification disabled",
                description=(
                    "This Requests call disables TLS certificate verification. Restore certificate "
                    "validation unless a narrowly scoped test fixture requires otherwise."
                ),
                severity="medium",
                cwe="CWE-295",
            )
        elif name in {"pickle.load", "pickle.loads"}:
            self._add(
                node,
                rule_id="PY-UNSAFE-PICKLE",
                title="Pickle deserialization requires trusted input",
                description=(
                    "Unpickling untrusted data can invoke attacker-controlled behavior. Confirm the "
                    "artifact's provenance or use a data-only serialization format."
                ),
                severity="high",
                cwe="CWE-502",
            )
        self.generic_visit(node)


def scan_python_tree(root: Path) -> dict[str, Any]:
    """Scan Python source files below root without following symlinks or executing code."""

    root = root.resolve(strict=True)
    findings: list[Finding] = []
    scanned_files = 0
    parse_errors = 0
    oversized_files = 0

    for current, directories, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        directories[:] = [
            name
            for name in directories
            if name not in SKIP_DIRS and not (current_path / name).is_symlink()
        ]
        for filename in filenames:
            if not filename.endswith(".py"):
                continue
            path = current_path / filename
            if path.is_symlink():
                continue
            try:
                relative = path.resolve(strict=True).relative_to(root).as_posix()
                if path.stat().st_size > MAX_SOURCE_BYTES:
                    oversized_files += 1
                    continue
                source = path.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=relative)
            except (OSError, SyntaxError, ValueError):
                parse_errors += 1
                continue
            scanned_files += 1
            visitor = _RuleVisitor(relative, source)
            visitor.visit(tree)
            findings.extend(visitor.findings)

    return {
        "scanner": "python-ast",
        "status": "completed",
        "version": SCANNER_VERSION,
        "scanned_files": scanned_files,
        "parse_errors": parse_errors,
        "oversized_files_skipped": oversized_files,
        "findings": [finding.to_dict() for finding in findings],
        "raw": {
            "scanner": "mythic-python-ast",
            "version": SCANNER_VERSION,
            "scanned_files": scanned_files,
            "parse_errors": parse_errors,
            "oversized_files_skipped": oversized_files,
            "rule_ids": [
                "PY-DYNAMIC-EVAL",
                "PY-SUBPROCESS-SHELL-TRUE",
                "PY-TLS-VERIFY-FALSE",
                "PY-UNSAFE-PICKLE",
            ],
        },
    }
