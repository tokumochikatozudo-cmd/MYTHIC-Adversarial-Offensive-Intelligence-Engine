"""Small deterministic Python AST checks; scanned source is parsed but never executed."""

from __future__ import annotations

import ast
import io
import os
import sys
import tokenize
from pathlib import Path, PurePosixPath
from typing import Any

from .models import Evidence, Finding, make_finding

SCANNER_VERSION = f"stdlib-ast-{sys.version_info.major}.{sys.version_info.minor}-import-aliases-v2"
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
MAX_SCAN_FILES = 256
MAX_SCAN_TOTAL_BYTES = 64 * 1024 * 1024
MAX_AST_NODES_PER_FILE = 100_000
MAX_SCAN_FINDINGS = 1_000
MAX_SCAN_DEPTH = 16
MAX_SCAN_DIRECTORIES = 2_048
MAX_SCAN_FILES_PER_DIRECTORY = 4_096


def decode_python_source(raw_source: bytes) -> str:
    """Decode Python source using its PEP 263 declaration and strict bytes."""
    if not isinstance(raw_source, bytes):
        raise TypeError("Python source must be bytes")
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw_source).readline)
    return raw_source.decode(encoding)


def _call_name(node: ast.expr) -> str:
    parts: list[str] = []
    current: ast.expr = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))


def _static_import_aliases(tree: ast.AST) -> dict[str, str]:
    """Resolve unambiguous, unshadowed static import aliases in one module.

    This is deliberately conservative. If a candidate alias is assigned,
    deleted, used as an argument/definition name, or imported to a conflicting
    target anywhere in the module, it is not resolved. The scanner therefore
    avoids guessing across scopes or attempting general data-flow analysis.
    """
    candidates: dict[str, set[str]] = {}
    shadowed: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadowed.add(node.id)
        elif isinstance(node, ast.arg):
            shadowed.add(node.arg)
        elif isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ) or (isinstance(node, ast.ExceptHandler) and isinstance(node.name, str)):
            shadowed.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            shadowed.update(node.names)

        if isinstance(node, ast.Import):
            for imported in node.names:
                local_name = imported.asname or imported.name.split(".", 1)[0]
                # Without ``as``, Python binds the top-level package name.
                target = imported.name if imported.asname else local_name
                candidates.setdefault(local_name, set()).add(target)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for imported in node.names:
                if imported.name == "*":
                    continue
                local_name = imported.asname or imported.name
                target = f"{node.module}.{imported.name}"
                candidates.setdefault(local_name, set()).add(target)

    aliases: dict[str, str] = {}
    for local_name, targets in candidates.items():
        if local_name in shadowed or len(targets) != 1:
            continue
        target = next(iter(targets))
        if target in {"builtins.eval", "builtins.exec"}:
            target = target.rsplit(".", 1)[-1]
        aliases[local_name] = target
    return aliases


def _resolve_call_alias(name: str, aliases: dict[str, str]) -> str:
    direct = aliases.get(name)
    if direct is not None:
        return direct
    first, separator, remainder = name.partition(".")
    target = aliases.get(first, first)
    return f"{target}.{remainder}" if separator else target


class _RuleVisitor(ast.NodeVisitor):
    def __init__(
        self,
        path: str,
        source: str,
        *,
        aliases: dict[str, str] | None = None,
        max_findings: int = MAX_SCAN_FINDINGS,
    ) -> None:
        self.path = path
        self.findings: list[Finding] = []
        self.max_findings = max_findings
        self.truncated = False
        self.aliases = aliases or {}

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

    def visit_Call(self, node: ast.Call) -> None:
        name = _resolve_call_alias(_call_name(node.func), self.aliases)
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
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

    def generic_visit(self, node: ast.AST) -> None:
        # Stop traversing as soon as the finding budget is exhausted. This is
        # deliberately a reporting ceiling, not a security verdict.
        if len(self.findings) >= self.max_findings:
            self.truncated = True
            return
        super().generic_visit(node)


def scan_python_sources(
    sources: list[tuple[str, bytes]],
    *,
    max_files: int = MAX_SCAN_FILES,
    max_total_bytes: int = MAX_SCAN_TOTAL_BYTES,
    max_file_bytes: int = MAX_SOURCE_BYTES,
    max_findings: int = MAX_SCAN_FINDINGS,
) -> dict[str, Any]:
    """Scan already-preserved Python source bytes with deterministic resource limits.

    Source labels are relative evidence paths. The function parses bytes only;
    it never imports, compiles, executes or evaluates the reviewed project.
    """
    limits = (max_files, max_total_bytes, max_file_bytes, max_findings)
    if any(type(value) is not int or value < 1 for value in limits):
        raise ValueError("AST scan limits must be positive integers")

    normalized: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    for raw_path, raw_source in sources:
        if not isinstance(raw_path, str) or not isinstance(raw_source, bytes):
            raise TypeError("Python sources must be (relative_path, bytes) pairs")
        relative = raw_path.replace("\\", "/")
        parsed = PurePosixPath(relative)
        if (
            not relative
            or parsed.is_absolute()
            or ".." in parsed.parts
            or re_drive_prefix(relative)
            or parsed.suffix.casefold() != ".py"
        ):
            raise ValueError("Python source evidence paths must be safe relative .py paths")
        key = relative.casefold()
        if key in seen:
            raise ValueError("Python source evidence paths must be unique")
        seen.add(key)
        normalized.append((relative, raw_source))

    normalized.sort(key=lambda item: item[0].casefold())
    findings: list[dict[str, Any]] = []
    scanned_files = 0
    parse_errors = 0
    oversized_files = 0
    ast_node_limit_files = 0
    total_bytes = 0
    omitted_files = max(0, len(normalized) - max_files)
    total_limit_files = 0
    findings_truncated = False

    for relative, raw_source in normalized[:max_files]:
        if len(raw_source) > max_file_bytes:
            oversized_files += 1
            continue
        if total_bytes + len(raw_source) > max_total_bytes:
            total_limit_files += 1
            continue
        total_bytes += len(raw_source)
        remaining_findings = max_findings - len(findings)
        if remaining_findings <= 0:
            findings_truncated = True
            break
        try:
            # Python source encoding is defined by PEP 263. Honor a valid
            # encoding cookie and UTF-8 BOM, and reject undecodable bytes
            # rather than silently replacing them and analyzing altered text.
            source = decode_python_source(raw_source)
            tree = ast.parse(source, filename=relative)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            parse_errors += 1
            continue

        node_count = 0
        try:
            for node_count, _node in enumerate(ast.walk(tree), start=1):
                if node_count > MAX_AST_NODES_PER_FILE:
                    raise OverflowError("ast_node_limit")
            visitor = _RuleVisitor(
                relative,
                source,
                aliases=_static_import_aliases(tree),
                max_findings=remaining_findings,
            )
            # The visitor uses only fixed syntax rules and stores no source
            # snippets or literal values in the finding record.
            visitor.visit(tree)
        except OverflowError:
            ast_node_limit_files += 1
            continue
        except (RecursionError, MemoryError):
            ast_node_limit_files += 1
            continue

        scanned_files += 1
        for finding in visitor.findings:
            if len(findings) >= max_findings:
                findings_truncated = True
                break
            item = finding.to_dict()
            # Detection timestamps are deliberately omitted from this
            # deterministic artifact so independent reproduction is stable.
            item.pop("detected_at", None)
            findings.append(item)
        if visitor.truncated:
            findings_truncated = True
        if findings_truncated:
            break

    limits_reached = bool(
        omitted_files
        or total_limit_files
        or oversized_files
        or ast_node_limit_files
        or parse_errors
        or findings_truncated
    )
    return {
        "scanner": "python-ast",
        "status": "completed_with_limits" if limits_reached else "completed",
        "version": SCANNER_VERSION,
        "source_files_provided": len(normalized),
        "scanned_files": scanned_files,
        "parse_errors": parse_errors,
        "oversized_files_skipped": oversized_files,
        "ast_node_limit_files": ast_node_limit_files,
        "omitted_files_by_file_limit": omitted_files,
        "files_skipped_by_total_byte_limit": total_limit_files,
        "bytes_parsed": total_bytes,
        "finding_count": len(findings),
        "findings_truncated": findings_truncated,
        "rule_ids": [
            "PY-DYNAMIC-EVAL",
            "PY-SUBPROCESS-SHELL-TRUE",
            "PY-TLS-VERIFY-FALSE",
            "PY-UNSAFE-PICKLE",
        ],
        "findings": findings,
        "limits": {
            "max_files": max_files,
            "max_total_bytes": max_total_bytes,
            "max_file_bytes": max_file_bytes,
            "max_ast_nodes_per_file": MAX_AST_NODES_PER_FILE,
            "max_findings": max_findings,
        },
        "policy": {
            "source_execution": False,
            "imports_performed": False,
            "network_access": False,
            "source_mutation": False,
        },
    }


def re_drive_prefix(value: str) -> bool:
    """Reject Windows drive-qualified evidence labels on every host platform."""
    return len(value) >= 2 and value[0].isalpha() and value[1] == ":"


def scan_python_tree(
    root: Path,
    *,
    max_files: int = MAX_SCAN_FILES,
    max_total_bytes: int = MAX_SCAN_TOTAL_BYTES,
) -> dict[str, Any]:
    """Scan a local directory with deterministic depth, file and byte ceilings."""
    if type(max_files) is not int or max_files < 1:
        raise ValueError("max_files must be a positive integer")
    if type(max_total_bytes) is not int or max_total_bytes < 1:
        raise ValueError("max_total_bytes must be a positive integer")
    requested = Path(root).expanduser()
    if str(requested).startswith(("\\\\", "//")):
        raise ValueError("network/UNC source trees are not accepted")
    absolute = Path(os.path.abspath(requested))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        junction = getattr(current, "is_junction", None)
        if current.is_symlink() or bool(junction and junction()):
            raise ValueError("source tree path contains a symlink or junction")
    root = requested.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("source tree must be a local directory")

    files: list[tuple[str, Path]] = []
    candidates_seen = 0
    omitted_depth = 0
    omitted_directory_limit = 0
    omitted_file_directory_limit = 0
    directories_visited = 0
    for current_name, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        if directories_visited >= MAX_SCAN_DIRECTORIES:
            omitted_directory_limit += len(directories) or 1
            directories[:] = []
        else:
            directories_visited += 1
        current_path = Path(current_name)
        depth = len(current_path.relative_to(root).parts)
        retained: list[str] = []
        for name in sorted(directories):
            candidate = current_path / name
            junction = getattr(candidate, "is_junction", None)
            if name.casefold() in {item.casefold() for item in SKIP_DIRS}:
                continue
            if candidate.is_symlink() or bool(junction and junction()):
                continue
            if depth >= MAX_SCAN_DEPTH:
                omitted_depth += 1
                continue
            retained.append(name)
        directories[:] = retained
        filenames.sort()
        python_files_in_directory = 0
        for filename in filenames:
            if not filename.casefold().endswith(".py"):
                continue
            python_files_in_directory += 1
            if python_files_in_directory > MAX_SCAN_FILES_PER_DIRECTORY:
                omitted_file_directory_limit += 1
                continue
            candidate = current_path / filename
            junction = getattr(candidate, "is_junction", None)
            if candidate.is_symlink() or bool(junction and junction()):
                continue
            try:
                resolved = candidate.resolve(strict=True)
                resolved.relative_to(root)
                if not candidate.is_file():
                    continue
                candidates_seen += 1
                if len(files) < max_files:
                    files.append((resolved.relative_to(root).as_posix(), resolved))
            except (OSError, ValueError):
                continue

    files.sort(key=lambda item: item[0].casefold())
    source_data: list[tuple[str, bytes]] = []
    oversized_files = 0
    total_limit_files = 0
    total_read = 0
    for relative, path in files[:max_files]:
        try:
            size = path.stat().st_size
            if size > MAX_SOURCE_BYTES:
                oversized_files += 1
                continue
            if total_read + size > max_total_bytes:
                total_limit_files += 1
                continue
            raw = path.read_bytes()
            if len(raw) != size:
                total_limit_files += 1
                continue
            source_data.append((relative, raw))
            total_read += len(raw)
        except OSError:
            continue
    result = scan_python_sources(
        source_data,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
    )
    if omitted_depth:
        result["omitted_directories_by_depth_limit"] = omitted_depth
        result["status"] = "completed_with_limits"
    if omitted_directory_limit:
        result["omitted_directories_at_directory_limit"] = omitted_directory_limit
        result["status"] = "completed_with_limits"
    if omitted_file_directory_limit:
        result["omitted_files_at_directory_limit"] = omitted_file_directory_limit
        result["status"] = "completed_with_limits"
    result["omitted_files_by_file_limit"] = max(
        result.get("omitted_files_by_file_limit", 0),
        max(0, candidates_seen - max_files),
    )
    result["oversized_files_skipped"] += oversized_files
    result["files_skipped_by_total_byte_limit"] += total_limit_files
    result["source_files_provided"] = candidates_seen
    if result["omitted_files_by_file_limit"] or oversized_files or total_limit_files:
        result["status"] = "completed_with_limits"
    result["directories_visited"] = directories_visited
    result["max_directories"] = MAX_SCAN_DIRECTORIES
    result["max_files_per_directory"] = MAX_SCAN_FILES_PER_DIRECTORY
    result["raw"] = {
        "scanner": "mythic-python-ast",
        "version": SCANNER_VERSION,
        "directories_visited": directories_visited,
        "max_directories": MAX_SCAN_DIRECTORIES,
        "rule_ids": [
            "PY-DYNAMIC-EVAL",
            "PY-SUBPROCESS-SHELL-TRUE",
            "PY-TLS-VERIFY-FALSE",
            "PY-UNSAFE-PICKLE",
        ],
    }
    return result
