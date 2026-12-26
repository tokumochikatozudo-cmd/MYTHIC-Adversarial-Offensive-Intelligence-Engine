"""Deterministic, bounded artifact intake for MYTHIC.

Intake is deliberately separate from planning and execution. It inventories local
files, directories and common archives; preserves originals in a content-addressed
store; and records uncertainty without executing or extracting untrusted content
to arbitrary filesystem paths.
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import hmac
import json
import lzma
import os
import re
import stat
import sys
import tarfile
import tempfile
import uuid
import zipfile
import zlib
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from mythic_paths import private_data_root
from typing import Any, BinaryIO

from mythic_defense.ast_scanner import decode_python_source

from .local_review import redact_source

SCHEMA_VERSION = 1
INTAKE_RECORD_FIELDS = frozenset(
    {
        "schema_version",
        "intake_id",
        "created_at",
        "status",
        "instructions",
        "instructions_sha256",
        "instructions_source",
        "instructions_source_bytes_preserved",
        "inputs",
        "artifacts",
        "skipped_entries",
        "inventory",
        "domain_assessment",
        "dependency_assessment",
        "instruction_conflicts",
        "issues",
        "assessment",
        "policy",
        "integrity_sha256",
    }
)
MAX_INPUTS = 32
MAX_FILES = 512
# A shallow directory-depth ceiling complements the global entry/file ceiling.
# It prevents a user-supplied tree from causing pathological traversal depth.
MAX_DIRECTORY_DEPTH = 16
MAX_FILE_BYTES = 32 * 1024 * 1024
# Firmware and disk-image members commonly exceed the ordinary source-file
# ceiling. Keep top-level file intake unchanged and allow larger members only
# inside archives, still bounded by the archive-wide 64 MiB budget below.
MAX_ARCHIVE_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512
MAX_TOTAL_ARCHIVE_MEMBERS = 512
MAX_ARCHIVE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_RATIO = 200
MAX_INSTRUCTIONS_CHARS = 8_000
CHUNK_BYTES = 1024 * 1024
IGNORED_DIRECTORY_NAMES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "coverage",
    "vendor",
    "site-packages",
    ".idea",
    ".vscode",
}
SENSITIVE_FILE_NAMES = {
    ".env",
    ".npmrc",
    ".pypirc",
    "credentials",
    "credentials.json",
    "secrets.json",
    "id_rsa",
    "id_ed25519",
    "password",
    "passwords",
}
SENSITIVE_DIRECTORY_NAMES = {
    ".ssh",
    "secrets",
    "secret",
    "credentials",
    "credential",
    "passwords",
    "tokens",
}
SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}

CODE_SUFFIXES = {
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".rs",
    ".java",
    ".cs",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".rb",
    ".php",
    ".swift",
    ".kt",
    ".scala",
    ".sql",
    ".sh",
    ".ps1",
    ".bat",
}
DEPENDENCY_MANIFESTS = {
    "requirements.txt",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "pipfile",
    "pipfile.lock",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "cargo.toml",
    "cargo.lock",
    "go.mod",
    "go.sum",
    "gemfile",
    "gemfile.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "composer.lock",
    "cmakelists.txt",
    "makefile",
    "dockerfile",
    "package.swift",
    "global.json",
}
DOMAIN_RULES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "cryptography": (
        (
            "crypto",
            "cryptography",
            "cipher",
            "rsa",
            "aes",
            "ecc",
            "elliptic",
            "hash",
            "signature",
            "nonce",
            "padding",
            "symmetric",
            "asymmetric",
        ),
        (".pem", ".der", ".crt", ".cer", ".pub", ".key"),
    ),
    "reverse_engineering": (
        (
            "reverse engineering",
            "disassembly",
            "decompiler",
            "assembly",
            "binary analysis",
            "firmware",
            "opcode",
            "elf",
            "pe format",
            "malware analysis",
        ),
        (
            ".elf",
            ".so",
            ".dll",
            ".exe",
            ".bin",
            ".o",
            ".obj",
            ".apk",
            ".class",
            ".wasm",
        ),
    ),
    "digital_forensics": (
        (
            "forensics",
            "forensic",
            "memory dump",
            "disk image",
            "pcap",
            "packet capture",
            "event log",
            "timeline",
            "artifact recovery",
            "filesystem image",
        ),
        (".pcap", ".pcapng", ".evtx", ".dmp", ".mem", ".raw", ".dd", ".e01"),
    ),
    "programming": (
        (
            "programming",
            "implement",
            "debug",
            "compile",
            "source code",
            "algorithm",
            "function",
            "class",
            "unit test",
            "build error",
        ),
        tuple(sorted(CODE_SUFFIXES)),
    ),
    "web_security": (
        (
            "web application",
            "http",
            "https",
            "api endpoint",
            "web security",
            "authentication",
            "authorization",
            "request handler",
            "session cookie",
        ),
        (".html", ".htm", ".php", ".jsp", ".aspx"),
    ),
    "data_analysis": (
        (
            "dataset",
            "csv",
            "data analysis",
            "statistics",
            "regression",
            "visualization",
            "dataframe",
        ),
        (".csv", ".tsv", ".parquet", ".xlsx", ".jsonl"),
    ),
}
SPECIALISTS = {
    "cryptography": "cryptography_review",
    "reverse_engineering": "binary_format_and_static_analysis",
    "digital_forensics": "digital_evidence_and_timeline_analysis",
    "programming": "language_specific_code_review_and_testing",
    "web_security": "secure_web_application_design_review",
    "data_analysis": "data_quality_and_statistical_analysis",
}
CONTRADICTIONS = (
    (
        re.compile(r"\boffline\b", re.IGNORECASE),
        re.compile(r"\b(?:internet|online|network access)\b", re.IGNORECASE),
        "offline_vs_network_access",
    ),
    (
        re.compile(r"\b(?:read.only|do not modify|without changes)\b", re.IGNORECASE),
        re.compile(r"\b(?:modify|rewrite|overwrite|delete)\b", re.IGNORECASE),
        "read_only_vs_mutation",
    ),
    (
        re.compile(r"\b(?:no execution|do not execute|static only)\b", re.IGNORECASE),
        re.compile(
            r"\b(?:run|execute|launch)\s+(?:the\s+)?(?:code|script|program|binary|application)\b",
            re.IGNORECASE,
        ),
        "static_only_vs_execution",
    ),
)
FILE_REFERENCE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z0-9_.-]+(?:[/\\][A-Za-z0-9_.-]+)+\.[A-Za-z0-9]{1,10}|"
    r"[A-Za-z0-9_.-]+\.(?:py|pyi|js|ts|json|txt|md|csv|pem|key|elf|bin|pcap|pcapng|evtx|dmp|mem|dll|exe|so|o|class|apk|wasm|zip|tar|gz|7z|rar|toml|yaml))\b",
    re.IGNORECASE,
)
_ABSOLUTE_FILE_REFERENCE = re.compile(
    r"(?<![A-Za-z0-9_:])((?:[A-Za-z]:[\\/]|/)[^\r\n\"'<>|?*]+?\.(?:"
    r"py|pyi|js|ts|json|txt|md|csv|pem|key|elf|bin|pcap|pcapng|evtx|dmp|mem|dll|exe|so|o|class|apk|wasm|zip|tar|gz|7z|rar|toml|yaml"
    r"))(?=[\"'\s,;:)]|$)",
    re.IGNORECASE,
)


def _normalize_referenced_path(value: str) -> tuple[str, bool]:
    """Normalize a reference without turning an absolute POSIX path relative.

    ``str.lstrip("./")`` is not a prefix operation: it removes every leading
    dot and slash character. On Linux that stripped the leading ``/`` from
    ``/tmp/project/app.py`` before the absolute-path check, making a valid
    preserved input look missing. Only remove complete relative ``./``
    segments, and detect absolute paths before doing so.
    """
    normalized = value.replace("\\", "/").casefold()
    absolute = bool(re.match(r"^(?:[a-z]:/|/)", normalized))
    if not absolute:
        while normalized.startswith("./"):
            normalized = normalized[2:]
    return normalized, absolute


class IntakeError(ValueError):
    """Raised when an intake request cannot be safely represented."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_digest(value: dict[str, Any]) -> str:
    payload = {key: item for key, item in value.items() if key != "integrity_sha256"}
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _safe_relative_name(name: str) -> tuple[bool, str]:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)
    safe = (
        bool(normalized)
        and not normalized.startswith("/")
        and not re.match(r"^[A-Za-z]:", normalized)
        and ".." not in path.parts
        and not any(part in {"", "."} for part in path.parts)
    )
    return safe, path.as_posix()


def _is_link_like(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


def _is_sensitive_name(name: str) -> bool:
    parts = PurePosixPath(name.replace("\\", "/")).parts
    basename = PurePosixPath(name.replace("\\", "/")).name.lower()
    if basename in SENSITIVE_DIRECTORY_NAMES or any(
        part.lower() in SENSITIVE_DIRECTORY_NAMES for part in parts[:-1]
    ):
        return True
    return (
        basename in SENSITIVE_FILE_NAMES
        or basename.startswith(".env.")
        or Path(basename).suffix.lower() in SENSITIVE_SUFFIXES
        or "secret" in basename
        or "credential" in basename
        or "password" in basename
        or bool(
            re.search(
                r"(^|[._-])(?:api[_-]?token|access[_-]?token|refresh[_-]?token|token)(?:[._-]|$)",
                basename,
            )
        )
    )


def _is_dependency_manifest_name(name: str) -> bool:
    basename = PurePosixPath(name.replace("\\", "/")).name.lower()
    return basename in DEPENDENCY_MANIFESTS or bool(
        re.fullmatch(
            r"(?:requirements|constraints)(?:[-_.][a-z0-9_.-]+)?\.txt",
            basename,
        )
    )


def _is_parsed_manifest_name(name: str) -> bool:
    basename = PurePosixPath(name.replace("\\", "/")).name.lower()
    return basename in {
        "package.json",
        "composer.json",
        "pyproject.toml",
        "pipfile",
        "poetry.lock",
        "setup.py",
        "setup.cfg",
    } or bool(
        re.fullmatch(
            r"(?:requirements|constraints)(?:[-_.][a-z0-9_.-]+)?\.txt",
            basename,
        )
    )


def _missing_manifest_categories(inventory_paths: set[str]) -> list[str]:
    suffixes = {Path(path).suffix.lower() for path in inventory_paths}
    names = {
        PurePosixPath(path.replace("\\", "/")).name.lower() for path in inventory_paths
    }
    missing: list[str] = []
    if suffixes & {".py", ".pyi"}:
        python_manifests = {
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "pipfile",
            "pipfile.lock",
            "poetry.lock",
        }
        requirements_file_present = any(
            _is_dependency_manifest_name(name)
            and name.startswith(("requirements", "constraints"))
            for name in names
        )
        if not (names & python_manifests) and not requirements_file_present:
            missing.append("python")
    if suffixes & {".js", ".jsx", ".ts", ".tsx"} and not names & {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
    }:
        missing.append("javascript_typescript")
    if ".go" in suffixes and "go.mod" not in names:
        missing.append("go")
    if ".rs" in suffixes and "cargo.toml" not in names:
        missing.append("rust")
    if suffixes & {".java", ".kt", ".scala"} and not names & {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    }:
        missing.append("jvm")
    if ".php" in suffixes and not names & {"composer.json", "composer.lock"}:
        missing.append("php")
    if ".rb" in suffixes and not names & {"gemfile", "gemfile.lock"}:
        missing.append("ruby")
    if suffixes & {".c", ".h", ".cpp", ".hpp"} and not names & {
        "cmakelists.txt",
        "makefile",
    }:
        missing.append("c_cpp")
    if ".cs" in suffixes and not any(
        name.endswith((".csproj", ".sln")) for name in names
    ):
        missing.append("dotnet")
    if ".swift" in suffixes and "package.swift" not in names:
        missing.append("swift")
    return sorted(missing)


def _is_remote_path(path: Path) -> bool:
    if str(path).startswith("\\\\"):
        return True
    if os.name != "nt":
        return False
    try:
        import ctypes

        drive, _tail = os.path.splitdrive(str(path))
        return bool(drive) and ctypes.windll.kernel32.GetDriveTypeW(drive + "\\") == 4
    except (AttributeError, OSError):
        return False


def _blob_path(store: Path, digest: str) -> Path:
    return store / "objects" / "sha256" / digest[:2] / digest


def _hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _verify_blob(
    store: Path, relative: str, expected_digest: str, expected_size: int | None = None
) -> None:
    relative_path = Path(relative)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        raise IntakeError("saved artifact contains an unsafe blob reference")
    try:
        blob = (store / relative_path).resolve(strict=True)
        blob.relative_to(store.resolve(strict=True))
        actual_digest, actual_size = _hash_file(blob)
    except (OSError, ValueError) as exc:
        raise IntakeError("a preserved artifact blob is missing or unreadable") from exc
    if actual_digest != expected_digest or (
        expected_size is not None and actual_size != expected_size
    ):
        raise IntakeError(
            "a preserved artifact blob failed its SHA-256/size verification"
        )


def _store_stream(
    stream: BinaryIO, store: Path, *, byte_limit: int
) -> tuple[str, int, Path]:
    objects = store / "objects" / "sha256"
    objects.mkdir(parents=True, exist_ok=True)
    try:
        objects.resolve(strict=True).relative_to(store.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise IntakeError(
            "content-addressed object directory resolves outside the intake store"
        ) from exc
    descriptor, temporary_name = tempfile.mkstemp(prefix=".incoming-", dir=objects)
    temporary = Path(temporary_name)
    digest = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(descriptor, "wb") as output:
            while True:
                chunk = stream.read(CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > byte_limit:
                    raise IntakeError(
                        f"artifact exceeds the {byte_limit}-byte intake limit"
                    )
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        hexdigest = digest.hexdigest()
        destination = _blob_path(store, hexdigest)
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            destination.parent.resolve(strict=True).relative_to(
                store.resolve(strict=True)
            )
        except (OSError, ValueError) as exc:
            raise IntakeError(
                "content-addressed shard directory resolves outside the intake store"
            ) from exc
        if destination.is_symlink():
            raise IntakeError("content-addressed object path is unexpectedly a symlink")
        if destination.exists():
            temporary.unlink(missing_ok=True)
            existing_digest, existing_size = _hash_file(destination)
            if existing_digest != hexdigest or existing_size != total:
                raise IntakeError(
                    "content-addressed object exists with inconsistent content"
                )
        else:
            os.replace(temporary, destination)
        return hexdigest, total, destination
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _store_file(
    path: Path, store: Path, *, byte_limit: int = MAX_FILE_BYTES
) -> tuple[str, int, Path]:
    with path.open("rb") as handle:
        return _store_stream(handle, store, byte_limit=byte_limit)


def _archive_member_record(
    name: str,
    size: int,
    compressed_size: int | None,
    *,
    kind: str,
    status: str = "inventoried",
    reason: str | None = None,
) -> dict[str, Any]:
    return {
        "name": name[:1024],
        "kind": kind,
        "declared_size": size,
        "compressed_size": compressed_size,
        "status": status,
        **({"reason": reason} if reason else {}),
    }


def _inspect_zip(
    path: Path,
    store: Path,
    *,
    total_limit: int = MAX_ARCHIVE_TOTAL_BYTES,
    member_limit: int = MAX_ARCHIVE_MEMBERS,
) -> tuple[list[dict[str, Any]], list[str], int, bool]:
    members: list[dict[str, Any]] = []
    issues: list[str] = []
    total = 0
    incomplete = False
    seen: set[str] = set()
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > member_limit:
                issues.append("archive_member_limit_exceeded")
                infos = infos[:member_limit]
                incomplete = True
            for info in infos:
                name = info.filename
                safe, normalized = _safe_relative_name(name.rstrip("/"))
                mode = (info.external_attr >> 16) & 0xFFFF
                if not safe:
                    members.append(
                        _archive_member_record(
                            name,
                            info.file_size,
                            info.compress_size,
                            kind="directory" if info.is_dir() else "file",
                            status="blocked",
                            reason="unsafe_archive_path",
                        )
                    )
                    issues.append("archive_contains_unsafe_path")
                    incomplete = True
                    continue
                if _is_sensitive_name(normalized):
                    members.append(
                        _archive_member_record(
                            name,
                            info.file_size,
                            info.compress_size,
                            kind="directory" if info.is_dir() else "file",
                            status="skipped",
                            reason="sensitive_path_not_ingested",
                        )
                    )
                    issues.append("sensitive_artifact_excluded")
                    incomplete = True
                    continue
                if info.is_dir():
                    members.append(_archive_member_record(name, 0, 0, kind="directory"))
                    continue
                if normalized in seen:
                    members.append(
                        _archive_member_record(
                            name,
                            info.file_size,
                            info.compress_size,
                            kind="file",
                            status="blocked",
                            reason="duplicate_member_name",
                        )
                    )
                    issues.append("archive_contains_duplicate_member_names")
                    incomplete = True
                    continue
                seen.add(normalized)
                file_type = mode & 0o170000
                if file_type not in {0, 0o100000}:
                    members.append(
                        _archive_member_record(
                            name,
                            info.file_size,
                            info.compress_size,
                            kind="non_regular",
                            status="blocked",
                            reason="archive_link_or_special_file_not_followed",
                        )
                    )
                    issues.append("archive_contains_link_or_special_file")
                    incomplete = True
                    continue
                if info.flag_bits & 0x1:
                    members.append(
                        _archive_member_record(
                            name,
                            info.file_size,
                            info.compress_size,
                            kind="file",
                            status="unavailable",
                            reason="encrypted_member",
                        )
                    )
                    issues.append("archive_contains_encrypted_member")
                    incomplete = True
                    continue
                ratio = info.file_size / max(info.compress_size, 1)
                if (
                    info.file_size > MAX_ARCHIVE_MEMBER_BYTES
                    or ratio > MAX_ARCHIVE_RATIO
                ):
                    members.append(
                        _archive_member_record(
                            name,
                            info.file_size,
                            info.compress_size,
                            kind="file",
                            status="blocked",
                            reason="member_size_or_compression_ratio_limit",
                        )
                    )
                    issues.append("archive_member_resource_limit_exceeded")
                    incomplete = True
                    continue
                if total + info.file_size > min(MAX_ARCHIVE_TOTAL_BYTES, total_limit):
                    members.append(
                        _archive_member_record(
                            name,
                            info.file_size,
                            info.compress_size,
                            kind="file",
                            status="not_read",
                            reason="archive_uncompressed_total_limit",
                        )
                    )
                    issues.append("archive_uncompressed_total_limit_exceeded")
                    incomplete = True
                    continue
                try:
                    with archive.open(info, "r") as member_stream:
                        digest, actual_size, blob = _store_stream(
                            member_stream,
                            store,
                            byte_limit=MAX_ARCHIVE_MEMBER_BYTES,
                        )
                    if actual_size != info.file_size:
                        raise IntakeError(
                            "archive member size differs from its directory metadata"
                        )
                    total += actual_size
                    members.append(
                        {
                            **_archive_member_record(
                                name,
                                info.file_size,
                                info.compress_size,
                                kind="file",
                                status="preserved",
                            ),
                            "sha256": digest,
                            "blob": str(blob.relative_to(store)),
                        }
                    )
                except (
                    OSError,
                    RuntimeError,
                    EOFError,
                    ValueError,
                    zipfile.BadZipFile,
                    zlib.error,
                    lzma.LZMAError,
                ) as exc:
                    members.append(
                        _archive_member_record(
                            name,
                            info.file_size,
                            info.compress_size,
                            kind="file",
                            status="error",
                            reason=type(exc).__name__,
                        )
                    )
                    issues.append("archive_member_read_failed")
                    incomplete = True
    except (
        OSError,
        RuntimeError,
        EOFError,
        ValueError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        zlib.error,
        lzma.LZMAError,
    ):
        issues.append("malformed_or_unreadable_zip_archive")
        incomplete = True
    return members, issues, total, incomplete


def _inspect_tar(
    path: Path,
    store: Path,
    *,
    total_limit: int = MAX_ARCHIVE_TOTAL_BYTES,
    member_limit: int = MAX_ARCHIVE_MEMBERS,
) -> tuple[list[dict[str, Any]], list[str], int, bool]:
    members: list[dict[str, Any]] = []
    issues: list[str] = []
    total = 0
    incomplete = False
    seen: set[str] = set()
    try:
        with tarfile.open(path, mode="r:*") as archive:
            for index, member in enumerate(archive):
                if index >= member_limit:
                    issues.append("archive_member_limit_exceeded")
                    incomplete = True
                    break
                safe, normalized = _safe_relative_name(member.name.rstrip("/"))
                if not safe:
                    members.append(
                        _archive_member_record(
                            member.name,
                            member.size,
                            None,
                            kind="directory" if member.isdir() else "file",
                            status="blocked",
                            reason="unsafe_archive_path",
                        )
                    )
                    issues.append("archive_contains_unsafe_path")
                    incomplete = True
                    continue
                if _is_sensitive_name(normalized):
                    members.append(
                        _archive_member_record(
                            member.name,
                            member.size,
                            None,
                            kind="directory" if member.isdir() else "file",
                            status="skipped",
                            reason="sensitive_path_not_ingested",
                        )
                    )
                    issues.append("sensitive_artifact_excluded")
                    incomplete = True
                    continue
                if member.isdir():
                    members.append(
                        _archive_member_record(member.name, 0, None, kind="directory")
                    )
                    continue
                if not member.isfile():
                    members.append(
                        _archive_member_record(
                            member.name,
                            member.size,
                            None,
                            kind="non_regular",
                            status="blocked",
                            reason="links_and_special_files_not_followed",
                        )
                    )
                    issues.append("archive_contains_link_or_special_file")
                    incomplete = True
                    continue
                if not safe or normalized in seen:
                    reason = (
                        "unsafe_archive_path" if not safe else "duplicate_member_name"
                    )
                    members.append(
                        _archive_member_record(
                            member.name,
                            member.size,
                            None,
                            kind="file",
                            status="blocked",
                            reason=reason,
                        )
                    )
                    issues.append("archive_contains_unsafe_or_duplicate_path")
                    incomplete = True
                    continue
                seen.add(normalized)
                if member.size > MAX_FILE_BYTES or total + member.size > min(
                    MAX_ARCHIVE_TOTAL_BYTES, total_limit
                ):
                    members.append(
                        _archive_member_record(
                            member.name,
                            member.size,
                            None,
                            kind="file",
                            status="blocked",
                            reason="archive_size_limit",
                        )
                    )
                    issues.append("archive_member_resource_limit_exceeded")
                    incomplete = True
                    continue
                try:
                    source = archive.extractfile(member)
                    if source is None:
                        raise IntakeError("member stream unavailable")
                    with source:
                        digest, actual_size, blob = _store_stream(
                            source, store, byte_limit=MAX_FILE_BYTES
                        )
                    if actual_size != member.size:
                        raise IntakeError("member size mismatch")
                    total += actual_size
                    members.append(
                        {
                            **_archive_member_record(
                                member.name,
                                member.size,
                                None,
                                kind="file",
                                status="preserved",
                            ),
                            "sha256": digest,
                            "blob": str(blob.relative_to(store)),
                        }
                    )
                except (
                    OSError,
                    RuntimeError,
                    EOFError,
                    ValueError,
                    tarfile.TarError,
                    zlib.error,
                    lzma.LZMAError,
                ) as exc:
                    members.append(
                        _archive_member_record(
                            member.name,
                            member.size,
                            None,
                            kind="file",
                            status="error",
                            reason=type(exc).__name__,
                        )
                    )
                    issues.append("archive_member_read_failed")
                    incomplete = True
    except (
        OSError,
        RuntimeError,
        EOFError,
        ValueError,
        tarfile.TarError,
        zlib.error,
        lzma.LZMAError,
    ):
        issues.append("malformed_or_unreadable_tar_archive")
        incomplete = True
    return members, issues, total, incomplete


def _read_sample(path: Path, limit: int = 128 * 1024) -> str:
    try:
        with path.open("rb") as handle:
            data = handle.read(limit)
    except OSError:
        return ""
    if b"\x00" in data[:4096]:
        return ""
    return data.decode("utf-8-sig", errors="replace")


def _contains_domain_term(sample: str, term: str) -> bool:
    """Match domain keywords as terms, not accidental substrings (e.g. self/elf)."""
    return (
        re.search(rf"(?<!\w){re.escape(term)}(?!\w)", sample, flags=re.IGNORECASE)
        is not None
    )


def _detect_format(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            header = handle.read(16)
    except OSError:
        return "unreadable"
    signatures = (
        (b"\x7fELF", "elf"),
        (b"MZ", "pe_or_dos_executable"),
        (b"%PDF-", "pdf"),
        (b"PK\x03\x04", "zip"),
        (b"\x1f\x8b", "gzip"),
        (b"SQLite format 3\x00", "sqlite_database"),
        (b"\x89PNG\r\n\x1a\n", "png_image"),
        (b"\xd4\xc3\xb2\xa1", "pcap_little_endian"),
        (b"\xa1\xb2\xc3\xd4", "pcap_big_endian"),
        (b"\x0a\x0d\x0d\x0a", "pcapng"),
    )
    for signature, label in signatures:
        if header.startswith(signature):
            return label
    return "binary_unknown" if b"\x00" in header else "text_or_unknown"


def _metadata_for_file(path: Path, relative: str) -> dict[str, Any]:
    filename = PurePosixPath(relative.replace("\\", "/")).name.lower()
    suffix = Path(filename).suffix.lower()
    sample = _read_sample(path)
    sample_truncated = path.stat().st_size > 128 * 1024
    metadata: dict[str, Any] = {
        "relative_path": relative,
        "suffix": suffix,
        "detected_format": _detect_format(path),
        "text_detected": bool(sample) or path.stat().st_size == 0,
        "source_like": suffix in CODE_SUFFIXES,
        "metadata_sample_truncated": sample_truncated,
        "content_domain_signals": {
            domain: [term for term in terms if _contains_domain_term(sample, term)][:12]
            for domain, (terms, _suffixes) in DOMAIN_RULES.items()
            if any(_contains_domain_term(sample, term) for term in terms)
        },
    }
    if sample_truncated and _is_parsed_manifest_name(filename):
        metadata["manifest_metadata_truncated"] = True
    if (
        filename in {"package.json", "composer.json"}
        and sample
        and not sample_truncated
    ):
        try:
            value = json.loads(sample)
            if isinstance(value, dict):
                metadata["manifest_metadata"] = {
                    "name": str(value.get("name", ""))[:160],
                    "dependency_count": sum(
                        len(value.get(key, {}))
                        if isinstance(value.get(key), dict)
                        else 0
                        for key in (
                            "dependencies",
                            "devDependencies",
                            "peerDependencies",
                        )
                    ),
                    "script_names": sorted(value.get("scripts", {}).keys())[:40]
                    if isinstance(value.get("scripts"), dict)
                    else [],
                }
                metadata["declared_package_dependencies"] = sorted(
                    {
                        str(name)
                        for key in (
                            "dependencies",
                            "devDependencies",
                            "peerDependencies",
                        )
                        for name in (
                            value.get(key, {})
                            if isinstance(value.get(key), dict)
                            else {}
                        )
                    }
                )[:256]
        except json.JSONDecodeError:
            metadata["malformed_manifest"] = True
    if filename == "pyproject.toml" and sample and not sample_truncated:
        try:
            import tomllib

            value = tomllib.loads(sample)
            project = value.get("project", {}) if isinstance(value, dict) else {}
            if not isinstance(project, dict):
                project = {}
                metadata["malformed_manifest"] = True
            tool = value.get("tool", {}) if isinstance(value, dict) else {}
            poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
            if not isinstance(poetry, dict):
                poetry = {}
                metadata["malformed_manifest"] = True
            project_dependencies = project.get("dependencies", [])
            if not isinstance(project_dependencies, list):
                project_dependencies = []
                metadata["malformed_manifest"] = True
            metadata["manifest_metadata"] = {
                "project_name": str(project.get("name", ""))[:160],
                "declared_dependency_count": len(project_dependencies),
            }
            metadata["declared_python_dependencies"] = [
                re.split(r"\s*(?:[<>=!~;\[]|\s@\s)", str(item), maxsplit=1)[0]
                for item in project_dependencies
                if isinstance(item, str)
            ][:256]
            poetry_dependencies = poetry.get("dependencies", {})
            if isinstance(poetry_dependencies, dict):
                metadata["declared_python_dependencies"] = sorted(
                    set(metadata["declared_python_dependencies"])
                    | {name for name in poetry_dependencies if name.lower() != "python"}
                )[:256]
            elif "dependencies" in poetry:
                metadata["malformed_manifest"] = True
        except (ValueError, ImportError):
            metadata["malformed_manifest"] = True
    if filename in {"pipfile", "poetry.lock"} and sample and not sample_truncated:
        try:
            import tomllib

            value = tomllib.loads(sample)
            if filename == "pipfile":
                names: set[str] = set()
                for section in ("packages", "dev-packages"):
                    section_values = value.get(section, {})
                    if isinstance(section_values, dict):
                        names.update(str(name) for name in section_values)
            else:
                package_records = value.get("package", [])
                if not isinstance(package_records, list):
                    package_records = []
                    metadata["malformed_manifest"] = True
                names = {
                    str(item.get("name"))
                    for item in package_records
                    if isinstance(item, dict) and item.get("name")
                }
            metadata["declared_python_dependencies"] = sorted(names)[:256]
        except (ValueError, ImportError):
            metadata["malformed_manifest"] = True
    if filename == "setup.py" and sample and not sample_truncated:
        try:
            source = decode_python_source(path.read_bytes())
            tree = ast.parse(source, filename=filename)
            names: set[str] = set()
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if not (isinstance(node.func, ast.Name) and node.func.id == "setup"):
                    continue
                for keyword in node.keywords:
                    if keyword.arg not in {"install_requires", "extras_require"}:
                        continue
                    try:
                        value = ast.literal_eval(keyword.value)
                    except (ValueError, TypeError, SyntaxError):
                        continue
                    dependency_lists = (
                        [value]
                        if isinstance(value, list)
                        else [item for item in value.values() if isinstance(item, list)]
                        if isinstance(value, dict)
                        else []
                    )
                    for dependencies in dependency_lists:
                        names.update(
                            match.group(1)
                            for item in dependencies
                            if isinstance(item, str)
                            and (match := re.match(r"\s*([A-Za-z0-9_.-]+)", item))
                        )
            metadata["declared_python_dependencies"] = sorted(names)[:256]
        except (OSError, SyntaxError, UnicodeError, LookupError, ValueError):
            metadata["malformed_manifest"] = True
    if (
        _is_dependency_manifest_name(filename)
        and filename.startswith(("requirements", "constraints"))
        and sample
        and not sample_truncated
    ):
        includes = re.findall(r"(?m)^\s*(?:-r|--requirement)\s+([^\s#]+)", sample)
        metadata["referenced_manifests"] = includes[:50]
        dependencies = []
        for line in sample.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "-")):
                continue
            match = re.match(r"([A-Za-z0-9_.-]+)", stripped)
            if match:
                dependencies.append(match.group(1))
        metadata["declared_python_dependencies"] = sorted(set(dependencies))[:256]
    if filename == "setup.cfg" and sample and not sample_truncated:
        try:
            parser = configparser.ConfigParser()
            parser.read_string(sample)
            raw_dependencies = parser.get("options", "install_requires", fallback="")
            metadata["declared_python_dependencies"] = sorted(
                {
                    match.group(1)
                    for line in raw_dependencies.splitlines()
                    if (match := re.match(r"\s*([A-Za-z0-9_.-]+)", line))
                }
            )[:256]
        except configparser.Error:
            metadata["malformed_manifest"] = True
    return metadata


def _normalized_dependency_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).casefold()


def _python_imports(blob: Path) -> tuple[set[str], str | None]:
    if blob.stat().st_size > 1024 * 1024:
        return set(), "source_exceeds_static_parse_limit"
    try:
        source = decode_python_source(blob.read_bytes())
        tree = ast.parse(source, filename=blob.name)
    except (OSError, SyntaxError, UnicodeError, LookupError, ValueError):
        return set(), "python_source_parse_error"
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imports.add(node.module.split(".", 1)[0])
    return imports, None


def _dependency_assessment(
    artifacts: list[dict[str, Any]], store: Path
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for artifact in artifacts:
        if artifact.get("status") == "preserved":
            entries.append(
                {
                    "path": artifact.get("relative_path", ""),
                    "blob": artifact.get("blob", ""),
                    "metadata": artifact.get("metadata", {}),
                }
            )
        for member in artifact.get("archive", {}).get("members", []):
            if member.get("status") == "preserved":
                entries.append(
                    {
                        "path": member.get("name", ""),
                        "blob": member.get("blob", ""),
                        "metadata": member.get("metadata", {}),
                    }
                )

    declared: set[str] = set()
    imports: set[str] = set()
    local_modules: set[str] = set()
    parse_errors: list[dict[str, str]] = []
    for item in entries:
        relative = str(item.get("path", ""))
        metadata = item.get("metadata", {})
        if isinstance(metadata, dict):
            for name in metadata.get("declared_python_dependencies", []):
                if isinstance(name, str) and name.strip():
                    declared.add(_normalized_dependency_name(name))
        path = Path(relative.replace("\\", "/"))
        if path.suffix.lower() not in {".py", ".pyi"}:
            continue
        if path.stem != "__init__":
            local_modules.add(path.stem.casefold())
        if path.parts:
            local_modules.add(path.parts[0].casefold())
        blob = store / str(item.get("blob", ""))
        try:
            found, error = _python_imports(blob)
        except OSError:
            found, error = set(), "python_source_unreadable"
        imports.update(found)
        if error:
            parse_errors.append({"path": relative[:1024], "reason": error})

    aliases = {
        "crypto": "pycryptodome",
        "pil": "pillow",
        "yaml": "pyyaml",
        "cv2": "opencv-python",
        "bs4": "beautifulsoup4",
        "dateutil": "python-dateutil",
        "sklearn": "scikit-learn",
        "serial": "pyserial",
        "dotenv": "python-dotenv",
    }
    standard_library = {
        name.casefold() for name in getattr(sys, "stdlib_module_names", set())
    }
    unresolved = sorted(
        name
        for name in imports
        if name.casefold() not in standard_library
        and name.casefold() not in local_modules
        and _normalized_dependency_name(aliases.get(name, name)) not in declared
    )
    return {
        "declared_python_dependencies": sorted(declared),
        "python_imports": sorted(imports),
        "unresolved_import_candidates": unresolved,
        "static_parse_errors": parse_errors,
        "assessment_limit": "AST-only; import names are candidates, not proof of missing runtime packages",
    }


def _domain_assessment(
    instructions: str, files: list[dict[str, Any]]
) -> dict[str, Any]:
    names = " ".join(
        str(item.get("relative_path", item.get("name", ""))) for item in files
    ).lower()
    searchable = f"{instructions.lower()} {names}"
    domains: list[dict[str, Any]] = []
    for domain, (terms, suffixes) in DOMAIN_RULES.items():
        matched_terms = [
            term for term in terms if _contains_domain_term(searchable, term)
        ]
        detected_formats: list[str] = []
        for item in files:
            signals = item.get("metadata", {}).get("content_domain_signals", {})
            signals = signals if isinstance(signals, dict) else {}
            member_signals = item.get("content_domain_signals", {})
            member_signals = member_signals if isinstance(member_signals, dict) else {}
            detected_format = item.get("metadata", {}).get("detected_format")
            if detected_format is None:
                detected_format = item.get("detected_format")
            if detected_format and detected_format not in detected_formats:
                detected_formats.append(str(detected_format))
            for term in signals.get(domain, []) + member_signals.get(domain, []):
                if term not in matched_terms:
                    matched_terms.append(term)
        # Count extension evidence anywhere in the inventory, not only the last path.
        matched_suffixes = [
            suffix
            for suffix in suffixes
            if suffix
            and any(
                str(item.get("relative_path", item.get("name", "")))
                .lower()
                .endswith(suffix)
                for item in files
            )
        ]
        magic_signals: list[str] = []
        if domain == "reverse_engineering":
            magic_signals = [
                value
                for value in detected_formats
                if value in {"elf", "pe_or_dos_executable"}
            ]
        elif domain == "digital_forensics":
            magic_signals = [
                value
                for value in detected_formats
                if value in {"pcap_little_endian", "pcap_big_endian", "pcapng"}
            ]
        score = len(matched_terms) + (2 if matched_suffixes or magic_signals else 0)
        if score:
            domains.append(
                {
                    "domain": domain,
                    "signal_strength": min(score, 10),
                    "matched_terms": matched_terms[:12],
                    "matched_file_types": matched_suffixes[:12],
                    "detected_format_signals": magic_signals,
                    "specialist_capability": SPECIALISTS[domain],
                }
            )
    domains.sort(key=lambda item: (-item["signal_strength"], item["domain"]))
    return {
        "domains": domains,
        "primary_domain": domains[0]["domain"] if domains else "undetermined",
    }


def _complexity_and_uncertainty(
    file_count: int,
    total_bytes: int,
    archive_members: int,
    domains: list[dict[str, Any]],
    issues: list[str],
) -> dict[str, Any]:
    complexity = (
        1
        + min(2, file_count // 12)
        + min(1, archive_members // 20)
        + min(1, max(0, len(domains) - 1))
    )
    uncertainty = 1 + min(2, len(issues)) + (1 if not domains else 0)
    if total_bytes > 32 * 1024 * 1024:
        complexity += 1
    if (
        "dependency_manifest_not_detected" in issues
        or "referenced_input_missing" in issues
    ):
        uncertainty += 1
    return {
        "complexity": min(complexity, 5),
        "uncertainty": min(uncertainty, 5),
        "resource_estimate": {
            "analysis_mode": "static_metadata_first",
            "expected_memory": "bounded_streaming",
            "max_stream_buffer_bytes": CHUNK_BYTES,
            "expected_cpu": "low_to_moderate",
            "model_inference_required_for_intake": False,
            "execution_required_for_intake": False,
        },
    }


def _contradiction_flags(instructions: str) -> list[str]:
    flags = []
    for left, right, label in CONTRADICTIONS:
        positive_right = False
        for match in right.finditer(instructions):
            prefix = instructions[max(0, match.start() - 20) : match.start()]
            if re.search(
                r"\b(?:not|never|don't|without)\s+$|\bdo\s+not\s+$",
                prefix,
                re.IGNORECASE,
            ):
                continue
            positive_right = True
            break
        if left.search(instructions) and positive_right:
            flags.append(label)
    return flags


def _iter_directory_files(root: Path) -> tuple[list[Path], list[dict[str, str]]]:
    files: list[Path] = []
    skipped: list[dict[str, str]] = []

    def on_walk_error(error: OSError) -> None:
        if len(skipped) < MAX_FILES:
            skipped.append(
                {"path": str(error.filename or "."), "reason": "directory_unreadable"}
            )

    for visited_directories, (current, directories, filenames) in enumerate(
        os.walk(root, topdown=True, onerror=on_walk_error, followlinks=False), start=1
    ):
        if visited_directories > MAX_FILES:
            skipped.append({"path": ".", "reason": "directory_scan_limit_reached"})
            return files, skipped
        current_path = Path(current)
        try:
            current_depth = len(current_path.relative_to(root).parts)
        except ValueError:
            skipped.append({"path": ".", "reason": "directory_resolved_outside_input_root"})
            return files, skipped
        retained_dirs: list[str] = []
        for name in sorted(directories):
            if len(files) + len(skipped) >= MAX_FILES:
                skipped.append({"path": ".", "reason": "directory_entry_limit_reached"})
                return files, skipped
            child = current_path / name
            if _is_link_like(child):
                skipped.append(
                    {
                        "path": child.relative_to(root).as_posix(),
                        "reason": "symlink_not_followed",
                    }
                )
            elif _is_sensitive_name(child.relative_to(root).as_posix()):
                skipped.append(
                    {
                        "path": child.relative_to(root).as_posix(),
                        "reason": "sensitive_directory_not_ingested",
                    }
                )
            elif name.lower() in IGNORED_DIRECTORY_NAMES:
                skipped.append(
                    {
                        "path": child.relative_to(root).as_posix(),
                        "reason": "generated_or_vendor_directory_excluded",
                    }
                )
            elif current_depth >= MAX_DIRECTORY_DEPTH:
                skipped.append(
                    {
                        "path": child.relative_to(root).as_posix(),
                        "reason": "directory_depth_limit_reached",
                    }
                )
            else:
                retained_dirs.append(name)
        directories[:] = retained_dirs
        for name in sorted(filenames):
            if len(files) + len(skipped) >= MAX_FILES:
                skipped.append({"path": ".", "reason": "directory_file_limit_reached"})
                return files, skipped
            child = current_path / name
            if len(child.relative_to(root).parts) > MAX_DIRECTORY_DEPTH:
                skipped.append(
                    {
                        "path": child.relative_to(root).as_posix(),
                        "reason": "directory_depth_limit_reached",
                    }
                )
                continue
            if _is_link_like(child):
                skipped.append(
                    {
                        "path": child.relative_to(root).as_posix(),
                        "reason": "symlink_not_read",
                    }
                )
            elif _is_sensitive_name(child.relative_to(root).as_posix()):
                skipped.append(
                    {
                        "path": child.relative_to(root).as_posix(),
                        "reason": "sensitive_filename_not_ingested",
                    }
                )
            else:
                files.append(child)
    return files, skipped


def _store_root_default() -> Path:
    base = private_data_root()
    return Path(base) / "intake"


def read_instructions_file(value: str | Path) -> str:
    """Read a small local instructions file without following links or secrets."""
    path = Path(value).expanduser()
    if _is_remote_path(path) or _is_link_like(path) or _is_sensitive_name(str(path)):
        raise IntakeError(
            "instructions file must be a non-sensitive local regular file"
        )
    try:
        if not path.is_file() or path.stat().st_size > 32 * 1024:
            raise IntakeError(
                "instructions file is missing, not regular, or exceeds 32 KiB"
            )
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        raise IntakeError("instructions file could not be read") from exc
    if len(text) > MAX_INSTRUCTIONS_CHARS:
        raise IntakeError(
            f"instructions must be at most {MAX_INSTRUCTIONS_CHARS} characters"
        )
    return text


def create_intake(
    inputs: Iterable[str | Path],
    *,
    instructions: str = "",
    instructions_source: str | Path | None = None,
    store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Create a durable intake record and preserve every safely readable artifact."""
    input_values = list(inputs)
    if not input_values or len(input_values) > MAX_INPUTS:
        raise IntakeError(f"intake requires 1-{MAX_INPUTS} input paths")
    if not isinstance(instructions, str) or len(instructions) > MAX_INSTRUCTIONS_CHARS:
        raise IntakeError(
            f"instructions must be at most {MAX_INSTRUCTIONS_CHARS} characters"
        )

    store = (
        Path(store_root).expanduser().resolve(strict=False)
        if store_root
        else _store_root_default().resolve(strict=False)
    )
    if _is_remote_path(store):
        raise IntakeError("artifact store must be on a local filesystem")
    # Validate the destination against every resolvable input before creating it or
    # writing even one blob. A caller must never point the store into the source tree.
    for raw_value in input_values:
        candidate = Path(raw_value).expanduser()
        if _is_remote_path(candidate) or _is_link_like(candidate):
            continue
        try:
            resolved_candidate = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if not resolved_candidate.is_dir():
            continue
        input_root = resolved_candidate
        if store == input_root or input_root in store.parents:
            raise IntakeError("artifact store must be outside every input directory")
        if store in input_root.parents:
            raise IntakeError(
                "artifact store cannot be an ancestor of an input directory"
            )
    store.mkdir(parents=True, exist_ok=True)
    intake_id = (
        datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:10]
    )
    issues: list[str] = []
    input_records: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    total_bytes = 0
    archive_member_bytes = 0
    file_count = 0
    archive_member_count = 0
    seen_hashes: dict[str, str] = {}
    inventory_paths: set[str] = set()

    for raw_value in input_values:
        raw = Path(raw_value).expanduser()
        label = str(raw)
        if _is_remote_path(raw):
            input_records.append(
                {"input": label, "status": "rejected", "reason": "network_or_unc_path"}
            )
            issues.append("network_input_rejected")
            continue
        try:
            if _is_link_like(raw):
                input_records.append(
                    {
                        "input": label,
                        "status": "rejected",
                        "reason": "symlink_input_not_followed",
                    }
                )
                issues.append("symlink_input_rejected")
                continue
            resolved = raw.resolve(strict=True)
        except (OSError, RuntimeError):
            input_records.append(
                {
                    "input": label,
                    "status": "missing",
                    "reason": "input_path_not_found_or_unreadable",
                }
            )
            issues.append("input_missing_or_unreadable")
            continue
        if not resolved.is_file() and not resolved.is_dir():
            input_records.append(
                {
                    "input": label,
                    "status": "rejected",
                    "reason": "unsupported_filesystem_object",
                }
            )
            issues.append("unsupported_input_type")
            continue
        if _is_sensitive_name(str(resolved)):
            input_records.append(
                {
                    "input": label,
                    "status": "rejected",
                    "reason": "sensitive_path_not_ingested",
                }
            )
            issues.append("sensitive_artifact_excluded")
            continue
        if resolved.is_dir():
            children, child_skips = _iter_directory_files(resolved)
            skipped.extend({"input": label, **item} for item in child_skips)
            if not children:
                issues.append("empty_directory_input")
            candidates = [
                (child, child.relative_to(resolved).as_posix()) for child in children
            ]
        else:
            candidates = [(resolved, resolved.name)]
        input_records.append(
            {
                "input": label,
                "resolved_type": "directory" if resolved.is_dir() else "file",
                "status": "accepted",
                "candidate_count": len(candidates),
            }
        )
        for path, relative in candidates:
            if file_count >= MAX_FILES:
                issues.append("global_file_limit_reached")
                skipped.append(
                    {
                        "input": label,
                        "path": relative,
                        "reason": "global_file_limit_reached",
                    }
                )
                continue
            try:
                if _is_link_like(path):
                    skipped.append(
                        {
                            "input": label,
                            "path": relative,
                            "reason": "path_changed_to_link_during_intake",
                        }
                    )
                    issues.append("input_path_changed_during_intake")
                    continue
                if resolved.is_dir():
                    try:
                        path.resolve(strict=True).relative_to(resolved)
                    except (OSError, ValueError):
                        skipped.append(
                            {
                                "input": label,
                                "path": relative,
                                "reason": "resolved_outside_input_directory",
                            }
                        )
                        issues.append("input_path_changed_during_intake")
                        continue
                if _is_sensitive_name(relative):
                    skipped.append(
                        {
                            "input": label,
                            "path": relative,
                            "reason": "sensitive_filename_not_ingested",
                        }
                    )
                    issues.append("sensitive_artifact_excluded")
                    continue
                file_stat = path.stat()
                if not stat.S_ISREG(file_stat.st_mode):
                    artifacts.append(
                        {
                            "source": label,
                            "relative_path": relative,
                            "status": "skipped",
                            "reason": "non_regular_filesystem_entry",
                            "mode": file_stat.st_mode,
                        }
                    )
                    issues.append("non_regular_input_entry_excluded")
                    file_count += 1
                    continue
                if file_stat.st_size > MAX_FILE_BYTES:
                    issues.append("input_file_size_limit_exceeded")
                    artifacts.append(
                        {
                            "source": label,
                            "relative_path": relative,
                            "status": "skipped",
                            "reason": "file_size_limit",
                            "declared_size": file_stat.st_size,
                        }
                    )
                    file_count += 1
                    continue
                remaining_file_budget = max(
                    0, MAX_TOTAL_BYTES - total_bytes - archive_member_bytes
                )
                if file_stat.st_size > remaining_file_budget:
                    issues.append("global_input_size_limit_exceeded")
                    artifacts.append(
                        {
                            "source": label,
                            "relative_path": relative,
                            "status": "skipped",
                            "reason": "total_size_limit",
                            "declared_size": file_stat.st_size,
                        }
                    )
                    file_count += 1
                    continue
                digest, size, blob = _store_file(
                    path, store, byte_limit=min(MAX_FILE_BYTES, remaining_file_budget)
                )
                total_bytes += size
                file_count += 1
                record: dict[str, Any] = {
                    "source": label,
                    "relative_path": relative,
                    "status": "preserved",
                    "size_bytes": size,
                    "sha256": digest,
                    "blob": str(blob.relative_to(store)),
                    "modified_at": datetime.fromtimestamp(
                        file_stat.st_mtime, UTC
                    ).isoformat(),
                    "metadata": _metadata_for_file(blob, relative),
                }
                if digest in seen_hashes:
                    record["duplicate_of"] = seen_hashes[digest]
                else:
                    seen_hashes[digest] = f"{label}:{relative}"
                artifacts.append(record)
                inventory_paths.add(relative.replace("\\", "/"))

                suffix = path.suffix.lower()
                archive_members: list[dict[str, Any]] = []
                archive_issues: list[str] = []
                archive_total = 0
                archive_incomplete = False
                remaining_archive_budget = max(
                    0, MAX_TOTAL_BYTES - total_bytes - archive_member_bytes
                )
                remaining_member_budget = max(
                    0, MAX_TOTAL_ARCHIVE_MEMBERS - archive_member_count
                )
                archive_detected = False
                if zipfile.is_zipfile(blob):
                    archive_detected = True
                    (
                        archive_members,
                        archive_issues,
                        archive_total,
                        archive_incomplete,
                    ) = _inspect_zip(
                        blob,
                        store,
                        total_limit=remaining_archive_budget,
                        member_limit=min(MAX_ARCHIVE_MEMBERS, remaining_member_budget),
                    )
                elif tarfile.is_tarfile(blob):
                    archive_detected = True
                    (
                        archive_members,
                        archive_issues,
                        archive_total,
                        archive_incomplete,
                    ) = _inspect_tar(
                        blob,
                        store,
                        total_limit=remaining_archive_budget,
                        member_limit=min(MAX_ARCHIVE_MEMBERS, remaining_member_budget),
                    )
                elif suffix in {
                    ".zip",
                    ".tar",
                    ".tgz",
                    ".gz",
                    ".tar.gz",
                    ".tar.bz2",
                    ".tar.xz",
                }:
                    archive_issues = ["malformed_or_unreadable_archive"]
                    archive_incomplete = True
                elif suffix in {".7z", ".rar"}:
                    archive_issues = [
                        "archive_format_not_supported_without_optional_reader"
                    ]
                    archive_incomplete = True
                if archive_detected and not any(
                    member.get("status") == "preserved" for member in archive_members
                ):
                    archive_issues.append("archive_contains_no_preservable_members")
                    archive_incomplete = True
                if archive_members or archive_issues:
                    record["archive"] = {
                        "member_count": len(archive_members),
                        "members": archive_members,
                        "uncompressed_bytes_read": archive_total,
                        "complete": not archive_incomplete,
                    }
                    archive_member_count += len(archive_members)
                    archive_member_bytes += archive_total
                    issues.extend(archive_issues)
                    for member in archive_members:
                        if member.get("status") == "preserved":
                            member_name = str(member.get("name", ""))
                            inventory_paths.add(member_name.replace("\\", "/"))
                            blob_path = store / str(member.get("blob", ""))
                            member_sample = (
                                _read_sample(blob_path) if blob_path.is_file() else ""
                            )
                            member["detected_format"] = (
                                _detect_format(blob_path)
                                if blob_path.is_file()
                                else "unreadable"
                            )
                            if member["detected_format"] in {"zip", "gzip"}:
                                member["nested_archive_not_expanded"] = True
                                issues.append("nested_archive_not_recursively_expanded")
                                archive_incomplete = True
                            member["metadata"] = (
                                _metadata_for_file(blob_path, member_name)
                                if blob_path.is_file()
                                else {}
                            )
                            member["content_domain_signals"] = {
                                domain: [
                                    term
                                    for term in terms
                                    if _contains_domain_term(member_sample, term)
                                ][:12]
                                for domain, (terms, _suffixes) in DOMAIN_RULES.items()
                                if any(
                                    _contains_domain_term(member_sample, term)
                                    for term in terms
                                )
                            }
                    record["archive"]["complete"] = not archive_incomplete
            except (OSError, IntakeError) as exc:
                artifacts.append(
                    {
                        "source": label,
                        "relative_path": relative,
                        "status": "error",
                        "reason": type(exc).__name__,
                    }
                )
                issues.append("artifact_preservation_failed")
                file_count += 1

    if not artifacts or not any(
        item.get("status") == "preserved" for item in artifacts
    ):
        issues.append("no_artifacts_preserved")
    if skipped:
        issues.append("some_input_entries_were_explicitly_excluded")
        if any(
            item.get("reason")
            in {"sensitive_filename_not_ingested", "sensitive_directory_not_ingested"}
            for item in skipped
        ):
            issues.append("sensitive_artifact_excluded")

    # Detect manifest references and obvious missing challenge inputs without
    # interpreting or executing arbitrary instructions.
    manifest_names = {Path(path).name.lower() for path in inventory_paths}
    normalized_manifest_paths = {
        path.replace("\\", "/").lower() for path in inventory_paths
    }
    metadata_records: list[dict[str, Any]] = []
    for artifact in artifacts:
        if isinstance(artifact.get("metadata"), dict):
            metadata_records.append(artifact["metadata"])
        for member in artifact.get("archive", {}).get("members", []):
            if isinstance(member.get("metadata"), dict):
                metadata_records.append(member["metadata"])
    for metadata in metadata_records:
        if metadata.get("malformed_manifest"):
            issues.append("dependency_manifest_malformed")
        if metadata.get("manifest_metadata_truncated"):
            issues.append("dependency_manifest_metadata_truncated")
        for reference in metadata.get("referenced_manifests", []):
            normalized_reference, absolute_reference = _normalize_referenced_path(
                reference
            )
            if absolute_reference:
                exists = PurePosixPath(normalized_reference).name in manifest_names
            elif "/" in normalized_reference:
                exists = normalized_reference in normalized_manifest_paths
            else:
                exists = normalized_reference in manifest_names
            if not exists:
                issues.append("referenced_dependency_manifest_missing")
    missing_manifest_categories = _missing_manifest_categories(inventory_paths)
    if missing_manifest_categories:
        issues.append("dependency_manifest_not_detected")

    redacted_instructions = redact_source(instructions)[:MAX_INSTRUCTIONS_CHARS]
    absolute_matches = list(_ABSOLUTE_FILE_REFERENCE.finditer(redacted_instructions))
    absolute_spans = [match.span(1) for match in absolute_matches]
    referenced = [match.group(1).rstrip(".,;:)") for match in absolute_matches]
    referenced.extend(
        match.group(1)
        for match in FILE_REFERENCE.finditer(redacted_instructions)
        if not any(
            match.start(1) < end and match.end(1) > start
            for start, end in absolute_spans
        )
    )
    referenced = sorted(set(referenced))
    normalized_inventory = {
        path.replace("\\", "/").casefold() for path in inventory_paths
    }
    inventory_basenames = {
        PurePosixPath(path.replace("\\", "/")).name.casefold()
        for path in inventory_paths
    }
    missing_references = []
    for item in referenced:
        normalized_reference, absolute_reference = _normalize_referenced_path(item)
        if absolute_reference:
            exists = PurePosixPath(normalized_reference).name in inventory_basenames
        elif "/" in normalized_reference:
            exists = normalized_reference in normalized_inventory
        else:
            exists = normalized_reference in inventory_basenames
        if not exists:
            missing_references.append(item)
    if missing_references:
        issues.append("referenced_input_missing")

    domain_artifacts = list(artifacts)
    for artifact in artifacts:
        for member in artifact.get("archive", {}).get("members", []):
            if member.get("status") == "preserved":
                domain_artifacts.append(
                    {
                        "relative_path": member.get("name", ""),
                        "detected_format": member.get("detected_format"),
                        "content_domain_signals": member.get(
                            "content_domain_signals", {}
                        ),
                    }
                )
    domains = _domain_assessment(redacted_instructions, domain_artifacts)
    if not domains["domains"]:
        issues.append("domain_undetermined")
    contradictions = _contradiction_flags(redacted_instructions)
    if contradictions:
        issues.append("contradictory_instructions")
    dependency_assessment = _dependency_assessment(artifacts, store)
    dependency_assessment["missing_manifest_categories"] = missing_manifest_categories
    if dependency_assessment["static_parse_errors"]:
        issues.append("python_source_static_parse_incomplete")
    if dependency_assessment["unresolved_import_candidates"]:
        issues.append("python_import_dependencies_not_declared")
    issues = list(dict.fromkeys(issues))
    estimate = _complexity_and_uncertainty(
        file_count,
        total_bytes + archive_member_bytes,
        archive_member_count,
        domains["domains"],
        issues,
    )
    if (
        any(item.get("status") in {"missing", "rejected"} for item in input_records)
        or issues
    ):
        status = (
            "incomplete"
            if any(item.get("status") == "preserved" for item in artifacts)
            else "needs_attention"
        )
    else:
        status = "ready_for_planning_review"

    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "intake_id": intake_id,
        "created_at": _utc_now(),
        "status": status,
        "instructions": redacted_instructions,
        "instructions_sha256": hashlib.sha256(instructions.encode("utf-8")).hexdigest(),
        "instructions_source": str(instructions_source)
        if instructions_source is not None
        else None,
        "instructions_source_bytes_preserved": False,
        "inputs": input_records,
        "artifacts": artifacts,
        "skipped_entries": skipped,
        "inventory": {
            "file_count": file_count,
            "preserved_artifact_count": sum(
                item.get("status") == "preserved" for item in artifacts
            ),
            "total_preserved_bytes": total_bytes + archive_member_bytes,
            "top_level_artifact_bytes": total_bytes,
            "archive_member_bytes_preserved": archive_member_bytes,
            "archive_member_count": archive_member_count,
            "referenced_files": referenced,
            "missing_referenced_files": missing_references,
        },
        "domain_assessment": domains,
        "dependency_assessment": dependency_assessment,
        "instruction_conflicts": contradictions,
        "issues": issues,
        "assessment": estimate,
        "policy": {
            "local_inputs_only": True,
            "read_only_source_handling": True,
            "originals_preserved_content_addressed": True,
            "archive_extraction_to_source_tree": False,
            "code_execution": False,
            "network_access": False,
            "model_inference": False,
            "human_review_required": True,
            "intake_does_not_authorize_planning_or_execution": True,
            "integrity_model": "unsigned_sha256_manifest_and_content_hashes",
        },
    }
    record["integrity_sha256"] = _canonical_digest(record)
    destination = store / "records" / f"{intake_id}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        destination.parent.resolve(strict=True).relative_to(store.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise IntakeError(
            "intake record directory resolves outside the intake store"
        ) from exc
    temporary = destination.with_suffix(".json.tmp")
    temporary.write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.replace(temporary, destination)
    record["record_path"] = str(destination)
    return record


def load_intake(
    intake_id: str, *, store_root: str | Path | None = None
) -> dict[str, Any]:
    """Load and integrity-check a previously persisted intake context."""
    if not re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{10}", intake_id):
        raise IntakeError("invalid intake ID")
    store = (
        Path(store_root).expanduser().resolve(strict=False)
        if store_root
        else _store_root_default().resolve(strict=False)
    )
    path = store / "records" / f"{intake_id}.json"
    try:
        if path.is_symlink():
            raise IntakeError("saved intake record path is unexpectedly a symlink")
        path.resolve(strict=True).relative_to(store.resolve(strict=True))
        if path.stat().st_size > 8 * 1024 * 1024:
            raise IntakeError("saved intake record exceeds the size limit")
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise IntakeError(f"cannot load intake record: {type(exc).__name__}") from exc
    if not isinstance(record, dict) or record.get("intake_id") != intake_id:
        raise IntakeError("saved intake record has an invalid structure or ID")
    if set(record) != INTAKE_RECORD_FIELDS:
        raise IntakeError(
            "saved intake record fields do not match the supported schema"
        )
    if (
        type(record.get("schema_version")) is not int
        or record.get("schema_version") != SCHEMA_VERSION
    ):
        raise IntakeError("saved intake schema version is unsupported")
    created_at = record.get("created_at")
    if not isinstance(created_at, str):
        raise IntakeError("saved intake timestamp is malformed")
    try:
        parsed_created_at = datetime.fromisoformat(created_at)
    except ValueError as exc:
        raise IntakeError("saved intake timestamp is malformed") from exc
    if (
        parsed_created_at.utcoffset() is None
        or parsed_created_at.utcoffset().total_seconds() != 0
    ):
        raise IntakeError("saved intake timestamp must include a UTC offset")
    if not isinstance(record.get("integrity_sha256"), str) or not hmac.compare_digest(
        record["integrity_sha256"], _canonical_digest(record)
    ):
        raise IntakeError("saved intake record failed its integrity check")
    artifacts = record.get("artifacts")
    if not isinstance(artifacts, list) or any(
        not isinstance(item, dict) for item in artifacts
    ):
        raise IntakeError("saved intake artifact inventory is malformed")
    for artifact in artifacts:
        if artifact.get("status") == "preserved":
            _verify_blob(
                store,
                str(artifact.get("blob", "")),
                str(artifact.get("sha256", "")),
                artifact.get("size_bytes"),
            )
        archive = artifact.get("archive", {})
        if not isinstance(archive, dict):
            raise IntakeError("saved archive inventory is malformed")
        members = archive.get("members", [])
        if not isinstance(members, list) or any(
            not isinstance(item, dict) for item in members
        ):
            raise IntakeError("saved archive member inventory is malformed")
        for member in members:
            if member.get("status") == "preserved":
                _verify_blob(
                    store,
                    str(member.get("blob", "")),
                    str(member.get("sha256", "")),
                    member.get("declared_size"),
                )
    record["record_path"] = str(path)
    return record
