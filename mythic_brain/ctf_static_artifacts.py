"""Bounded, offline CTF artifact triage.

This module reads only MYTHIC's preserved intake blobs. It never extracts an
archive, executes an artifact, starts a subprocess, or opens a network socket.
Its output is an evidence inventory, not a claim that a challenge is solved.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import zipfile
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import Any

from mythic_paths import private_data_root

from .intake import IntakeError, load_intake
from .planning import PlanError, load_plan
from .ctf_text_encoding import ENCODING_ENGINE_VERSION, analyze_text_encodings

MAX_ARTIFACTS = 64
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
MAX_TOTAL_ANALYZED_BYTES = 48 * 1024 * 1024
MAX_TEXT_EVIDENCE_LINES = 32
MAX_STRINGS = 80
MAX_ARCHIVE_MEMBERS = 512
MAX_ARCHIVE_NAME_CHARS = 200
MAX_ARCHIVE_MEMBERS_ANALYZED = 64
MAX_ARCHIVE_MEMBER_ANALYSIS_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_MEMBER_ANALYSIS_TOTAL_BYTES = 8 * 1024 * 1024
CTF_STATIC_ARTIFACT_ADAPTER_VERSION = 2
CTF_STATIC_ARTIFACT_REPORT_SCHEMA_VERSION = 2
FLAG_LIKE_RE = re.compile(rb"(?i)(?:HTB|FLAG|CTF)\{[^}\r\n\x00]{1,160}\}")
PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,240}")
TEXT_HINT_RE = re.compile(
    r"(?i)\b(flag|ctf|htb|challenge|hint|maze|cipher|ciphertext|"
    r"plaintext|nonce|key|input|output|format|server|protocol|"
    r"todo|fixme|readme|usage|rules|constraint)\b"
)
SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|password|passwd|secret)\b(\s*[:=]\s*)"
    r"(['\"])(.*?)\3"
)
SECRET_UNQUOTED_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|password|passwd|secret)\b(\s*[:=]\s*)"
    r"([^\s,;]{1,256})"
)
FLAG_TEXT_RE = re.compile(r"(?i)(?:HTB|FLAG|CTF)\{[^}\r\n]{1,160}\}")


class StaticArtifactError(RuntimeError):
    """A preserved local CTF artifact is inconsistent or outside resource limits."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(value: Any) -> str:
    raw = value if isinstance(value, bytes) else _canonical(value)
    return hashlib.sha256(raw).hexdigest()


def _redact_text(value: str) -> str:
    value = SECRET_RE.sub(r"\1\2'[REDACTED]'", value)
    value = SECRET_UNQUOTED_RE.sub(r"\1\2[REDACTED]", value)
    return FLAG_TEXT_RE.sub(
        "[flag-like static string omitted; server verification is required]", value
    )


def _safe_blob_path(relative_blob: Any, expected_sha256: Any) -> Path:
    if (
        not isinstance(relative_blob, str)
        or not relative_blob
        or not isinstance(expected_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
    ):
        raise StaticArtifactError("preserved artifact reference is malformed")
    store = (private_data_root() / "intake").resolve(strict=True)
    relative = Path(relative_blob)
    if relative.is_absolute() or ".." in relative.parts:
        raise StaticArtifactError("preserved artifact reference escapes the intake store")
    path = store / relative
    current = store
    for part in relative.parts:
        current = current / part
        try:
            if current.is_symlink() or (
                hasattr(current, "is_junction") and current.is_junction()
            ):
                raise StaticArtifactError("preserved artifact path contains a link or junction")
        except OSError as exc:
            raise StaticArtifactError("preserved artifact path cannot be inspected") from exc
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(store)
        if not resolved.is_file():
            raise StaticArtifactError("preserved artifact is not a regular file")
    except (OSError, ValueError) as exc:
        raise StaticArtifactError("preserved artifact cannot be resolved inside the intake store") from exc
    digest = hashlib.sha256()
    with resolved.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected_sha256:
        raise StaticArtifactError("preserved artifact failed SHA-256 verification")
    return resolved


def _source_records(intake: dict[str, Any]) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}

    def add(relative_path: Any, record: Any, kind: str, size: Any = None) -> None:
        if not isinstance(relative_path, str) or not relative_path.strip():
            raise StaticArtifactError("intake contains an artifact with an empty relative path")
        pure = PurePosixPath(relative_path)
        if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
            raise StaticArtifactError("intake contains an unsafe preserved artifact path")
        if not isinstance(record, dict):
            raise StaticArtifactError("intake artifact record is malformed")
        item = {
            "relative_path": relative_path,
            "sha256": record.get("sha256"),
            "blob": record.get("blob"),
            "kind": kind,
            "size_bytes": size if type(size) is int else record.get("size_bytes"),
        }
        prior = records.get(relative_path)
        if prior is not None:
            if prior != item:
                raise StaticArtifactError(
                    "two preserved sources use the same relative path with different content"
                )
            return
        records[relative_path] = item

    for artifact in intake.get("artifacts", []):
        if not isinstance(artifact, dict):
            raise StaticArtifactError("intake artifact inventory contains a malformed record")
        if artifact.get("status") == "preserved":
            add(
                artifact.get("relative_path"),
                artifact,
                "top_level_artifact",
                artifact.get("size_bytes"),
            )
        archive = artifact.get("archive", {})
        if not isinstance(archive, dict):
            raise StaticArtifactError("intake archive inventory is malformed")
        members = archive.get("members", [])
        if not isinstance(members, list):
            raise StaticArtifactError("intake archive members are malformed")
        for member in members:
            if not isinstance(member, dict):
                raise StaticArtifactError("intake archive member record is malformed")
            if member.get("status") == "preserved":
                add(
                    member.get("name"),
                    member,
                    "archive_member",
                    member.get("declared_size"),
                )
    return records


def _verified_inputs(
    intake_id: str, planning_preview_id: str
) -> tuple[dict[str, Any], dict[str, Any], list[tuple[dict[str, Any], Path]]]:
    try:
        intake = load_intake(intake_id)
        preview = load_plan(planning_preview_id)
    except (IntakeError, PlanError, OSError, ValueError) as exc:
        raise StaticArtifactError(
            "MYTHIC intake or planning preview failed integrity validation"
        ) from exc

    if (
        intake.get("status") != "ready_for_planning_review"
        or intake.get("issues")
        or preview.get("intake_id") != intake_id
        or preview.get("status") != "proposed_for_human_review"
        or preview.get("execution_authorized") is not False
        or preview.get("scope", {}).get("source") != "verified_local_intake_only"
        or preview.get("intake_integrity_sha256") != intake.get("integrity_sha256")
    ):
        raise StaticArtifactError(
            "static review requires one complete, matching and non-authorizing intake/plan pair"
        )
    policy = preview.get("resource_policy", {})
    required_false = (
        "code_execution_allowed",
        "network_access_allowed",
        "dynamic_testing_allowed",
        "source_mutation_allowed",
    )
    if any(policy.get(key) is not False for key in required_false):
        raise StaticArtifactError("planning preview does not enforce the static-only policy")

    records = _source_records(intake)
    refs = preview.get("artifact_refs")
    if not isinstance(refs, list) or not refs or len(refs) > MAX_ARTIFACTS:
        raise StaticArtifactError("planning preview contains no supported artifact references")
    if len(records) > MAX_ARTIFACTS:
        raise StaticArtifactError(
            f"preserved artifact count exceeds the task limit of {MAX_ARTIFACTS}"
        )
    seen: set[str] = set()
    resolved: list[tuple[dict[str, Any], Path]] = []
    total_size = 0
    for ref in refs:
        if not isinstance(ref, dict):
            raise StaticArtifactError("planning preview contains a malformed artifact reference")
        relative = ref.get("relative_path")
        record = records.get(relative) if isinstance(relative, str) else None
        if (
            record is None
            or relative in seen
            or ref.get("sha256") != record["sha256"]
            or ref.get("blob") != record["blob"]
        ):
            raise StaticArtifactError(
                "planning preview reference does not match one unique preserved source artifact"
            )
        path = _safe_blob_path(record["blob"], record["sha256"])
        actual_size = path.stat().st_size
        if record["size_bytes"] is not None and (
            type(record["size_bytes"]) is not int or record["size_bytes"] != actual_size
        ):
            raise StaticArtifactError("preserved artifact size differs from its intake metadata")
        total_size += actual_size
        if total_size > MAX_TOTAL_ANALYZED_BYTES:
            raise StaticArtifactError("total preserved artifact size exceeds the analyzer limit")
        record = {**record, "size_bytes": actual_size}
        resolved.append((record, path))
        seen.add(relative)
    if seen != set(records):
        raise StaticArtifactError(
            "planning preview does not bind every preserved source artifact"
        )
    return intake, preview, resolved


def _format_name(raw: bytes, suffix: str) -> str:
    if raw.startswith(b"\x7fELF"):
        return "elf"
    if raw.startswith(b"MZ"):
        return "pe_or_dos_executable"
    if raw.startswith(b"%PDF-"):
        return "pdf"
    if raw.startswith(b"PK\x03\x04") or raw.startswith(b"PK\x05\x06"):
        return "zip"
    if raw.startswith(b"\x1f\x8b"):
        return "gzip"
    if raw.startswith(b"SQLite format 3\x00"):
        return "sqlite_database"
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if raw[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}:
        return "pcap"
    if raw.startswith(b"\x0a\x0d\x0d\x0a"):
        return "pcapng"
    if raw and b"\x00" not in raw[:512]:
        try:
            raw[:4096].decode("utf-8")
            return "text"
        except UnicodeDecodeError:
            pass
    return {
        ".json": "json_text_candidate",
        ".yaml": "yaml_text_candidate",
        ".yml": "yaml_text_candidate",
        ".toml": "toml_text_candidate",
        ".xml": "xml_text_candidate",
        ".md": "markdown_text_candidate",
        ".txt": "text_candidate",
        ".pcap": "pcap_candidate",
        ".pcapng": "pcapng_candidate",
    }.get(suffix.lower(), "binary_unknown")


def _parse_elf(raw: bytes) -> dict[str, Any]:
    if len(raw) < 52:
        raise StaticArtifactError("ELF header is truncated")
    ident = raw[:16]
    elf_class, data_encoding = ident[4], ident[5]
    if ident[:4] != b"\x7fELF" or elf_class not in {1, 2} or data_encoding not in {1, 2}:
        raise StaticArtifactError("ELF identification fields are invalid")
    endian = "<" if data_encoding == 1 else ">"
    if elf_class == 1:
        values = struct.unpack(endian + "HHIIIIIHHHHHH", raw[16:52])
        bits = 32
    else:
        if len(raw) < 64:
            raise StaticArtifactError("ELF64 header is truncated")
        values = struct.unpack(endian + "HHIQQQIHHHHHH", raw[16:64])
        bits = 64
    e_type, machine, version, entry, _phoff, shoff, _flags, ehsize, _phentsize, _phnum, shentsize, shnum, shstrndx = values
    if version != 1 or ehsize not in {52, 64}:
        raise StaticArtifactError("ELF version or header size is unsupported")
    machine_names = {
        3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
        40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V",
    }
    metadata: dict[str, Any] = {
        "class_bits": bits,
        "endianness": "little" if data_encoding == 1 else "big",
        "type": {1: "relocatable", 2: "executable", 3: "shared_object", 4: "core"}.get(e_type, f"unknown_{e_type}"),
        "machine": machine_names.get(machine, f"machine_{machine}"),
        "entry_point": f"0x{entry:x}",
        "section_count": shnum,
        "sections": [],
        "symbols": [],
    }
    if shnum == 0 or shentsize != (40 if bits == 32 else 64):
        metadata["section_table_status"] = "not_present_or_extended"
        return metadata
    if shnum > 4096 or shstrndx >= shnum or shoff + shnum * shentsize > len(raw):
        raise StaticArtifactError("ELF section table bounds are invalid")
    sections = []
    for index in range(shnum):
        offset = shoff + index * shentsize
        if bits == 32:
            name, kind, flags, addr, file_offset, size, link, info, align, entsize = struct.unpack(
                endian + "IIIIIIIIII", raw[offset:offset + 40]
            )
        else:
            name, kind, flags, addr, file_offset, size, link, info, align, entsize = struct.unpack(
                endian + "IIQQQQIIQQ", raw[offset:offset + 64]
            )
        if kind != 8 and file_offset + size > len(raw):  # SHT_NOBITS has no file bytes.
            raise StaticArtifactError("ELF section points outside the preserved artifact")
        sections.append({
            "name_offset": name, "type": kind, "flags": flags,
            "address": addr, "offset": file_offset, "size": size,
            "link": link, "entry_size": entsize, "info": info,
        })
    names_section = sections[shstrndx]
    if names_section["offset"] + names_section["size"] > len(raw):
        raise StaticArtifactError("ELF section-name table is outside the artifact")
    names_raw = raw[names_section["offset"]:names_section["offset"] + names_section["size"]]

    def cstr(table: bytes, index: int) -> str:
        if index < 0 or index >= len(table):
            return ""
        end = table.find(b"\x00", index)
        if end < 0:
            return ""
        return table[index:end].decode("utf-8", "replace")[:120]

    type_names = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL", 11: "DYNSYM"}
    for section in sections:
        section_name = cstr(names_raw, section["name_offset"])
        section["name"] = section_name
        section["type_name"] = type_names.get(section["type"], f"type_{section['type']}")
        if len(metadata["sections"]) < 96:
            metadata["sections"].append({
                "name": section_name,
                "type": section["type_name"],
                "size_bytes": section["size"],
                "flags": section["flags"],
            })
    symbol_entry_size = 16 if bits == 32 else 24
    symbol_total = 0
    for section in sections:
        if section["type"] not in {2, 11}:
            continue
        if section["entry_size"] != symbol_entry_size or section["link"] >= len(sections):
            metadata.setdefault("warnings", []).append("symbol_table_layout_unsupported")
            continue
        strtab_section = sections[section["link"]]
        if strtab_section["offset"] + strtab_section["size"] > len(raw):
            metadata.setdefault("warnings", []).append("symbol_string_table_out_of_bounds")
            continue
        strtab = raw[strtab_section["offset"]:strtab_section["offset"] + strtab_section["size"]]
        count = min(section["size"] // symbol_entry_size, 4096)
        for item_index in range(count):
            pos = section["offset"] + item_index * symbol_entry_size
            if bits == 32:
                st_name, _value, _size, _info, _other, _shndx = struct.unpack(
                    endian + "IIIBBH", raw[pos:pos + 16]
                )
            else:
                st_name, _info, _other, _shndx, _value, _size = struct.unpack(
                    endian + "IBBHQQ", raw[pos:pos + 24]
                )
            symbol_name = cstr(strtab, st_name)
            if symbol_name and len(metadata["symbols"]) < 160:
                metadata["symbols"].append(symbol_name)
            symbol_total += 1
    metadata["symbol_entries_observed"] = symbol_total
    return metadata


def _parse_pe(raw: bytes) -> dict[str, Any]:
    if len(raw) < 64:
        raise StaticArtifactError("DOS/PE header is truncated")
    pe_offset = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_offset < 64 or pe_offset + 24 > len(raw) or raw[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return {"format": "MZ_DOS_or_unrecognized_PE", "pe_header_found": False}
    machine, section_count, timestamp, _symbol_ptr, _symbol_count, optional_size, characteristics = struct.unpack_from(
        "<HHIIIHH", raw, pe_offset + 4
    )
    optional_offset = pe_offset + 24
    optional_magic = struct.unpack_from("<H", raw, optional_offset)[0] if optional_size >= 2 and optional_offset + 2 <= len(raw) else 0
    machine_names = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0xAA64: "AArch64"}
    return {
        "format": "PE",
        "machine": machine_names.get(machine, f"machine_0x{machine:04x}"),
        "section_count": section_count,
        "timestamp_unix": timestamp,
        "optional_header_magic": {0x10B: "PE32", 0x20B: "PE32+"}.get(optional_magic, f"unknown_0x{optional_magic:04x}"),
        "characteristics": f"0x{characteristics:04x}",
        "header_offset": pe_offset,
        "optional_header_size": optional_size,
    }


def _parse_pcap(raw: bytes) -> dict[str, Any]:
    if len(raw) < 24:
        raise StaticArtifactError("classic PCAP global header is truncated")
    magic = raw[:4]
    endian = "<" if magic in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"} else ">"
    resolution = "nanoseconds" if magic in {b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"} else "microseconds"
    major, minor, _thiszone, _sigfigs, snaplen, network = struct.unpack(endian + "HHIIII", raw[4:24])
    return {
        "version": f"{major}.{minor}",
        "endianness": "little" if endian == "<" else "big",
        "timestamp_resolution": resolution,
        "snapshot_length": snaplen,
        "link_type": network,
        "packet_decode_performed": False,
    }


def _analyze_archive_member(name: str, raw: bytes) -> dict[str, Any]:
    """Return bounded metadata for one in-memory ZIP member; never writes it."""
    suffix = PurePosixPath(name).suffix.lower()
    detected = _format_name(raw[:512], suffix)
    metadata: dict[str, Any] = {}
    if detected == "elf":
        metadata = _parse_elf(raw)
    elif detected == "pe_or_dos_executable":
        metadata = _parse_pe(raw)
    elif detected == "pcap":
        metadata = _parse_pcap(raw)
    elif detected == "pcapng":
        metadata = {"section_header_present": len(raw) >= 28, "packet_decode_performed": False}
    elif detected == "pdf":
        metadata = {
            "header": raw[:8].decode("ascii", "replace"),
            "page_markers_observed": len(re.findall(rb"/Type\s*/Page(?:\s|/|>)", raw)),
            "full_pdf_parse_performed": False,
        }
    elif detected == "zip":
        metadata = {"nested_archive_detected": True, "recursive_analysis_performed": False}
    elif detected == "gzip":
        metadata = {"gzip_header_present": True, "decompression_performed": False}
    elif detected == "sqlite_database":
        metadata = {"sqlite_header_present": True, "database_queries_performed": False}
    elif detected == "png" and len(raw) >= 24:
        width, height = struct.unpack_from(">II", raw, 16)
        metadata = {"width": width, "height": height}
    elif detected == "jpeg":
        metadata = {"jpeg_signature_present": True, "decoded": False}

    text_evidence = _extract_text_evidence(raw, False)
    strings = _extract_strings(raw)
    encoding_analysis = analyze_text_encodings(
        raw,
        source_path=f"archive-member:{name[:MAX_ARCHIVE_NAME_CHARS]}",
        source_sha256=hashlib.sha256(raw).hexdigest(),
    )
    return {
        "name": name[:MAX_ARCHIVE_NAME_CHARS],
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "detected_format": detected,
        "format_metadata": metadata,
        "text_evidence": text_evidence,
        "encoding_analysis": encoding_analysis,
        "flag_like_strings_observed": sum(item["flag_like"] for item in strings),
        "raw_content_returned": False,
        "written_to_disk": False,
    }


def _parse_zip(
    raw: bytes,
    *,
    member_budget_bytes: int = MAX_ARCHIVE_MEMBER_ANALYSIS_TOTAL_BYTES,
) -> dict[str, Any]:
    """Inspect the central directory and small safe members in memory only.

    No member is extracted to the filesystem or executed. Member reads are
    bounded both individually and across the complete analysis request.
    """
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            infos = archive.infolist()
            members = []
            member_analysis = []
            unsafe = 0
            total_declared = sum(max(0, info.file_size) for info in infos)
            member_bytes_read = 0
            remaining_budget = max(0, min(member_budget_bytes, MAX_ARCHIVE_MEMBER_ANALYSIS_TOTAL_BYTES))

            for info in infos[:MAX_ARCHIVE_MEMBERS]:
                name = info.filename.replace("\\", "/")
                pure = PurePosixPath(name)
                path_unsafe = (
                    pure.is_absolute()
                    or any(part == ".." for part in pure.parts)
                    or re.match(r"^[A-Za-z]:", name) is not None
                )
                mode = (info.external_attr >> 16) & 0xFFFF
                is_symlink = (mode & 0o170000) == 0o120000
                path_unsafe = path_unsafe or is_symlink
                unsafe += int(path_unsafe)
                analysis_status = "metadata_only"

                if path_unsafe:
                    analysis_status = "skipped_unsafe_path_or_symlink"
                elif info.is_dir():
                    analysis_status = "skipped_directory"
                elif info.flag_bits & 1:
                    analysis_status = "skipped_encrypted_member"
                elif len(member_analysis) >= MAX_ARCHIVE_MEMBERS_ANALYZED:
                    analysis_status = "skipped_member_count_limit"
                elif info.file_size > MAX_ARCHIVE_MEMBER_ANALYSIS_BYTES:
                    analysis_status = "skipped_member_size_limit"
                elif info.file_size > remaining_budget:
                    analysis_status = "skipped_total_member_budget"
                elif info.file_size > 0:
                    try:
                        member_limit = min(MAX_ARCHIVE_MEMBER_ANALYSIS_BYTES, remaining_budget)
                        with archive.open(info, "r") as member_stream:
                            member_raw = member_stream.read(member_limit + 1)
                        if len(member_raw) > member_limit:
                            analysis_status = "skipped_decompressed_size_limit"
                        elif len(member_raw) != info.file_size:
                            analysis_status = "skipped_declared_size_mismatch"
                        else:
                            member_analysis.append(_analyze_archive_member(name, member_raw))
                            member_bytes_read += len(member_raw)
                            remaining_budget -= len(member_raw)
                            analysis_status = "analyzed_in_memory"
                    except (OSError, RuntimeError, EOFError, NotImplementedError, zipfile.BadZipFile):
                        analysis_status = "skipped_member_read_or_crc_error"

                members.append({
                    "name": name[:MAX_ARCHIVE_NAME_CHARS],
                    "declared_size_bytes": info.file_size,
                    "compressed_size_bytes": info.compress_size,
                    "compression_method": info.compress_type,
                    "encrypted": bool(info.flag_bits & 1),
                    "symlink": is_symlink,
                    "unsafe_member_path": bool(path_unsafe),
                    "analysis_status": analysis_status,
                })
    except (OSError, zipfile.BadZipFile) as exc:
        raise StaticArtifactError("ZIP central directory is invalid") from exc

    return {
        "member_count": len(infos),
        "members_observed": len(members),
        "members_truncated": len(infos) > len(members),
        "declared_uncompressed_bytes": total_declared,
        "unsafe_member_count": unsafe,
        "members": members,
        "member_analysis": member_analysis,
        "member_analysis_count": len(member_analysis),
        "member_bytes_read": member_bytes_read,
        "member_read_mode": "bounded_in_memory_only",
        "member_content_written_to_disk": False,
        "content_extracted": False,
    }


def _extract_text_evidence(raw: bytes, truncated: bool) -> dict[str, Any] | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = text.splitlines()
    evidence = []
    for number, line in enumerate(lines, 1):
        if TEXT_HINT_RE.search(line):
            excerpt = _redact_text(line.strip())[:220]
            if excerpt:
                evidence.append({"line": number, "excerpt": excerpt})
            if len(evidence) >= MAX_TEXT_EVIDENCE_LINES:
                break
    return {
        "encoding": "utf-8",
        "lines_observed": len(lines),
        "evidence_lines": evidence,
        "truncated": truncated,
    }


def _extract_strings(raw: bytes) -> list[dict[str, Any]]:
    strings: list[dict[str, Any]] = []
    for match in PRINTABLE_RE.finditer(raw):
        value = match.group(0).decode("ascii", "replace").strip()
        if not value:
            continue
        if FLAG_LIKE_RE.search(match.group(0)):
            strings.append({
                "offset": match.start(),
                "text": "[flag-like static string omitted; static content is not a verified result]",
                "flag_like": True,
            })
        else:
            strings.append({
                "offset": match.start(),
                "text": _redact_text(value)[:220],
                "flag_like": False,
            })
        if len(strings) >= MAX_STRINGS:
            break
    return strings


def _analyze_one(
    record: dict[str, Any],
    path: Path,
    *,
    archive_member_budget_bytes: int = MAX_ARCHIVE_MEMBER_ANALYSIS_TOTAL_BYTES,
) -> dict[str, Any]:
    size = record["size_bytes"]
    if type(size) is not int or not 0 <= size <= MAX_TOTAL_ANALYZED_BYTES:
        raise StaticArtifactError("preserved artifact size is outside the analyzer budget")
    # Hash the exact buffer the parsers will consume. Do not rely only on the
    # preflight hash: the content-addressed path could be changed between stages.
    raw_full = path.read_bytes()
    if len(raw_full) != size or _sha(raw_full) != record["sha256"]:
        raise StaticArtifactError(
            f"preserved artifact changed after preflight: {record['relative_path']}"
        )
    truncated = size > MAX_ARTIFACT_BYTES
    raw = raw_full[:MAX_ARTIFACT_BYTES]
    suffix = Path(record["relative_path"]).suffix.lower()
    detected = _format_name(raw[:512], suffix)
    result: dict[str, Any] = {
        "relative_path": record["relative_path"],
        "artifact_kind": record["kind"],
        "sha256": record["sha256"],
        "size_bytes": size,
        "detected_format": detected,
        "analysis_truncated": truncated,
        "format_metadata": {},
        "text_evidence": None,
        "printable_strings": [],
        "limitations": [],
    }
    if detected == "elf":
        result["format_metadata"] = _parse_elf(raw)
    elif detected == "pe_or_dos_executable":
        result["format_metadata"] = _parse_pe(raw)
    elif detected == "pcap":
        result["format_metadata"] = _parse_pcap(raw)
    elif detected == "pcapng":
        result["format_metadata"] = {"section_header_present": len(raw) >= 28, "packet_decode_performed": False}
    elif detected == "png":
        if len(raw) >= 24:
            width, height = struct.unpack_from(">II", raw, 16)
            result["format_metadata"] = {
                "width": width, "height": height,
                "bit_depth": raw[24] if len(raw) > 24 else None,
                "color_type": raw[25] if len(raw) > 25 else None,
            }
        else:
            result["limitations"].append("png_header_truncated")
    elif detected == "jpeg":
        result["format_metadata"] = {"jpeg_signature_present": True, "decoded": False}
    elif detected == "pdf":
        result["format_metadata"] = {
            "header": raw[:8].decode("ascii", "replace"),
            "page_markers_observed": len(re.findall(rb"/Type\s*/Page(?:\s|/|>)", raw)),
            "full_pdf_parse_performed": False,
        }
    elif detected == "zip":
        result["format_metadata"] = _parse_zip(
            raw_full, member_budget_bytes=archive_member_budget_bytes
        )
    elif detected == "gzip":
        result["format_metadata"] = {
            "gzip_header_present": True,
            "decompression_performed": False,
        }
    elif detected == "sqlite_database":
        result["format_metadata"] = {
            "sqlite_header_present": True,
            "database_queries_performed": False,
        }

    text_evidence = _extract_text_evidence(raw, truncated)
    result["text_evidence"] = text_evidence
    result["encoding_analysis"] = analyze_text_encodings(
        raw_full,
        source_path=record["relative_path"],
        source_sha256=record["sha256"],
    )
    result["printable_strings"] = _extract_strings(raw)
    flag_like = sum(item["flag_like"] for item in result["printable_strings"])
    result["flag_like_strings_observed"] = flag_like
    if detected in {"elf", "pe_or_dos_executable", "zip", "gzip", "sqlite_database", "pcap", "pcapng", "pdf", "png", "jpeg"}:
        result["format_confidence"] = "signature_match"
    elif detected.endswith("_candidate") or detected == "text":
        result["format_confidence"] = "text_or_extension_candidate"
    else:
        result["format_confidence"] = "unknown"
        result["limitations"].append("format_not_supported_by_static_metadata_parser")
    if truncated:
        result["limitations"].append("analysis_limited_to_first_2_mib")
    if flag_like:
        result["limitations"].append("static_flag_like_string_is_not_a_verified_challenge_result")
    if detected == "zip" and result["format_metadata"].get("unsafe_member_count", 0):
        result["limitations"].append("archive_contains_unsafe_member_paths_or_symlinks")
    if detected == "zip" and result["format_metadata"].get("member_count", 0) > result["format_metadata"].get("member_analysis_count", 0):
        result["limitations"].append("some_archive_members_were_not_read_due_to_path_or_resource_limits")
    return result


def analyze_ctf_artifacts(
    intake_id: str,
    planning_preview_id: str,
    challenge_id: str,
) -> dict[str, Any]:
    """Create a deterministic, source-bound static triage report for local CTF inputs."""
    if not isinstance(challenge_id, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}", challenge_id
    ):
        raise StaticArtifactError("challenge ID is not a valid registered-contract identifier")
    intake, preview, artifacts = _verified_inputs(intake_id, planning_preview_id)
    total_analyzed = 0
    archive_member_budget_remaining = MAX_ARCHIVE_MEMBER_ANALYSIS_TOTAL_BYTES
    reports = []
    findings = []
    for record, path in artifacts:
        size = record["size_bytes"]
        total_analyzed += min(size, MAX_ARTIFACT_BYTES)
        if total_analyzed > MAX_TOTAL_ANALYZED_BYTES:
            raise StaticArtifactError("analyzed byte budget was exceeded")
        report = _analyze_one(
            record,
            path,
            archive_member_budget_bytes=archive_member_budget_remaining,
        )
        archive_member_budget_remaining -= report.get("format_metadata", {}).get("member_bytes_read", 0)
        reports.append(report)
        if report["detected_format"] != "binary_unknown":
            findings.append({
                "finding_id": f"F{len(findings) + 1:04d}",
                "category": "format_identified",
                "summary": f"Detected {report['detected_format']} from preserved source bytes.",
                "source": {
                    "relative_path": record["relative_path"],
                    "sha256": record["sha256"],
                },
                "confidence": report["format_confidence"],
            })
        if report["detected_format"] == "zip":
            for member in report["format_metadata"].get("member_analysis", []):
                if member.get("detected_format") != "binary_unknown":
                    findings.append({
                        "finding_id": f"F{len(findings) + 1:04d}",
                        "category": "archive_member_format_identified",
                        "summary": (
                            f"Detected {member['detected_format']} in the in-memory "
                            f"archive member {member['name']!r}; no disk extraction occurred."
                        ),
                        "source": {
                            "relative_path": record["relative_path"],
                            "sha256": record["sha256"],
                            "archive_member": member["name"],
                            "member_sha256": member["sha256"],
                        },
                        "confidence": "signature_match",
                    })
        if report["flag_like_strings_observed"]:
            findings.append({
                "finding_id": f"F{len(findings) + 1:04d}",
                "category": "flag_like_static_content",
                "summary": "A flag-like printable string exists in the local artifact; it is not accepted as a recovered result.",
                "source": {
                    "relative_path": record["relative_path"],
                    "sha256": record["sha256"],
                },
                "confidence": "signature_match_only",
            })
        for hypothesis in report.get("encoding_analysis", {}).get("hypotheses", []):
            pipeline = " -> ".join(hypothesis.get("pipeline", []))
            findings.append({
                "finding_id": f"F{len(findings) + 1:04d}",
                "category": "text_encoding_hypothesis",
                "summary": (
                    f"A bounded {pipeline} transform produced a {hypothesis['classification']} "
                    "candidate. This is a reproducible offline hypothesis, not a verified challenge result."
                ),
                "source": {
                    "relative_path": record["relative_path"],
                    "sha256": record["sha256"],
                    "source_offset": hypothesis["source_offset"],
                    "source_line": hypothesis["source_line"],
                    "source_segment_sha256": hypothesis["source_segment_sha256"],
                    "decoded_sha256": hypothesis["decoded_sha256"],
                },
                "confidence": hypothesis["classification"],
                "decoded_preview": hypothesis["decoded_preview"],
                "flag_value_disclosed": False,
            })
        if report["detected_format"] == "zip" and report["format_metadata"].get("unsafe_member_count", 0):
            findings.append({
                "finding_id": f"F{len(findings) + 1:04d}",
                "category": "unsafe_archive_member_metadata",
                "summary": "Archive central-directory metadata contains unsafe paths or symlink entries; no extraction was performed.",
                "source": {
                    "relative_path": record["relative_path"],
                    "sha256": record["sha256"],
                },
                "confidence": "metadata_match",
            })
        if report["detected_format"] == "zip":
            for member in report["format_metadata"].get("member_analysis", []):
                for hypothesis in member.get("encoding_analysis", {}).get("hypotheses", []):
                    pipeline = " -> ".join(hypothesis.get("pipeline", []))
                    findings.append({
                        "finding_id": f"F{len(findings) + 1:04d}",
                        "category": "archive_member_text_encoding_hypothesis",
                        "summary": (
                            f"A bounded {pipeline} transform produced a {hypothesis['classification']} "
                            f"candidate in archive member {member['name']!r}; it is not a verified challenge result."
                        ),
                        "source": {
                            "relative_path": record["relative_path"],
                            "sha256": record["sha256"],
                            "archive_member": member["name"],
                            "member_sha256": member["sha256"],
                            "source_offset": hypothesis["source_offset"],
                            "source_line": hypothesis["source_line"],
                            "source_segment_sha256": hypothesis["source_segment_sha256"],
                            "decoded_sha256": hypothesis["decoded_sha256"],
                        },
                        "confidence": hypothesis["classification"],
                        "decoded_preview": hypothesis["decoded_preview"],
                        "flag_value_disclosed": False,
                    })

    body = {
        "schema_version": CTF_STATIC_ARTIFACT_REPORT_SCHEMA_VERSION,
        "adapter_id": "ctf_static_artifact_analysis",
        "adapter_version": CTF_STATIC_ARTIFACT_ADAPTER_VERSION,
        "challenge_id": challenge_id,
        "intake_id": intake_id,
        "intake_integrity_sha256": intake["integrity_sha256"],
        "planning_preview_id": planning_preview_id,
        "planning_preview_integrity_sha256": preview["integrity_sha256"],
        "artifact_count": len(reports),
        "analyzed_bytes_ceiling": total_analyzed,
        "artifacts": reports,
        "findings": findings,
        "text_encoding_summary": {
            "engine_version": ENCODING_ENGINE_VERSION,
            "top_level_hypothesis_count": sum(
                len(item.get("encoding_analysis", {}).get("hypotheses", []))
                for item in reports
            ),
            "archive_member_hypothesis_count": sum(
                len(member.get("encoding_analysis", {}).get("hypotheses", []))
                for item in reports
                for member in item.get("format_metadata", {}).get("member_analysis", [])
            ),
            "decoded_content_persisted": False,
            "flag_values_disclosed": False,
            "independent_replay_required": True,
        },
        "execution_policy": {
            "artifact_execution": False,
            "archive_extraction": False,
            "archive_member_read_mode": "bounded_in_memory_only",
            "archive_member_content_written_to_disk": False,
            "subprocesses": False,
            "network_access": False,
            "target_interaction": False,
            "source_mutation": False,
            "arbitrary_commands": False,
            "text_encoding_transform_analysis": True,
            "decoded_outputs_written_to_disk": False,
        },
        "limitations": [
            "This is bounded static file-format, text-encoding hypothesis and evidence triage, not a general challenge solver or decompiler.",
            "Encoding transforms are deterministic hypotheses over preserved text; they are not a verified flag or challenge result.",
            "No supplied artifact was executed; bounded ZIP member reads occur in memory only and are never written to disk.",
            "Unsupported formats are identified as unknown and require a reviewed specialist adapter.",
            "Printable strings and metadata are observations, not proof of program behavior or a valid flag.",
            "No network or remote target was contacted.",
        ],
    }
    body["report_sha256"] = _sha(body)
    return body
