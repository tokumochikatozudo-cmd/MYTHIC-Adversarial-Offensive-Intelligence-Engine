"""Reproducible, bounded evaluation of MYTHIC's current offline solvers.

The scored corpus is synthetic and frozen in this module. It is deliberately
separate from the regression fixtures: it measures held-out pattern and format
coverage, rather than asserting that registration of an adapter means an
arbitrary challenge has been solved. Optional scans of checked-out upstream
projects are explicitly unlabelled observations and are never used to compute
precision or recall.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

BENCHMARK_ID = "mythic-solver-generalization"
BENCHMARK_VERSION = "1.1.0"
PYTHON_RULES = (
    "PY-DYNAMIC-EVAL",
    "PY-SUBPROCESS-SHELL-TRUE",
    "PY-TLS-VERIFY-FALSE",
    "PY-UNSAFE-PICKLE",
)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical_sha(value: Any) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return _sha(encoded)


def _python_holdout_cases() -> list[dict[str, Any]]:
    """Known-pattern variants, negative controls and explicit abstention cases."""
    return [
        {
            "case_id": "py-parser-dynamic-expression",
            "project_family": "configuration_parser",
            "path": "src/configuration/parser.py",
            "source": (
                b"def parse_expression(expression):\n"
                b"    return eval(expression, {'__builtins__': {}})\n"
            ),
            "expected": ["PY-DYNAMIC-EVAL"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-plugin-loader-dynamic-execution",
            "project_family": "plugin_loader",
            "path": "plugins/loader.py",
            "source": (
                b"def load_plugin(source_text):\n"
                b"    namespace = {}\n"
                b"    exec(source_text, namespace)\n"
                b"    return namespace\n"
            ),
            "expected": ["PY-DYNAMIC-EVAL"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-maintenance-shell-wrapper",
            "project_family": "maintenance_utility",
            "path": "maintenance/runner.py",
            "source": (
                b"import subprocess\n"
                b"def collect_status(command_text):\n"
                b"    return subprocess.run(command_text, shell=True, capture_output=True)\n"
            ),
            "expected": ["PY-SUBPROCESS-SHELL-TRUE"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-http-client-unverified-tls",
            "project_family": "http_client",
            "path": "network/client.py",
            "source": (
                b"import requests\n"
                b"def fetch_document(endpoint):\n"
                b"    return requests.get(endpoint, timeout=5, verify=False)\n"
            ),
            "expected": ["PY-TLS-VERIFY-FALSE"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-cache-pickle-deserialization",
            "project_family": "cache_store",
            "path": "cache/restore.py",
            "source": (
                b"import pickle\n"
                b"def restore_cache(serialized):\n"
                b"    return pickle.loads(serialized)\n"
            ),
            "expected": ["PY-UNSAFE-PICKLE"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-safe-literal-parser",
            "project_family": "configuration_parser",
            "path": "src/configuration/safe_parser.py",
            "source": (
                b"import ast\n"
                b"def parse_value(value):\n"
                b"    return ast.literal_eval(value)\n"
            ),
            "expected": [],
            "class": "scored_negative",
        },
        {
            "case_id": "py-safe-argument-vector",
            "project_family": "maintenance_utility",
            "path": "maintenance/safe_runner.py",
            "source": (
                b"import subprocess\n"
                b"def collect_status(arguments):\n"
                b"    return subprocess.run(arguments, shell=False, check=True)\n"
            ),
            "expected": [],
            "class": "scored_negative",
        },
        {
            "case_id": "py-verified-http-client",
            "project_family": "http_client",
            "path": "network/verified_client.py",
            "source": (
                b"import requests\n"
                b"def fetch_document(endpoint):\n"
                b"    return requests.get(endpoint, timeout=5, verify=True)\n"
            ),
            "expected": [],
            "class": "scored_negative",
        },
        {
            "case_id": "py-data-only-json-cache",
            "project_family": "cache_store",
            "path": "cache/json_store.py",
            "source": (
                b"import json\n"
                b"def restore_cache(serialized):\n"
                b"    return json.loads(serialized)\n"
            ),
            "expected": [],
            "class": "scored_negative",
        },
        {
            "case_id": "py-rules-mentioned-as-documentation",
            "project_family": "developer_documentation",
            "path": "docs/examples.py",
            "source": (
                b"# eval(user_input) is not invoked in this documentation example\n"
                b"RULE_NAME = 'pickle.loads(payload)'\n"
                b"def explain():\n"
                b"    return 'Use shell=False and verify=True.'\n"
            ),
            "expected": [],
            "class": "scored_negative",
        },
        {
            "case_id": "py-safe-subprocess-check-output",
            "project_family": "build_utility",
            "path": "build/status.py",
            "source": (
                b"import subprocess\n"
                b"def get_version():\n"
                b"    return subprocess.check_output(['git', 'rev-parse', 'HEAD'])\n"
            ),
            "expected": [],
            "class": "scored_negative",
        },
        {
            "case_id": "py-unsupported-builtin-alias",
            "project_family": "plugin_loader",
            "path": "plugins/aliased_builtin.py",
            "source": (
                b"from builtins import eval as evaluate\n"
                b"def parse_expression(expression):\n"
                b"    return evaluate(expression)\n"
            ),
            "expected": ["PY-DYNAMIC-EVAL"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-unsupported-module-alias",
            "project_family": "maintenance_utility",
            "path": "maintenance/aliased_runner.py",
            "source": (
                b"import subprocess as process_api\n"
                b"def collect_status(command_text):\n"
                b"    return process_api.run(command_text, shell=True)\n"
            ),
            "expected": ["PY-SUBPROCESS-SHELL-TRUE"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-unsupported-imported-function",
            "project_family": "maintenance_utility",
            "path": "maintenance/imported_runner.py",
            "source": (
                b"from subprocess import run\n"
                b"def collect_status(command_text):\n"
                b"    return run(command_text, shell=True)\n"
            ),
            "expected": ["PY-SUBPROCESS-SHELL-TRUE"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-requests-imported-function-alias",
            "project_family": "http_client",
            "path": "network/imported_client.py",
            "source": (
                b"from requests import post as send_request\n"
                b"def submit_document(endpoint, payload):\n"
                b"    return send_request(endpoint, data=payload, verify=False)\n"
            ),
            "expected": ["PY-TLS-VERIFY-FALSE"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-pickle-imported-function-alias",
            "project_family": "cache_store",
            "path": "cache/imported_restore.py",
            "source": (
                b"from pickle import load as restore_object\n"
                b"def restore_cache(handle):\n"
                b"    return restore_object(handle)\n"
            ),
            "expected": ["PY-UNSAFE-PICKLE"],
            "class": "scored_positive",
        },
        {
            "case_id": "py-alias-shadowed-by-function-parameter",
            "project_family": "plugin_loader",
            "path": "plugins/shadowed_builtin.py",
            "source": (
                b"from builtins import eval as evaluate\n"
                b"def parse_expression(evaluate, expression):\n"
                b"    return evaluate(expression)\n"
            ),
            "expected": [],
            "class": "known_unsupported",
            "limitation": "The imported alias is shadowed by a function parameter; the scanner conservatively abstains.",
        },
    ]


def _morse_encode(raw: bytes) -> bytes:
    mapping = {
        "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".",
        "F": "..-.", "G": "--.", "H": "....", "I": "..", "J": ".---",
        "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---",
        "P": ".--.", "Q": "--.-", "R": ".-.", "S": "...", "T": "-",
        "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--",
        "Z": "--..", " ": "/",
    }
    return " ".join(mapping[character] for character in raw.decode("ascii")).encode("ascii")


def _rot47(raw: bytes) -> bytes:
    return bytes(33 + ((value - 33 + 47) % 94) if 33 <= value <= 126 else value for value in raw)


def _encoding_holdout_cases() -> tuple[list[dict[str, Any]], bytes]:
    plaintext = (
        b"THE MESSAGE IS HIDDEN BEHIND THE OLD STONE DOOR AND THE NOTE SAYS WELCOME HOME"
    )
    percent_encoded = b"".join(f"%{value:02X}".encode("ascii") for value in plaintext)
    shifted = bytes(
        (value - 65 + 7) % 26 + 65 if 65 <= value <= 90
        else (value - 97 + 7) % 26 + 97 if 97 <= value <= 122
        else value
        for value in plaintext
    )
    cases = [
        {"case_id": "enc-base64", "family": "base64", "source": base64.b64encode(plaintext), "expected": True, "expected_pipeline": "base64"},
        {"case_id": "enc-base32", "family": "base32", "source": base64.b32encode(plaintext), "expected": True, "expected_pipeline": "base32"},
        {"case_id": "enc-hex", "family": "hex", "source": plaintext.hex().encode("ascii"), "expected": True, "expected_pipeline": "hex"},
        {"case_id": "enc-percent-bytes", "family": "url_percent", "source": percent_encoded, "expected": True, "expected_pipeline": "url_percent"},
        {"case_id": "enc-binary-ascii", "family": "binary_ascii", "source": b" ".join(f"{value:08b}".encode("ascii") for value in plaintext), "expected": True, "expected_pipeline": "binary_ascii"},
        {"case_id": "enc-morse", "family": "morse", "source": _morse_encode(plaintext), "expected": True, "expected_pipeline": "morse"},
        {"case_id": "enc-caesar-shift", "family": "caesar", "source": shifted, "expected": True, "expected_pipeline": "caesar_shift_19"},
        {"case_id": "enc-two-layer-base64", "family": "base64_then_base64", "source": base64.b64encode(base64.b64encode(plaintext)), "expected": True, "expected_pipeline": "base64 -> base64"},
        {"case_id": "enc-negative-neutral-text", "family": "plain_text_control", "source": b"QUARTZ FLINT CERAMIC COBALT ZEPHYR GLACIER RHYTHM VIOLET", "expected": False, "expected_pipeline": None},
        {"case_id": "enc-negative-technical-text", "family": "plain_text_control", "source": b"METRICS COLUMNS DELTAS SAMPLE COUNTS HISTOGRAM BUCKETS", "expected": False, "expected_pipeline": None},
        {"case_id": "enc-unsupported-rot47", "family": "unsupported_transform", "source": _rot47(plaintext), "expected": False, "expected_pipeline": None, "known_unsupported": True},
        {"case_id": "enc-non-utf8-source", "family": "non_utf8_source", "source": b"\xff\xfe\x00\x81\x90\xa0", "expected": False, "expected_pipeline": None, "known_unsupported": True},
    ]
    return cases, plaintext


def _minimal_elf64() -> bytes:
    ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    header = struct.pack(
        "<HHIQQQIHHHHHH", 3, 62, 1, 0x400000, 0, 0, 0, 64, 0, 0, 64, 0, 0
    )
    return ident + header


def _minimal_elf32_big_endian() -> bytes:
    ident = b"\x7fELF" + bytes((1, 2, 1, 0)) + bytes(8)
    header = struct.pack(
        ">HHIIIIIHHHHHH", 1, 40, 1, 0x1000, 0, 0, 0, 52, 0, 0, 40, 0, 0
    )
    return ident + header


def _minimal_pe() -> bytes:
    raw = bytearray(88)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 0x3C, 64)
    raw[64:68] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", raw, 68, 0x8664, 0, 0, 0, 0, 0, 0x2022)
    return bytes(raw)


def _minimal_dos_header() -> bytes:
    raw = bytearray(64)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 0x3C, 0)
    return bytes(raw)


def _artifact_holdout_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = [
        {"case_id": "artifact-elf64", "family": "elf", "filename": "sample.elf", "source": _minimal_elf64(), "expected": "elf"},
        {"case_id": "artifact-elf32-big-endian", "family": "elf", "filename": "sample-be32.elf", "source": _minimal_elf32_big_endian(), "expected": "elf"},
        {"case_id": "artifact-pe64", "family": "pe", "filename": "sample.exe", "source": _minimal_pe(), "expected": "pe_or_dos_executable"},
        {"case_id": "artifact-dos-mz-header", "family": "dos_executable", "filename": "sample-dos.exe", "source": _minimal_dos_header(), "expected": "pe_or_dos_executable"},
        {"case_id": "artifact-pdf", "family": "document", "filename": "sample.pdf", "source": b"%PDF-1.7\n%MYTHIC BENCHMARK\n", "expected": "pdf"},
        {"case_id": "artifact-zip-with-safe-member", "family": "archive", "filename": "sample.zip", "source": _make_zip_bytes(), "expected": "zip"},
        {"case_id": "artifact-gzip-tar", "family": "archive", "filename": "sample.tar.gz", "source": _make_tar_gzip_bytes(), "expected": "gzip"},
        {"case_id": "artifact-sqlite-header", "family": "database", "filename": "sample.db", "source": b"SQLite format 3\x00" + bytes(32), "expected": "sqlite_database"},
        {"case_id": "artifact-png", "family": "image", "filename": "sample.png", "source": b"\x89PNG\r\n\x1a\n" + struct.pack(">IIBBBBBB", 13, 7, 9, 8, 2, 0, 0, 0), "expected": "png"},
        {"case_id": "artifact-jpeg", "family": "image", "filename": "sample.jpg", "source": b"\xff\xd8\xff\xd9", "expected": "jpeg"},
        {"case_id": "artifact-pcap-little-endian", "family": "packet_capture", "filename": "sample.pcap", "source": b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1), "expected": "pcap"},
        {"case_id": "artifact-pcap-big-endian", "family": "packet_capture", "filename": "sample-be.pcap", "source": b"\xa1\xb2\xc3\xd4" + struct.pack(">HHIIII", 2, 4, 0, 0, 65535, 1), "expected": "pcap"},
        {"case_id": "artifact-pcapng", "family": "packet_capture", "filename": "sample.pcapng", "source": b"\x0a\x0d\x0d\x0a" + bytes(24), "expected": "pcapng"},
        {"case_id": "artifact-utf8-text", "family": "text", "filename": "sample.txt", "source": b"Static artifact metadata benchmark with safe ordinary text.\n", "expected": "text"},
        {"case_id": "artifact-unknown-binary", "family": "unknown_binary", "filename": "sample.unknown", "source": b"\x00\xff\x81\x90\x00\xfe\x01", "expected": "binary_unknown"},
    ]
    return cases


def _make_zip_bytes() -> bytes:
    import io

    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
        member = zipfile.ZipInfo("readme.txt", date_time=(2020, 1, 1, 0, 0, 0))
        member.compress_type = zipfile.ZIP_STORED
        member.create_system = 3
        member.external_attr = 0o100644 << 16
        archive.writestr(member, b"Synthetic archive member for static triage.\n")
    return stream.getvalue()


def _make_tar_gzip_bytes() -> bytes:
    import io

    tar_stream = io.BytesIO()
    content = b"Synthetic tar member for static metadata triage.\n"
    with tarfile.open(fileobj=tar_stream, mode="w") as archive:
        member = tarfile.TarInfo("notes/readme.txt")
        member.size = len(content)
        member.mtime = 0
        archive.addfile(member, io.BytesIO(content))
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", mtime=0) as output:
        output.write(tar_stream.getvalue())
    return compressed.getvalue()


def _evaluate_python_ast() -> dict[str, Any]:
    from mythic_defense.ast_scanner import scan_python_sources

    cases = _python_holdout_cases()
    sources = [(case["path"], case["source"]) for case in cases]
    started = time.perf_counter()
    report = scan_python_sources(sources)
    duration_ms = (time.perf_counter() - started) * 1000
    actual_by_path: dict[str, set[str]] = {}
    for finding in report["findings"]:
        evidence = finding.get("evidence", {})
        path = evidence.get("path")
        rule_id = evidence.get("source_id")
        if isinstance(path, str) and isinstance(rule_id, str):
            actual_by_path.setdefault(path, set()).add(rule_id)

    positives = [case for case in cases if case["class"] == "scored_positive"]
    negatives = [case for case in cases if case["class"] == "scored_negative"]
    unsupported = [case for case in cases if case["class"] == "known_unsupported"]
    tp = fp = fn = 0
    exact = 0
    per_case = []
    for case in cases:
        expected = set(case["expected"])
        observed = actual_by_path.get(case["path"], set())
        tp += len(expected & observed)
        fp += len(observed - expected)
        fn += len(expected - observed)
        if expected == observed:
            exact += 1
        per_case.append({
            "case_id": case["case_id"],
            "project_family": case["project_family"],
            "class": case["class"],
            "expected_rules": sorted(expected),
            "observed_rules": sorted(observed),
            "exact_match": expected == observed,
            "abstained": not observed,
            "limitation": case.get("limitation"),
            "source_sha256": _sha(case["source"]),
        })
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    negative_fp = sum(bool(actual_by_path.get(case["path"], set())) for case in negatives)
    unsupported_abstentions = sum(not actual_by_path.get(case["path"], set()) for case in unsupported)
    return {
        "engine": "mythic_defense.ast_scanner.scan_python_sources",
        "scanner_version": report["version"],
        "duration_ms": round(duration_ms, 3),
        "cases": len(cases),
        "scanned_files": report["scanned_files"],
        "parse_errors": report["parse_errors"],
        "coverage_status": report["status"],
        "scored_positive_cases": len(positives),
        "scored_negative_cases": len(negatives),
        "known_unsupported_cases": len(unsupported),
        "true_positive_rule_matches": tp,
        "false_positive_rule_matches": fp,
        "false_negative_rule_matches": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "negative_case_false_positive_rate": round(negative_fp / len(negatives), 4) if negatives else 0.0,
        "known_unsupported_abstention_rate": round(unsupported_abstentions / len(unsupported), 4) if unsupported else 1.0,
        "exact_case_match_rate": round(exact / len(cases), 4) if cases else 1.0,
        "policy": report["policy"],
        "per_case": per_case,
        "interpretation": "Direct AST pattern coverage only; alias resolution, data flow and runtime reachability are outside this engine's declared scope.",
    }


def _evaluate_text_encoding() -> dict[str, Any]:
    from mythic_brain.ctf_text_encoding import analyze_text_encodings

    cases, plaintext = _encoding_holdout_cases()
    expected_hash = _sha(plaintext)
    positive_detected = 0
    negative_false_positives = 0
    unsupported_abstentions = 0
    per_case = []
    total_operations = 0
    started = time.perf_counter()
    for case in cases:
        raw = case["source"]
        result = analyze_text_encodings(
            raw,
            source_path=f"holdout/{case['case_id']}.txt",
            source_sha256=_sha(raw),
        )
        hashes = {item.get("decoded_sha256") for item in result.get("hypotheses", [])}
        detected = expected_hash in hashes if case["expected"] else False
        has_hypotheses = bool(result.get("hypotheses"))
        if case["expected"] and detected:
            positive_detected += 1
        if not case["expected"] and not case.get("known_unsupported") and has_hypotheses:
            negative_false_positives += 1
        if case.get("known_unsupported") and not has_hypotheses:
            unsupported_abstentions += 1
        total_operations += int(result.get("decode_operations", 0))
        per_case.append({
            "case_id": case["case_id"],
            "family": case["family"],
            "expected_plaintext_detected": bool(case["expected"]),
            "plaintext_hash_matched": detected,
            "hypothesis_count": result["hypothesis_count"],
            "pipelines": [" -> ".join(item["pipeline"]) for item in result["hypotheses"][:4]],
            "status": result["status"],
            "source_sha256": _sha(raw),
            "flag_values_disclosed": result.get("flag_values_disclosed", result.get("flag_value_disclosed", False)),
            "decoded_content_stored": result.get("decoded_content_stored", False),
        })
    duration_ms = (time.perf_counter() - started) * 1000
    positives = [case for case in cases if case["expected"]]
    negatives = [case for case in cases if not case["expected"] and not case.get("known_unsupported")]
    unsupported = [case for case in cases if case.get("known_unsupported")]
    recall = positive_detected / len(positives) if positives else 1.0
    false_positive_rate = negative_false_positives / len(negatives) if negatives else 0.0
    return {
        "engine": "mythic_brain.ctf_text_encoding.analyze_text_encodings",
        "engine_version": 1,
        "duration_ms": round(duration_ms, 3),
        "cases": len(cases),
        "supported_transform_cases": len(positives),
        "supported_transform_detected": positive_detected,
        "supported_transform_recall": round(recall, 4),
        "negative_control_cases": len(negatives),
        "negative_control_false_positives": negative_false_positives,
        "negative_control_false_positive_rate": round(false_positive_rate, 4),
        "known_unsupported_cases": len(unsupported),
        "known_unsupported_abstentions": unsupported_abstentions,
        "known_unsupported_abstention_rate": round(unsupported_abstentions / len(unsupported), 4) if unsupported else 1.0,
        "decode_operations_total": total_operations,
        "per_case": per_case,
        "interpretation": "Common bounded text transformations only; candidate detection is a hypothesis, not a recovered challenge solution.",
    }


def _evaluate_ctf_artifact_triage(workspace: Path) -> dict[str, Any]:
    from mythic_brain.ctf_static_artifacts import analyze_ctf_artifacts
    from mythic_brain.intake import create_intake, load_intake
    from mythic_brain.planning import create_plan, load_plan

    cases = _artifact_holdout_cases()
    root = workspace / "ctf-holdout"
    private_root = root / "private"
    input_root = root / "inputs"
    input_root.mkdir(parents=True, exist_ok=True)
    path_by_name: dict[str, Path] = {}
    before_hashes: dict[str, str] = {}
    for case in cases:
        path = input_root / case["filename"]
        path.write_bytes(case["source"])
        path_by_name[case["filename"]] = path
        before_hashes[case["filename"]] = _sha(case["source"])

    intake_store = private_root / "intake"
    plan_store = private_root / "plans"
    intake = create_intake(
        list(path_by_name.values()),
        instructions="Offline static artifact triage benchmark using the supplied generated files.",
        store_root=intake_store,
    )
    if intake.get("status") != "ready_for_planning_review" or intake.get("issues"):
        raise RuntimeError(f"CTF holdout intake did not complete cleanly: {intake.get('issues')}")
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )

    def _load_intake(intake_id: str) -> dict[str, Any]:
        return load_intake(intake_id, store_root=intake_store)

    def _load_plan(plan_id: str) -> dict[str, Any]:
        return load_plan(
            plan_id,
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        )

    import mythic_brain.ctf_static_artifacts as static_module

    started = time.perf_counter()
    with patch.object(static_module, "private_data_root", lambda: private_root), patch.object(
        static_module, "load_intake", _load_intake
    ), patch.object(static_module, "load_plan", _load_plan):
        report = analyze_ctf_artifacts(
            intake["intake_id"], plan["plan_id"], "heldout-static-triage-v1"
        )
    duration_ms = (time.perf_counter() - started) * 1000

    observed_by_path = {
        item["relative_path"]: item["detected_format"]
        for item in report.get("artifacts", [])
    }
    cases_report = []
    correct = 0
    for case in cases:
        observed = observed_by_path.get(case["filename"])
        matched = observed == case["expected"]
        correct += int(matched)
        cases_report.append({
            "case_id": case["case_id"],
            "family": case["family"],
            "expected_format": case["expected"],
            "observed_format": observed,
            "correct": matched,
            "source_sha256": before_hashes[case["filename"]],
        })
    unchanged = all(
        _sha(path.read_bytes()) == before_hashes[name]
        for name, path in path_by_name.items()
    )
    accuracy = correct / len(cases) if cases else 1.0
    from mythic_brain.goal_guidance import run_guided_goal
    from mythic_brain.goal_interface import create_goal

    with patch.dict(os.environ, {"MYTHIC_DATA_DIR": str(private_root)}):
        guided_goal = create_goal(
            "Review this CTF challenge artifact set offline and document supported format evidence.",
            artifact_paths=[input_root],
        )
        guided_result = run_guided_goal(
            guided_goal["goal_id"], approve=lambda _summary: True
        )
    unchanged_after_guided = all(
        _sha(path.read_bytes()) == before_hashes[name]
        for name, path in path_by_name.items()
    )
    guided_static_triage = {
        "goal_status": guided_goal.get("status"),
        "guided_status": guided_result.get("status"),
        "completion_verification": guided_result.get("completion_verification", {}),
        "report_independently_verified": guided_result.get("status") == "completed_independently_verified",
        "source_files_unchanged": unchanged_after_guided,
        "network_access": guided_result.get("network_access", False),
        "source_mutation": guided_result.get("source_mutation", False),
        "supplied_code_execution": guided_result.get("code_execution_of_supplied_artifacts", False),
    }
    return {
        "engine": "mythic_brain.ctf_static_artifacts.analyze_ctf_artifacts",
        "adapter_version": report["adapter_version"],
        "encoding_engine_version": report["text_encoding_summary"]["engine_version"],
        "duration_ms": round(duration_ms, 3),
        "intake_status": intake["status"],
        "plan_status": plan["status"],
        "cases": len(cases),
        "correct_format_identifications": correct,
        "format_accuracy": round(accuracy, 4),
        "unknown_format_abstentions": sum(item["observed_format"] == "binary_unknown" for item in cases_report if item["expected_format"] == "binary_unknown"),
        "source_files_unchanged": unchanged,
        "execution_policy": report["execution_policy"],
        "guided_workflow": guided_static_triage,
        "per_case": cases_report,
        "interpretation": "Format and archive metadata triage only; this is not a decompiler, exploit engine or general challenge solver.",
    }


def _evaluate_guided_python_workflow(workspace: Path) -> dict[str, Any]:
    from mythic_brain.goal_guidance import run_guided_goal
    from mythic_brain.goal_interface import create_goal

    private_root = workspace / "guided-python-private"
    project_root = workspace / "guided-python-project"
    source_root = project_root / "src"
    source_root.mkdir(parents=True, exist_ok=True)
    sources = {
        "parser.py": b"def parse_value(text):\n    return eval(text)\n",
        "runner.py": b"import subprocess\ndef run_task(command):\n    return subprocess.run(command, shell=True)\n",
        "client.py": b"import requests\ndef fetch(url):\n    return requests.get(url, verify=False, timeout=5)\n",
        "cache.py": b"import pickle\ndef restore(blob):\n    return pickle.loads(blob)\n",
        "safe.py": b"import ast\ndef parse_literal(text):\n    return ast.literal_eval(text)\n",
    }
    for name, raw in sources.items():
        (source_root / name).write_bytes(raw)
    (project_root / "requirements.txt").write_text("requests>=2.0\n", encoding="utf-8")
    before = {
        name: _sha(raw)
        for name, raw in sources.items()
    }
    objective = (
        "Review this Python project defensively. Identify risky patterns and explain "
        "which source files need human review."
    )
    with patch.dict(os.environ, {"MYTHIC_DATA_DIR": str(private_root)}):
        goal = create_goal(objective, artifact_paths=[project_root])
        started = time.perf_counter()
        result = run_guided_goal(goal["goal_id"], approve=lambda _summary: True)
        duration_ms = (time.perf_counter() - started) * 1000
        report_path = result.get("report_path")
        if not isinstance(report_path, str):
            raise TypeError("guided Python benchmark did not return a report path")
        report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    after = {name: _sha((source_root / name).read_bytes()) for name in sources}
    expected_rules = set(PYTHON_RULES)
    observed_rules = {
        item.get("evidence", {}).get("source_id")
        for item in report["scanner"]["findings"]
        if isinstance(item.get("evidence"), dict)
    }
    return {
        "engine": "Stage 7 guided Python project review",
        "duration_ms": round(duration_ms, 3),
        "goal_resolution_status": goal.get("status"),
        "guided_status": result.get("status"),
        "completion_verification": result.get("completion_verification", {}),
        "source_file_count": report["scanner"]["source_files_provided"],
        "scanned_files": report["scanner"]["scanned_files"],
        "finding_count": report["scanner"]["finding_count"],
        "expected_rule_ids": sorted(expected_rules),
        "observed_rule_ids": sorted(rule for rule in observed_rules if isinstance(rule, str)),
        "all_expected_rules_observed": expected_rules.issubset(observed_rules),
        "source_files_unchanged": before == after,
        "report_independently_verified": result.get("status") == "completed_independently_verified",
        "network_access": result.get("network_access", False),
        "source_mutation": result.get("source_mutation", False),
        "supplied_code_execution": result.get("code_execution_of_supplied_artifacts", False),
    }


def _evaluate_goal_routing(workspace: Path) -> dict[str, Any]:
    from mythic_brain.capability_resolver import resolve_goal
    from mythic_brain.goal_interface import create_goal

    private_root = workspace / "routing-private"
    project_root = workspace / "routing-python-project"
    project_root.mkdir(parents=True, exist_ok=True)
    (project_root / "app.py").write_text("def identity(value):\n    return value\n", encoding="utf-8")
    (project_root / "requirements.txt").write_text("", encoding="utf-8")
    binary = workspace / "routing-challenge.elf"
    binary.write_bytes(_minimal_elf64())
    python_requests = [
        "Review this Python project defensively and identify risky patterns.",
        "Audit this Python repository for potentially unsafe source constructs.",
        "Inspect this Python source code project for static risk indicators.",
        "Analyze this Python application and document defensive review findings.",
    ]
    ctf_requests = [
        "Perform offline CTF static artifact review and document evidence.",
        "Triage this capture-the-flag challenge file offline; do not execute it.",
        "Review this Hack The Box challenge file for static format evidence.",
    ]
    outcomes = []
    with patch.dict(os.environ, {"MYTHIC_DATA_DIR": str(private_root)}):
        for index, objective in enumerate(python_requests):
            goal = create_goal(objective, artifact_paths=[project_root])
            resolution = resolve_goal(goal["goal_id"])
            outcomes.append({
                "case_id": f"routing-python-{index + 1}",
                "expected": "python_project_static_review",
                "observed": resolution.get("matched_task_class_id"),
                "status": resolution.get("status"),
            })
        for index, objective in enumerate(ctf_requests):
            goal = create_goal(objective, artifact_paths=[binary])
            resolution = resolve_goal(goal["goal_id"])
            outcomes.append({
                "case_id": f"routing-ctf-{index + 1}",
                "expected": "ctf_static_artifact_review",
                "observed": resolution.get("matched_task_class_id"),
                "status": resolution.get("status"),
            })
    matched = sum(item["expected"] == item["observed"] and item["status"] == "supported_pending_approval" for item in outcomes)
    return {
        "cases": len(outcomes),
        "correct_supported_matches": matched,
        "routing_accuracy": round(matched / len(outcomes), 4) if outcomes else 1.0,
        "per_case": outcomes,
        "interpretation": "Natural-language profile selection on a small held-out phrase set; not a measure of semantic understanding in general.",
    }


def _evaluate_unlabelled_external_projects(repo_root: Path) -> dict[str, Any]:
    from mythic_defense.ast_scanner import scan_python_tree

    candidates = {
        "OpenMythos": repo_root / "OpenMythos",
        "PentestGPT": repo_root / "PentestGPT",
        "ARTEX": repo_root / "integrations" / "ARTEX",
    }
    results = []
    for name, path in candidates.items():
        if not path.is_dir():
            results.append({"project": name, "available": False, "scoring": "unlabelled_not_scored"})
            continue
        started = time.perf_counter()
        try:
            report = scan_python_tree(path, max_files=128, max_total_bytes=8 * 1024 * 1024)
            duration_ms = (time.perf_counter() - started) * 1000
            by_rule: dict[str, int] = {}
            for finding in report.get("findings", []):
                rule = finding.get("rule_id")
                if isinstance(rule, str):
                    by_rule[rule] = by_rule.get(rule, 0) + 1
            results.append({
                "project": name,
                "available": True,
                "scoring": "unlabelled_not_scored",
                "duration_ms": round(duration_ms, 3),
                "status": report["status"],
                "source_files_provided": report["source_files_provided"],
                "scanned_files": report["scanned_files"],
                "parse_errors": report["parse_errors"],
                "finding_count": report["finding_count"],
                "findings_by_rule": by_rule,
                "coverage_limits": {
                    key: report.get(key, 0)
                    for key in (
                        "oversized_files_skipped",
                        "ast_node_limit_files",
                        "omitted_files_by_file_limit",
                        "files_skipped_by_total_byte_limit",
                        "omitted_directories_by_depth_limit",
                        "omitted_directories_at_directory_limit",
                    )
                },
            })
        except (OSError, ValueError, RuntimeError) as exc:
            results.append({
                "project": name,
                "available": True,
                "scoring": "unlabelled_not_scored",
                "error": type(exc).__name__,
            })
    return {
        "projects": results,
        "interpretation": "These are exploratory scans of pinned third-party repositories. Without independently curated labels, findings and non-findings are not precision/recall evidence.",
    }


def run_solver_generalization_benchmark(
    *, repo_root: Path | None = None, include_external_projects: bool = True
) -> dict[str, Any]:
    """Run the frozen synthetic holdout and optional unlabelled project scans."""
    from mythic_defense.ast_scanner import SCANNER_VERSION

    root = Path(repo_root).resolve() if repo_root else Path(__file__).resolve().parents[1]
    python_cases = _python_holdout_cases()
    encoding_cases, plaintext = _encoding_holdout_cases()
    artifact_cases = _artifact_holdout_cases()
    manifest = {
        "benchmark_id": BENCHMARK_ID,
        "version": BENCHMARK_VERSION,
        "python_cases": [
            {"case_id": item["case_id"], "path": item["path"], "sha256": _sha(item["source"]), "expected": item["expected"], "class": item["class"]}
            for item in python_cases
        ],
        "encoding_cases": [
            {"case_id": item["case_id"], "sha256": _sha(item["source"]), "expected": item["expected"], "family": item["family"]}
            for item in encoding_cases
        ],
        "artifact_cases": [
            {"case_id": item["case_id"], "filename": item["filename"], "sha256": _sha(item["source"]), "expected": item["expected"]}
            for item in artifact_cases
        ],
        "guided_project_plaintext_sha256": _sha(plaintext),
    }

    with tempfile.TemporaryDirectory(prefix="mythic-solver-benchmark-") as temporary:
        workspace = Path(temporary)
        started = time.perf_counter()
        python_ast = _evaluate_python_ast()
        python_ast["dataset_sha256"] = _canonical_sha(manifest["python_cases"])
        text_encoding = _evaluate_text_encoding()
        text_encoding["dataset_sha256"] = _canonical_sha(manifest["encoding_cases"])
        artifact_triage = _evaluate_ctf_artifact_triage(workspace)
        artifact_triage["dataset_sha256"] = _canonical_sha(manifest["artifact_cases"])
        guided_python = _evaluate_guided_python_workflow(workspace)
        goal_routing = _evaluate_goal_routing(workspace)
        elapsed_ms = (time.perf_counter() - started) * 1000

    external = (
        _evaluate_unlabelled_external_projects(root)
        if include_external_projects
        else {"projects": [], "interpretation": "External project scans were disabled for this run."}
    )
    git_state = _git_state(root)
    return {
        "schema_version": 1,
        "benchmark_id": BENCHMARK_ID,
        "benchmark_version": BENCHMARK_VERSION,
        "completed": True,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "os": platform.platform(),
            "python": sys.version.split()[0],
            "python_scanner_version": SCANNER_VERSION,
            **git_state,
        },
        "dataset": {
            "source": "frozen synthetic held-out corpus generated by mythic_brain.solver_generalization",
            "sha256": _canonical_sha(manifest),
            "python_ast_cases": len(python_cases),
            "text_encoding_cases": len(encoding_cases),
            "ctf_artifact_cases": len(artifact_cases),
            "ground_truth": "Known by construction for generated cases; this is not an independent blind external challenge corpus.",
        },
        "scored_results": {
            "python_ast": python_ast,
            "text_encoding": text_encoding,
            "ctf_artifact_triage": artifact_triage,
            "guided_python_project": guided_python,
            "goal_routing_phrase_holdout": goal_routing,
        },
        "unlabelled_out_of_distribution_projects": external,
        "duration_ms": round(elapsed_ms, 3),
        "scope_and_limitations": [
            "The Python AST benchmark scores four bounded syntax-pattern rules, including static unshadowed import aliases. Dynamic rebinding, interprocedural data flow and runtime reachability remain outside the implementation.",
            "The CTF artifact benchmark measures format metadata recognition and archive triage, not solving arbitrary challenges, reversing arbitrary binaries or producing flags.",
            "The text-encoding benchmark measures bounded transform-hypothesis recall and negative controls; candidates are not challenge results.",
            "External submodule scans are unlabelled observations. No precision, recall or vulnerability-verdict claim is derived from them.",
            "Synthetic held-out fixtures measure deterministic generalization within defined families, not general-purpose problem-solving on arbitrary real-world tasks.",
        ],
    }


def _git_commit(root: Path) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = completed.stdout.strip()
    return value if len(value) == 40 else None


def _git_state(root: Path) -> dict[str, Any]:
    state: dict[str, Any] = {
        "git_commit": _git_commit(root),
        "first_party_worktree_dirty": None,
        "submodule_worktree_dirty": None,
        "submodule_revisions": {},
    }
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return state

    submodule_prefixes = ("OpenMythos", "PentestGPT", "integrations/ARTEX")
    first_party_dirty = False
    submodule_dirty = False
    for line in completed.stdout.splitlines():
        relative_path = line[3:].strip()
        if relative_path.startswith(submodule_prefixes):
            submodule_dirty = True
        elif relative_path:
            first_party_dirty = True
    state["first_party_worktree_dirty"] = first_party_dirty
    state["submodule_worktree_dirty"] = submodule_dirty

    revisions: dict[str, str | None] = {}
    for name, relative_path in (
        ("OpenMythos", "OpenMythos"),
        ("PentestGPT", "PentestGPT"),
        ("ARTEX", "integrations/ARTEX"),
    ):
        submodule_root = root / relative_path
        if not submodule_root.is_dir():
            revisions[name] = None
            continue
        try:
            revision = subprocess.run(
                ["git", "-C", str(submodule_root), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            revision = None
        revisions[name] = revision if revision and len(revision) == 40 else None
    state["submodule_revisions"] = revisions
    return state


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run MYTHIC's frozen synthetic solver-generalization benchmark."
    )
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, help="Optional JSON result path.")
    parser.add_argument(
        "--skip-external-projects",
        action="store_true",
        help="Skip unlabelled scans of checked-out OpenMythos, PentestGPT and ARTEX sources.",
    )
    args = parser.parse_args(argv)
    report = run_solver_generalization_benchmark(
        repo_root=args.repo_root,
        include_external_projects=not args.skip_external_projects,
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        destination = args.output.expanduser().resolve(strict=False)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(rendered, encoding="utf-8", newline="\n")
        print(f"Benchmark JSON written to {destination}")
    else:
        print(rendered, end="")
    return 0
