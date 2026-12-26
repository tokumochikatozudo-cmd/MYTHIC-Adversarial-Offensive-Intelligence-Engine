from __future__ import annotations

from pathlib import Path

import pytest

from mythic_defense.ast_scanner import scan_python_sources, scan_python_tree


def test_source_scanner_is_deterministic_and_never_persists_source_literals() -> None:
    sources = [
        (
            "src/app.py",
            b"import pickle\ndef load(data):\n    return pickle.loads(data)\n",
        ),
        ("src/other.py", b"def safe(value):\n    return value.strip()\n"),
    ]

    first = scan_python_sources(sources)
    second = scan_python_sources(list(reversed(sources)))

    assert first == second
    assert first["status"] == "completed"
    assert first["scanned_files"] == 2
    assert first["finding_count"] == 1
    assert first["findings"][0]["evidence"]["source_id"] == "PY-UNSAFE-PICKLE"
    assert first["rule_ids"] == [
        "PY-DYNAMIC-EVAL",
        "PY-SUBPROCESS-SHELL-TRUE",
        "PY-TLS-VERIFY-FALSE",
        "PY-UNSAFE-PICKLE",
    ]
    assert "pickle.loads(data)" not in str(first)
    assert "imports_performed" in first["policy"]
    assert first["policy"]["source_execution"] is False
    assert first["policy"]["imports_performed"] is False


def test_source_scanner_honors_pep263_encoding_cookie() -> None:
    source = (
        b"# -*- coding: latin-1 -*-\n"
        b"caf\xe9 = 'cr\xe8me'\n"
        b"def evaluate(value):\n"
        b"    return eval(value)\n"
    )

    result = scan_python_sources([("src/cafe.py", source)])

    assert result["status"] == "completed"
    assert result["scanned_files"] == 1
    assert result["parse_errors"] == 0
    assert result["finding_count"] == 1
    assert result["findings"][0]["evidence"]["source_id"] == "PY-DYNAMIC-EVAL"
    assert result["findings"][0]["evidence"]["path"] == "src/cafe.py"


def test_source_scanner_honors_utf8_bom() -> None:
    source = b"\xef\xbb\xbfdef evaluate(value):\n    return eval(value)\n"

    result = scan_python_sources([("src/bom.py", source)])

    assert result["status"] == "completed"
    assert result["scanned_files"] == 1
    assert result["parse_errors"] == 0
    assert result["finding_count"] == 1


def test_source_scanner_rejects_invalid_declared_encoding_without_replacement() -> None:
    source = b"# coding: utf-8\nname = 'invalid: \xff'\n"

    result = scan_python_sources([("src/invalid.py", source)])

    assert result["status"] == "completed_with_limits"
    assert result["scanned_files"] == 0
    assert result["parse_errors"] == 1
    assert result["finding_count"] == 0


def test_source_scanner_resolves_unshadowed_imported_aliases() -> None:
    source = (
        b"import builtins as core\n"
        b"from builtins import exec as execute\n"
        b"import subprocess as proc\n"
        b"from subprocess import Popen as launch\n"
        b"import requests as http\n"
        b"from requests import get as fetch\n"
        b"import pickle as serializer\n"
        b"from pickle import load as restore\n"
        b"def analyze(expression, command, endpoint, handle):\n"
        b"    core.eval(expression)\n"
        b"    execute(expression)\n"
        b"    proc.run(command, shell=True)\n"
        b"    launch(command, shell=True)\n"
        b"    http.post(endpoint, verify=False)\n"
        b"    fetch(endpoint, verify=False)\n"
        b"    serializer.loads(handle)\n"
        b"    restore(handle)\n"
    )

    result = scan_python_sources([("src/aliased.py", source)])

    rule_counts: dict[str, int] = {}
    for finding in result["findings"]:
        rule_id = finding["evidence"]["source_id"]
        rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1

    assert result["status"] == "completed"
    assert result["scanned_files"] == 1
    assert rule_counts == {
        "PY-DYNAMIC-EVAL": 2,
        "PY-SUBPROCESS-SHELL-TRUE": 2,
        "PY-TLS-VERIFY-FALSE": 2,
        "PY-UNSAFE-PICKLE": 2,
    }


def test_source_scanner_abstains_when_an_import_alias_is_shadowed() -> None:
    sources = [
        (
            "src/parameter_shadow.py",
            (
                b"from builtins import eval as evaluate\n"
                b"def parse_expression(evaluate, expression):\n"
                b"    return evaluate(expression)\n"
            ),
        ),
        (
            "src/assignment_shadow.py",
            (
                b"import subprocess as proc\n"
                b"proc = get_safe_wrapper()\n"
                b"def run(command):\n"
                b"    return proc.run(command, shell=True)\n"
            ),
        ),
    ]

    result = scan_python_sources(sources)

    assert result["scanned_files"] == 2
    assert result["finding_count"] == 0


def test_source_scanner_reports_file_total_byte_and_file_size_limits() -> None:
    sources = [
        ("a.py", b"x = 1\n"),
        ("b.py", b"y = 2\n"),
        ("c.py", b"z = 3\n"),
    ]

    by_count = scan_python_sources(sources, max_files=2)
    assert by_count["status"] == "completed_with_limits"
    assert by_count["source_files_provided"] == 3
    assert by_count["scanned_files"] == 2
    assert by_count["omitted_files_by_file_limit"] == 1

    by_total = scan_python_sources(sources, max_total_bytes=7)
    assert by_total["status"] == "completed_with_limits"
    assert by_total["bytes_parsed"] <= 7
    assert by_total["files_skipped_by_total_byte_limit"] >= 1

    by_file_size = scan_python_sources(
        [("large.py", b"x = 'large'\n"), ("small.py", b"x=1\n")],
        max_file_bytes=5,
    )
    assert by_file_size["oversized_files_skipped"] == 1
    assert by_file_size["scanned_files"] == 1


def test_source_scanner_caps_findings_and_marks_truncation() -> None:
    source = b"\n".join([b"eval('x')" for _ in range(5)])
    result = scan_python_sources(
        [("app.py", source)],
        max_findings=2,
    )

    assert result["finding_count"] == 2
    assert result["findings_truncated"] is True
    assert result["status"] == "completed_with_limits"


def test_source_scanner_reports_parse_errors_as_incomplete_coverage() -> None:
    result = scan_python_sources(
        [("broken.py", b"def broken(:\n    pass\n"), ("good.py", b"x = 1\n")]
    )
    assert result["parse_errors"] == 1
    assert result["scanned_files"] == 1
    assert result["status"] == "completed_with_limits"


@pytest.mark.parametrize(
    "path",
    ["/absolute/app.py", "../outside.py", "src/../../outside.py", "C:/project/app.py", ""],
)
def test_source_scanner_rejects_unsafe_evidence_paths(path: str) -> None:
    with pytest.raises(ValueError, match="safe relative"):
        scan_python_sources([(path, b"x = 1\n")])


def test_source_scanner_rejects_duplicate_paths_case_insensitively() -> None:
    with pytest.raises(ValueError, match="unique"):
        scan_python_sources(
            [("src/App.py", b"x = 1\n"), ("src/app.py", b"y = 2\n")]
        )


def test_tree_scanner_respects_file_count_and_skips_build_directories(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("eval('a')\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("eval('b')\n", encoding="utf-8")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "ignored.py").write_text("eval('ignored')\n", encoding="utf-8")

    result = scan_python_tree(tmp_path, max_files=1)

    assert result["status"] == "completed_with_limits"
    assert result["scanned_files"] == 1
    assert result["source_files_provided"] == 2
    assert result["omitted_files_by_file_limit"] == 1
    assert result["finding_count"] == 1


def test_tree_scanner_rejects_unc_network_and_symlink_roots(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="UNC"):
        scan_python_tree(Path("\\\\server\\share\\project"))

    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation is not enabled for this account")
    with pytest.raises(ValueError, match="symlink or junction"):
        scan_python_tree(link)
