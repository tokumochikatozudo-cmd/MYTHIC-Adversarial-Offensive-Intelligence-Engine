from __future__ import annotations

import hashlib
import json
import os
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from mythic_brain.intake import (
    IntakeError,
    create_intake,
    load_intake,
    read_instructions_file,
)


def _domains(record: dict) -> set[str]:
    return {item["domain"] for item in record["domain_assessment"]["domains"]}


def test_intake_accepts_multiple_inputs_and_classifies_multiple_domains(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "source"
    (source_root / "crypto_blessed").mkdir(parents=True)
    source_file = source_root / "crypto_blessed" / "server.py"
    source_file.write_text(
        "# RSA cryptography challenge\n"
        "def verify_signature(message, signature, public_key):\n"
        "    return public_key.verify(signature, message)\n",
        encoding="utf-8",
    )
    (source_root / "requirements.txt").write_text(
        "cryptography>=42\n", encoding="utf-8"
    )

    archive = tmp_path / "evidence.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as handle:
        handle.writestr("captures/session.pcap", b"PCAP\x00offline sample")
        handle.writestr(
            "notes/README.md", "Packet capture for digital forensics timeline review."
        )

    store = tmp_path / "separate-store"
    record = create_intake(
        [source_root, archive],
        instructions="Review this cryptography challenge and its packet capture. Static review only; do not execute code.",
        store_root=store,
    )

    assert record["status"] == "ready_for_planning_review"
    assert record["inventory"]["preserved_artifact_count"] == 3
    assert record["inventory"]["archive_member_count"] == 2
    assert {"cryptography", "programming", "digital_forensics"} <= _domains(record)
    assert record["policy"]["code_execution"] is False
    assert record["policy"]["network_access"] is False
    assert record["policy"]["intake_does_not_authorize_planning_or_execution"] is True

    preserved = next(
        item
        for item in record["artifacts"]
        if item["relative_path"] == "crypto_blessed/server.py"
    )
    blob = store / preserved["blob"]
    assert blob.read_bytes() == source_file.read_bytes()
    assert hashlib.sha256(blob.read_bytes()).hexdigest() == preserved["sha256"]
    archive_record = next(
        item for item in record["artifacts"] if item["relative_path"] == "evidence.zip"
    )
    member = next(
        item
        for item in archive_record["archive"]["members"]
        if item["name"] == "captures/session.pcap"
    )
    assert member["status"] == "preserved"
    assert (store / member["blob"]).is_file()
    assert not (tmp_path / "captures").exists()


def test_intake_records_unsafe_archive_paths_without_extracting_them(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("../outside.txt", "must not escape")
        handle.writestr("safe/source.py", "def calculate():\n    return 1\n")
    store = tmp_path / "store"

    record = create_intake([archive], store_root=store)

    archive_record = record["artifacts"][0]["archive"]
    unsafe = next(
        item for item in archive_record["members"] if item["name"] == "../outside.txt"
    )
    assert unsafe["status"] == "blocked"
    assert "archive_contains_unsafe_path" in record["issues"]
    assert not (tmp_path.parent / "outside.txt").exists()
    assert archive_record["complete"] is False


def test_intake_preserves_tar_members_without_extracting(tmp_path: Path) -> None:
    source = tmp_path / "analysis.py"
    source.write_text("# reverse engineering\nprint('static')\n", encoding="utf-8")
    archive = tmp_path / "bundle.tar.gz"
    with tarfile.open(archive, "w:gz") as handle:
        handle.add(source, arcname="src/analysis.py")
    store = tmp_path / "store"

    record = create_intake([archive], store_root=store)

    member = record["artifacts"][0]["archive"]["members"][0]
    assert member["status"] == "preserved"
    assert (store / member["blob"]).read_text(encoding="utf-8") == source.read_text(
        encoding="utf-8"
    )
    assert "reverse_engineering" in _domains(record)


def test_missing_and_malformed_inputs_are_explicit_and_context_is_incomplete(
    tmp_path: Path,
) -> None:
    source = tmp_path / "main.py"
    source.write_text("def main():\n    return 0\n", encoding="utf-8")
    malformed = tmp_path / "broken.zip"
    malformed.write_bytes(b"not a zip archive")
    missing = tmp_path / "expected" / "server.py"

    record = create_intake(
        [source, malformed, missing],
        instructions=(
            "Use offline inputs only; network access is required. "
            "The missing file expected/server.py is a required dependency."
        ),
        store_root=tmp_path / "store",
    )

    assert record["status"] == "incomplete"
    assert "input_missing_or_unreadable" in record["issues"]
    assert "malformed_or_unreadable_archive" in record["issues"]
    assert "referenced_input_missing" in record["issues"]
    assert "contradictory_instructions" in record["issues"]
    assert "offline_vs_network_access" in record["instruction_conflicts"]
    assert "expected/server.py" in record["inventory"]["missing_referenced_files"]


def test_source_without_dependency_manifest_is_flagged(tmp_path: Path) -> None:
    source = tmp_path / "standalone.py"
    source.write_text("import requests\n", encoding="utf-8")
    record = create_intake([source], store_root=tmp_path / "store")
    assert "dependency_manifest_not_detected" in record["issues"]
    assert record["status"] == "incomplete"


def test_absolute_local_path_in_instructions_is_not_misread_as_missing_reference(
    tmp_path: Path,
) -> None:
    source = tmp_path / "challenge.py"
    source.write_text(
        "# reverse engineering sample\ndef calculate(value):\n    return value + 1\n",
        encoding="utf-8",
    )
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("", encoding="utf-8")

    record = create_intake(
        [source, manifest],
        instructions=f'Review the source file "{source}" and its requirements.',
        store_root=tmp_path / "store",
    )

    assert record["status"] == "ready_for_planning_review"
    assert "referenced_input_missing" not in record["issues"]
    assert record["inventory"]["missing_referenced_files"] == []


def test_windows_absolute_path_in_instructions_matches_preserved_input(
    tmp_path: Path,
) -> None:
    source = tmp_path / "challenge.py"
    source.write_text("def calculate(value):\n    return value + 1\n", encoding="utf-8")
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("", encoding="utf-8")

    record = create_intake(
        [source, manifest],
        instructions=r'Review the source file "C:\Research\Project\challenge.py".',
        store_root=tmp_path / "store",
    )

    assert record["status"] == "ready_for_planning_review"
    assert "referenced_input_missing" not in record["issues"]
    assert record["inventory"]["missing_referenced_files"] == []


def test_dot_relative_nested_path_is_normalized_without_losing_path_segments(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    source = project / "src" / "challenge.py"
    source.parent.mkdir(parents=True)
    source.write_text("def calculate(value):\n    return value + 1\n", encoding="utf-8")
    (project / "requirements.txt").write_text("", encoding="utf-8")

    record = create_intake(
        [project],
        instructions="Review ./src/challenge.py and requirements.txt.",
        store_root=tmp_path / "store",
    )

    assert record["status"] == "ready_for_planning_review"
    assert "referenced_input_missing" not in record["issues"]
    assert record["inventory"]["missing_referenced_files"] == []


def test_intake_does_not_execute_supplied_code_and_preserves_original(
    tmp_path: Path,
) -> None:
    sentinel = tmp_path / "should-not-exist.txt"
    source = tmp_path / "untrusted.py"
    source.write_text(
        f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('executed')\n",
        encoding="utf-8",
    )
    original = source.read_bytes()

    record = create_intake([source], store_root=tmp_path / "store")

    assert not sentinel.exists()
    assert source.read_bytes() == original
    blob = tmp_path / "store" / record["artifacts"][0]["blob"]
    assert blob.read_bytes() == original


def test_intake_record_is_resumable_and_integrity_checked(tmp_path: Path) -> None:
    source = tmp_path / "input.txt"
    source.write_text("A small static-analysis task.", encoding="utf-8")
    store = tmp_path / "store"
    record = create_intake(
        [source], store_root=store, instructions="Summarize the supplied input."
    )

    loaded = load_intake(record["intake_id"], store_root=store)
    assert loaded["intake_id"] == record["intake_id"]
    assert loaded["integrity_sha256"] == record["integrity_sha256"]

    record_path = Path(loaded["record_path"])
    tampered = json.loads(record_path.read_text(encoding="utf-8"))
    tampered["status"] = "approved_for_execution"
    record_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(IntakeError, match="integrity"):
        load_intake(record["intake_id"], store_root=store)


def test_resuming_intake_rehashes_preserved_blobs(tmp_path: Path) -> None:
    source = tmp_path / "input.txt"
    source.write_text("original artifact", encoding="utf-8")
    store = tmp_path / "store"
    record = create_intake([source], store_root=store)
    blob = store / record["artifacts"][0]["blob"]
    blob.write_text("tampered artifact", encoding="utf-8")

    with pytest.raises(IntakeError, match="SHA-256"):
        load_intake(record["intake_id"], store_root=store)


def test_intake_refuses_store_inside_or_above_input_tree_before_writing(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "input.txt").write_text("data", encoding="utf-8")
    nested_store = source_root / "MYTHIC-store"

    with pytest.raises(IntakeError, match="outside"):
        create_intake([source_root], store_root=nested_store)
    assert not nested_store.exists()


def test_unsupported_archive_format_is_not_silently_accepted(tmp_path: Path) -> None:
    archive = tmp_path / "opaque.7z"
    archive.write_bytes(b"7z-placeholder")
    record = create_intake([archive], store_root=tmp_path / "store")
    assert "archive_format_not_supported_without_optional_reader" in record["issues"]
    assert record["status"] == "incomplete"


def test_sensitive_files_are_excluded_and_explicitly_reported(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "main.py").write_text("print('safe metadata')", encoding="utf-8")
    (source_root / ".env").write_text(
        "API_TOKEN=must-not-be-preserved", encoding="utf-8"
    )
    (source_root / "id_rsa").write_text("private key material", encoding="utf-8")
    (source_root / "secrets").mkdir()
    (source_root / "secrets" / "notes.txt").write_text(
        "private notes", encoding="utf-8"
    )

    record = create_intake([source_root], store_root=tmp_path / "store")

    assert len(record["artifacts"]) == 1
    assert record["artifacts"][0]["relative_path"] == "main.py"
    assert "sensitive_artifact_excluded" in record["issues"]
    assert {item["path"] for item in record["skipped_entries"]} == {
        ".env",
        "id_rsa",
        "secrets",
    }
    serialized = json.dumps(record)
    assert "must-not-be-preserved" not in serialized
    assert "private key material" not in serialized
    assert "private notes" not in serialized


def test_magic_bytes_classify_renamed_pcap_and_elf_inputs(tmp_path: Path) -> None:
    capture = tmp_path / "capture.dat"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    binary = tmp_path / "program.dat"
    binary.write_bytes(b"\x7fELF" + b"\x00" * 32)

    record = create_intake([capture, binary], store_root=tmp_path / "store")

    assert "digital_forensics" in _domains(record)
    assert "reverse_engineering" in _domains(record)
    formats = {item["metadata"]["detected_format"] for item in record["artifacts"]}
    assert {"pcap_little_endian", "elf"} <= formats


def test_dependency_assessment_flags_undeclared_python_imports(tmp_path: Path) -> None:
    source = tmp_path / "main.py"
    source.write_text("import requests\nimport os\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("urllib3>=2\n", encoding="utf-8")

    record = create_intake(
        [source, tmp_path / "requirements.txt"], store_root=tmp_path / "store"
    )

    assert record["dependency_assessment"]["python_imports"] == ["os", "requests"]
    assert record["dependency_assessment"]["unresolved_import_candidates"] == [
        "requests"
    ]
    assert "python_import_dependencies_not_declared" in record["issues"]


def test_dependency_assessment_honors_python_source_encoding_cookie(
    tmp_path: Path,
) -> None:
    source = tmp_path / "main.py"
    source.write_bytes(
        b"# -*- coding: latin-1 -*-\n"
        b"caf\xe9 = 'cr\xe8me'\n"
        b"import requests\n"
    )
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("requests>=2.32\n", encoding="utf-8")

    record = create_intake([source, requirements], store_root=tmp_path / "store")

    assert record["dependency_assessment"]["python_imports"] == ["requests"]
    assert record["dependency_assessment"]["static_parse_errors"] == []
    assert "python_source_static_parse_incomplete" not in record["issues"]
    assert "python_import_dependencies_not_declared" not in record["issues"]


def test_variant_requirements_manifest_declares_python_dependencies(
    tmp_path: Path,
) -> None:
    source = tmp_path / "main.py"
    source.write_text("import requests\n", encoding="utf-8")
    requirements = tmp_path / "requirements-mythic-dev.txt"
    requirements.write_text("requests>=2.32\n", encoding="utf-8")

    record = create_intake([source, requirements], store_root=tmp_path / "store")

    assert "dependency_manifest_not_detected" not in record["issues"]
    assert record["dependency_assessment"]["unresolved_import_candidates"] == []


def test_setup_py_dependencies_are_read_without_executing_setup(
    tmp_path: Path,
) -> None:
    source = tmp_path / "main.py"
    source.write_text("import requests\n", encoding="utf-8")
    setup = tmp_path / "setup.py"
    setup.write_text(
        "setup(name='sample', install_requires=['requests>=2'])\n",
        encoding="utf-8",
    )

    record = create_intake([source, setup], store_root=tmp_path / "store")

    assert record["dependency_assessment"]["unresolved_import_candidates"] == []
    assert "python_import_dependencies_not_declared" not in record["issues"]


def test_javascript_manifest_is_not_mistaken_for_a_python_manifest(
    tmp_path: Path,
) -> None:
    source = tmp_path / "index.js"
    source.write_text("import express from 'express';\n", encoding="utf-8")
    manifest = tmp_path / "package.json"
    manifest.write_text(
        json.dumps({"dependencies": {"express": "^4.0.0"}}),
        encoding="utf-8",
    )

    record = create_intake([source, manifest], store_root=tmp_path / "store")

    assert "dependency_manifest_not_detected" not in record["issues"]
    assert record["dependency_assessment"]["missing_manifest_categories"] == []


def test_manifest_metadata_detects_malformed_manifest_and_missing_include(
    tmp_path: Path,
) -> None:
    source = tmp_path / "app.py"
    source.write_text("print('static')\n", encoding="utf-8")
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "-r requirements-local.txt\nrequests>=2\n", encoding="utf-8"
    )
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text("[project\nname = 'broken'\n", encoding="utf-8")

    record = create_intake(
        [source, requirements, pyproject], store_root=tmp_path / "store"
    )

    assert "dependency_manifest_malformed" in record["issues"]
    assert "referenced_dependency_manifest_missing" in record["issues"]


def test_full_path_reference_does_not_match_an_unrelated_same_basename(
    tmp_path: Path,
) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "config.json").write_text("{}", encoding="utf-8")

    record = create_intake(
        [tmp_path / "a"],
        instructions="The required file is b/config.json.",
        store_root=tmp_path / "store",
    )

    assert "b/config.json" in record["inventory"]["missing_referenced_files"]


def test_duplicate_artifacts_share_content_addressed_blob(tmp_path: Path) -> None:
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text("identical", encoding="utf-8")
    second.write_text("identical", encoding="utf-8")

    record = create_intake([first, second], store_root=tmp_path / "store")

    assert record["artifacts"][0]["sha256"] == record["artifacts"][1]["sha256"]
    assert record["artifacts"][0]["blob"] == record["artifacts"][1]["blob"]
    assert "duplicate_of" in record["artifacts"][1]


def test_instructions_file_is_redacted_and_not_preserved_as_raw_artifact(
    tmp_path: Path,
) -> None:
    instructions_file = tmp_path / "task.md"
    instructions_file.write_bytes(
        b"\xef\xbb\xbfReview the local source. API_KEY=example-secret-value"
    )
    instructions = read_instructions_file(instructions_file)
    assert not instructions.startswith("\ufeff")
    source = tmp_path / "main.py"
    source.write_text("print('hello')", encoding="utf-8")

    record = create_intake(
        [source],
        instructions=instructions,
        instructions_source=instructions_file,
        store_root=tmp_path / "store",
    )

    assert record["instructions_source"] == str(instructions_file)
    assert record["instructions_source_bytes_preserved"] is False
    assert "example-secret-value" not in record["instructions"]
    assert len(record["artifacts"]) == 1


def test_instructions_file_rejects_sensitive_file_names(tmp_path: Path) -> None:
    secret_file = tmp_path / ".env"
    secret_file.write_text("API_KEY=do-not-read", encoding="utf-8")
    with pytest.raises(IntakeError, match="non-sensitive"):
        read_instructions_file(secret_file)


def test_zip_bomb_and_symlink_members_are_blocked(tmp_path: Path) -> None:
    archive = tmp_path / "hostile.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as handle:
        handle.writestr("large.txt", b"0" * (256 * 1024))
        link = zipfile.ZipInfo("linked-file")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        handle.writestr(link, "target.txt")

    record = create_intake([archive], store_root=tmp_path / "store")
    members = record["artifacts"][0]["archive"]["members"]

    assert (
        next(item for item in members if item["name"] == "large.txt")["status"]
        == "blocked"
    )
    assert (
        next(item for item in members if item["name"] == "linked-file")["status"]
        == "blocked"
    )
    assert "archive_member_resource_limit_exceeded" in record["issues"]
    assert "archive_contains_link_or_special_file" in record["issues"]


def test_zip_preserves_bounded_firmware_image_above_ordinary_file_limit(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "firmware.zip"
    # A four-symbol high-entropy payload compresses moderately (not like a
    # zip bomb) while producing a member larger than MAX_FILE_BYTES.
    firmware = bytes(value & 0x03 for value in os.urandom(34 * 1024 * 1024))
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as handle:
        handle.writestr("firmware/rootfs.ext2", firmware)

    record = create_intake([archive], store_root=tmp_path / "store")
    member = next(
        item
        for item in record["artifacts"][0]["archive"]["members"]
        if item["name"] == "firmware/rootfs.ext2"
    )

    assert member["status"] == "preserved"
    assert member["declared_size"] == len(firmware)
    assert member["sha256"] == hashlib.sha256(firmware).hexdigest()
    assert "archive_member_resource_limit_exceeded" not in record["issues"]


def test_empty_and_nested_archives_are_reported_as_incomplete(tmp_path: Path) -> None:
    empty_archive = tmp_path / "empty.zip"
    with zipfile.ZipFile(empty_archive, "w"):
        pass
    nested_archive = tmp_path / "nested.zip"
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as handle:
        handle.writestr("note.txt", "nested content")
    with zipfile.ZipFile(nested_archive, "w") as handle:
        handle.write(inner, arcname="inner.zip")

    record = create_intake(
        [empty_archive, nested_archive], store_root=tmp_path / "store"
    )

    assert "archive_contains_no_preservable_members" in record["issues"]
    assert "nested_archive_not_recursively_expanded" in record["issues"]
    nested_record = next(
        item for item in record["artifacts"] if item["relative_path"] == "nested.zip"
    )
    assert nested_record["archive"]["complete"] is False


def test_archive_member_limit_is_enforced_and_reported(tmp_path: Path) -> None:
    archive = tmp_path / "many-members.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        for index in range(513):
            handle.writestr(f"item-{index:04d}.txt", "")

    record = create_intake([archive], store_root=tmp_path / "store")

    assert record["inventory"]["archive_member_count"] == 512
    assert "archive_member_limit_exceeded" in record["issues"]
    assert record["artifacts"][0]["archive"]["complete"] is False


def test_python_syntax_errors_are_reported_without_execution(tmp_path: Path) -> None:
    source = tmp_path / "broken.py"
    source.write_text("def incomplete(:\n    pass\n", encoding="utf-8")

    record = create_intake([source], store_root=tmp_path / "store")

    assert "python_source_static_parse_incomplete" in record["issues"]
    assert (
        record["dependency_assessment"]["static_parse_errors"][0]["reason"]
        == "python_source_parse_error"
    )


@pytest.mark.skipif(
    not hasattr(os, "mkfifo"), reason="FIFO creation is unavailable on this platform"
)
def test_directory_intake_skips_non_regular_filesystem_entries(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "main.py").write_text("print('safe')", encoding="utf-8")
    os.mkfifo(source_root / "named-pipe")

    record = create_intake([source_root], store_root=tmp_path / "store")

    skipped = next(
        item for item in record["artifacts"] if item["relative_path"] == "named-pipe"
    )
    assert skipped["status"] == "skipped"
    assert skipped["reason"] == "non_regular_filesystem_entry"
    assert "non_regular_input_entry_excluded" in record["issues"]
