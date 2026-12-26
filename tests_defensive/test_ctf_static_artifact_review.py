from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from mythic_brain.ctf_static_artifacts import (
    StaticArtifactError,
    _extract_strings,
    _format_name,
    _analyze_one,
    _parse_elf,
    _parse_pe,
    _parse_pcap,
    _parse_zip,
    _redact_text,
    analyze_ctf_artifacts,
)
from mythic_brain.agent_task_router import (
    route_complete_ctf_static_request,
)


def _minimal_elf64() -> bytes:
    ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        3,
        62,
        1,
        0x400000,
        0,
        0,
        0,
        64,
        56,
        0,
        64,
        0,
        0,
    )
    return header


def _prepare_intake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: bytes):
    from mythic_brain import intake as intake_module
    from mythic_brain import planning as planning_module
    import mythic_brain.ctf_static_artifacts as static_module
    import mythic_brain.ctf_static_artifact_workflow as workflow_module

    private_root = tmp_path / "private"
    intake_store = private_root / "intake"
    plan_store = private_root / "plans"
    source = tmp_path / "challenge.elf"
    source.write_bytes(raw)

    intake = intake_module.create_intake(
        [source],
        instructions="Offline CTF static artifact-review test fixture.",
        store_root=intake_store,
    )
    plan = planning_module.create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )

    monkeypatch.setattr(
        static_module,
        "load_intake",
        lambda intake_id: intake_module.load_intake(
            intake_id, store_root=intake_store
        ),
    )
    monkeypatch.setattr(
        static_module,
        "load_plan",
        lambda plan_id: planning_module.load_plan(
            plan_id,
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        ),
    )
    monkeypatch.setattr(static_module, "private_data_root", lambda: private_root)

    monkeypatch.setattr(
        workflow_module,
        "load_intake",
        lambda intake_id: intake_module.load_intake(
            intake_id, store_root=intake_store
        ),
    )
    monkeypatch.setattr(
        workflow_module,
        "load_plan",
        lambda plan_id: planning_module.load_plan(
            plan_id,
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        ),
    )
    monkeypatch.setattr(workflow_module, "private_data_root", lambda: private_root)
    return intake, plan, private_root


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b"\x7fELF" + bytes(60), "elf"),
        (b"MZ" + bytes(62), "pe_or_dos_executable"),
        (b"%PDF-1.7\n", "pdf"),
        (b"PK\x03\x04" + bytes(20), "zip"),
        (b"\x1f\x8b" + bytes(10), "gzip"),
        (b"SQLite format 3\x00", "sqlite_database"),
        (b"\x89PNG\r\n\x1a\n" + bytes(24), "png"),
        (b"\xff\xd8\xff" + bytes(20), "jpeg"),
        (b"\xd4\xc3\xb2\xa1" + bytes(20), "pcap"),
        (b"\x0a\x0d\x0d\x0a" + bytes(24), "pcapng"),
        (b"ordinary UTF-8 challenge hint", "text"),
        (b"\x00\xff\x00\xff", "binary_unknown"),
    ],
)
def test_bounded_format_recognition(raw: bytes, expected: str) -> None:
    assert _format_name(raw, ".unknown") == expected


def test_elf_metadata_parser_recognizes_architecture_without_execution() -> None:
    metadata = _parse_elf(_minimal_elf64())
    assert metadata["class_bits"] == 64
    assert metadata["endianness"] == "little"
    assert metadata["machine"] == "x86-64"
    assert metadata["type"] == "shared_object"
    assert metadata["section_table_status"] == "not_present_or_extended"


def test_pe_parser_checks_dos_pointer_and_pe_signature() -> None:
    raw = bytearray(64 + 24)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 0x3C, 64)
    raw[64:68] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", raw, 68, 0x8664, 5, 1700000000, 0, 0, 0, 0x2022)
    metadata = _parse_pe(bytes(raw))
    assert metadata["format"] == "PE"
    assert metadata["machine"] == "x86-64"
    assert metadata["section_count"] == 5


def test_classic_pcap_parser_only_reads_global_header() -> None:
    raw = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    metadata = _parse_pcap(raw)
    assert metadata["version"] == "2.4"
    assert metadata["endianness"] == "little"
    assert metadata["packet_decode_performed"] is False


def test_zip_metadata_flags_unsafe_paths_without_extracting(tmp_path: Path) -> None:
    archive_path = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("../outside.txt", "must not be extracted")
        archive.writestr("safe/readme.txt", "offline CTF hint")
    metadata = _parse_zip(archive_path.read_bytes())
    assert metadata["member_count"] == 2
    assert metadata["unsafe_member_count"] == 1
    assert metadata["content_extracted"] is False
    assert not (tmp_path.parent / "outside.txt").exists()


def test_zip_member_elf_is_inspected_in_memory_without_disk_extraction() -> None:
    archive_bytes = __import__("io").BytesIO()
    with zipfile.ZipFile(archive_bytes, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("challenge/void", _minimal_elf64())

    metadata = _parse_zip(archive_bytes.getvalue())

    assert metadata["member_count"] == 1
    assert metadata["member_analysis_count"] == 1
    assert metadata["member_read_mode"] == "bounded_in_memory_only"
    assert metadata["member_content_written_to_disk"] is False
    assert metadata["content_extracted"] is False
    member = metadata["member_analysis"][0]
    assert member["name"] == "challenge/void"
    assert member["detected_format"] == "elf"
    assert member["format_metadata"]["class_bits"] == 64
    assert member["format_metadata"]["machine"] == "x86-64"
    assert member["written_to_disk"] is False
    assert metadata["members"][0]["analysis_status"] == "analyzed_in_memory"


def test_zip_member_size_limits_are_applied_before_reading() -> None:
    archive_bytes = __import__("io").BytesIO()
    oversized = b"A" * (2 * 1024 * 1024 + 1)
    with zipfile.ZipFile(archive_bytes, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("large.txt", oversized)

    metadata = _parse_zip(archive_bytes.getvalue())

    assert metadata["member_analysis_count"] == 0
    assert metadata["member_bytes_read"] == 0
    assert metadata["members"][0]["analysis_status"] == "skipped_member_size_limit"
    assert metadata["member_content_written_to_disk"] is False


def test_text_evidence_redacts_secrets_and_flag_like_strings() -> None:
    value = "api_key=abc123 password: hunter2 note HTB{FAKE_STATIC_FLAG}"
    redacted = _redact_text(value)
    assert "abc123" not in redacted
    assert "hunter2" not in redacted
    assert "FAKE_STATIC_FLAG" not in redacted
    strings = _extract_strings(value.encode("ascii"))
    assert strings
    assert all("FAKE_STATIC_FLAG" not in item["text"] for item in strings)


def test_analyzer_rehashes_exact_source_buffer_to_close_toctou_gap(
    tmp_path: Path,
) -> None:
    original = _minimal_elf64()
    source = tmp_path / "changed-after-preflight.elf"
    source.write_bytes(original + b"changed")
    record = {
        "relative_path": "changed-after-preflight.elf",
        "artifact_kind": "top_level_artifact",
        "sha256": __import__("hashlib").sha256(original).hexdigest(),
        "size_bytes": len(original),
    }
    with pytest.raises(StaticArtifactError, match="changed after preflight"):
        _analyze_one(record, source)


def test_static_analyzer_and_independent_reproduction_bind_preserved_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.ctf_static_artifact_workflow import (
        verify_ctf_static_artifact_report,
        _write_json_once,
    )

    intake, plan, private_root = _prepare_intake(
        tmp_path, monkeypatch, _minimal_elf64()
    )
    challenge = "generic-elf-review"
    report = analyze_ctf_artifacts(intake["intake_id"], plan["plan_id"], challenge)
    assert report["artifact_count"] == 1
    assert report["artifacts"][0]["detected_format"] == "elf"
    assert report["execution_policy"]["network_access"] is False
    assert report["execution_policy"]["artifact_execution"] is False
    assert report["report_sha256"]

    report_path = private_root / "ctf" / "static-review" / "analysis.json"
    _write_json_once(report_path, report)
    result = verify_ctf_static_artifact_report(
        intake["intake_id"], plan["plan_id"], challenge, report_path
    )
    assert result["status"] == "independently_verified"
    assert result["source_bytes_reopened"] is True
    assert result["format_metadata_recomputed"] is True


def test_static_workflow_report_analyzes_nested_elf_without_disk_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.ctf_static_artifact_workflow import (
        verify_ctf_static_artifact_report,
        _write_json_once,
    )

    archive_bytes = __import__("io").BytesIO()
    with zipfile.ZipFile(archive_bytes, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("challenge/void", _minimal_elf64())
    intake, plan, private_root = _prepare_intake(
        tmp_path, monkeypatch, archive_bytes.getvalue()
    )

    report = analyze_ctf_artifacts(intake["intake_id"], plan["plan_id"], "pwn-void")
    artifact = report["artifacts"][0]
    member = artifact["format_metadata"]["member_analysis"][0]
    assert artifact["detected_format"] == "zip"
    assert member["detected_format"] == "elf"
    assert member["format_metadata"]["machine"] == "x86-64"
    assert report["execution_policy"]["archive_extraction"] is False
    assert report["execution_policy"]["archive_member_content_written_to_disk"] is False

    report_path = private_root / "ctf" / "static-review" / "analysis.json"
    _write_json_once(report_path, report)
    verified = verify_ctf_static_artifact_report(
        intake["intake_id"], plan["plan_id"], "pwn-void", report_path
    )
    assert verified["status"] == "independently_verified"
    assert verified["format_metadata_recomputed"] is True


def test_static_report_rejects_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.ctf_static_artifact_workflow import (
        StaticArtifactWorkflowError,
        verify_ctf_static_artifact_report,
    )

    intake, plan, private_root = _prepare_intake(
        tmp_path, monkeypatch, _minimal_elf64()
    )
    report = analyze_ctf_artifacts(intake["intake_id"], plan["plan_id"], "tamper-test")
    report_path = private_root / "tampered" / "analysis.json"
    report_path.parent.mkdir(parents=True)
    report["artifacts"][0]["detected_format"] = "invented_format"
    report_path.write_text(__import__("json").dumps(report), encoding="utf-8")
    with pytest.raises(StaticArtifactWorkflowError):
        verify_ctf_static_artifact_report(
            intake["intake_id"], plan["plan_id"], "tamper-test", report_path
        )


def test_offline_ctf_router_needs_explicit_path_and_never_binds_remote_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain import intake as intake_module
    from mythic_brain import planning as planning_module
    from mythic_brain import adapter_dispatch as dispatch_module

    artifact = tmp_path / "challenge.bin"
    artifact.write_bytes(_minimal_elf64())
    request = (
        "Review this authorized HTB CTF offline/static artifact at "
        f'"{artifact}" and analyze its format. The panel also showed 192.0.2.5:4444.'
    )
    monkeypatch.setattr(
        intake_module,
        "create_intake",
        lambda paths, **kwargs: {"intake_id": "20261223T130000Z-1234567890"},
    )
    monkeypatch.setattr(
        planning_module,
        "create_plan",
        lambda intake_id: {"plan_id": "20261223T130001Z-1234567890"},
    )
    monkeypatch.setattr(
        dispatch_module,
        "create_universal_workflow",
        lambda task_class_id, **kwargs: {
            "workflow_id": "wf-" + "a" * 32,
            "state": "awaiting_approval",
            "approval_code": "APPROVAL-STATIC-TEST",
        },
    )
    seen: set[str] = set()
    result = route_complete_ctf_static_request(
        ["HTB offline CTF static review", request],
        processed_digests=seen,
    )
    assert result is not None and result["status"] == "workflow_created"
    assert result["network_access"] is False
    assert result["remote_endpoint_ignored"] is True
    assert "endpoint" not in result
    assert "192.0.2.5" not in str(result)
    assert "workflow-run-universal" in result["next_command"]


def test_offline_ctf_router_blocks_when_paths_are_not_explicit() -> None:
    result = route_complete_ctf_static_request(
        ["HTB CTF offline static review. Please analyze the challenge."],
        processed_digests=set(),
    )
    assert result is not None
    assert result["status"] == "blocked"
    assert "explicit local file/directory paths" in result["message"]


def test_ctf_router_auto_routes_pwn_request_and_resolves_zip_suffix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain import intake as intake_module
    from mythic_brain import planning as planning_module
    from mythic_brain import adapter_dispatch as dispatch_module

    archive_path = tmp_path / "pwn_void.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("challenge/void", _minimal_elf64())
    requested_path = tmp_path / "pwn_void"  # Deliberately omit the .zip suffix.
    received: dict[str, Any] = {}

    def fake_intake(paths, **kwargs):
        received["paths"] = list(paths)
        received["instructions"] = kwargs.get("instructions")
        return {"intake_id": "20261224T120000Z-1234567890"}

    monkeypatch.setattr(intake_module, "create_intake", fake_intake)
    monkeypatch.setattr(
        planning_module,
        "create_plan",
        lambda intake_id: {"plan_id": "20261224T120001Z-1234567890"},
    )
    monkeypatch.setattr(
        dispatch_module,
        "create_universal_workflow",
        lambda task_class_id, **kwargs: {
            "workflow_id": "wf-" + "b" * 32,
            "state": "awaiting_approval",
            "approval_code": "APPROVAL-PWN-STATIC-TEST",
        },
    )

    request = (
        "Solve the authorized Hack The Box Pwn challenge Void using local file "
        f"'{requested_path}'. Inspect its format and architecture, then connect "
        "to the spawned instance at 154.57.164.83:38679."
    )
    result = route_complete_ctf_static_request([request], processed_digests=set())

    assert result is not None and result["status"] == "workflow_created"
    assert result["challenge_id"] == "pwn-void"
    assert received["paths"] == [archive_path.resolve()]
    assert result["artifact_paths"] == [str(archive_path.resolve())]
    assert result["network_access"] is False
    assert result["execution_started"] is False
    assert result["remote_endpoint_ignored"] is True
    assert "endpoint" not in result
    assert "154.57.164.83" not in str(result)
    assert "workflow-run-universal" in result["next_command"]
    assert "never execute" in received["instructions"].casefold()


def test_universal_offline_ctf_workflow_completes_with_verified_handoffs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.adapter_dispatch import (
        create_universal_workflow,
        run_universal_workflow,
    )
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    intake, plan, _private_root = _prepare_intake(
        tmp_path, monkeypatch, _minimal_elf64()
    )
    supervisor = WorkflowSupervisor(path=tmp_path / "workflow.sqlite3")
    workflow = create_universal_workflow(
        "ctf_static_artifact_review",
        intake_id=intake["intake_id"],
        planning_preview_id=plan["plan_id"],
        challenge_id="workflow-integration-test",
        supervisor=supervisor,
    )
    assert workflow["state"] == "awaiting_approval"
    assert workflow["network_access"] is False
    assert workflow["execution_started"] is False
    assert workflow["scope_sha256"]

    result = run_universal_workflow(
        workflow["workflow_id"],
        workflow_approval_code=workflow["approval_code"],
        supervisor=supervisor,
    )
    assert result["status"] == "completed"
    assert result["network_access"] is False
    assert result["artifact_execution"] is False
    assert result["archive_extraction"] is False
    assert [
        (step["step_id"], step["state"], step["attempt_count"])
        for step in result["workflow"]["steps"]
    ] == [
        ("preflight", "succeeded", 1),
        ("analyze", "succeeded", 1),
        ("verify", "succeeded", 1),
    ]
    assert [
        supervisor.step_receipt(workflow["workflow_id"], step_id)["adapter_version"]
        for step_id in ("preflight", "analyze", "verify")
    ] == [2, 2, 2]
    handoffs = result["component_handoffs"]
    assert any(
        item["source_component"] == "intake"
        and item["destination_component"] == "ctf_static_artifact_adapter"
        and item["trust_state"] == "source_provenance_preserved"
        for item in handoffs
    )
    assert any(
        item["source_component"] == "ctf_static_artifact_adapter"
        and item["destination_component"] == "completion_verifier"
        and item["trust_state"] == "adapter_report_unverified"
        for item in handoffs
    )
    assert any(
        item["source_component"] == "completion_verifier"
        and item["destination_component"] == "evidence_ledger"
        and item["trust_state"] == "independently_verified"
        for item in handoffs
    )
    from mythic_brain.workflow_outcome_ledger import (
        list_verified_workflow_outcomes,
        record_verified_workflow_completion,
    )
    import sqlite3

    ledger_path = tmp_path / "workflow-outcomes.sqlite3"
    attestation = record_verified_workflow_completion(
        workflow["workflow_id"],
        supervisor=supervisor,
        store_root=ledger_path,
    )
    assert attestation["task_class"] == "ctf_static_artifact_review"
    assert attestation["outcome_kind"] == "offline_static_report_reproduced"
    assert attestation["objective_truth_status"] == (
        "not_established_by_workflow_completion"
    )
    assert attestation["experiment_labels_independently_verified"] is False
    assert attestation["learning_candidate_eligible"] is False
    assert list_verified_workflow_outcomes(store_root=ledger_path) == [attestation]

    duplicate = record_verified_workflow_completion(
        workflow["workflow_id"],
        supervisor=supervisor,
        store_root=ledger_path,
    )
    assert duplicate == attestation

    # The persistent ledger is append-only at the SQLite boundary.
    with sqlite3.connect(ledger_path) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE verified_workflow_outcomes SET record_json='{}' WHERE workflow_id=?",
                (workflow["workflow_id"],),
            )
    from mythic_brain.workflow_outcome_ledger import WorkflowOutcomeLedgerError

    with sqlite3.connect(ledger_path) as connection:
        connection.execute("DROP TRIGGER verified_workflow_outcomes_no_update")
        connection.execute(
            "UPDATE verified_workflow_outcomes SET record_json='{}' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
    with pytest.raises(WorkflowOutcomeLedgerError, match="hash chain is invalid"):
        list_verified_workflow_outcomes(store_root=ledger_path)


def test_workflow_outcome_ledger_rejects_noncompleted_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.adapter_dispatch import create_universal_workflow
    from mythic_brain.workflow_outcome_ledger import (
        WorkflowOutcomeLedgerError,
        record_verified_workflow_completion,
    )
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    intake, plan, _private_root = _prepare_intake(
        tmp_path, monkeypatch, _minimal_elf64()
    )
    supervisor = WorkflowSupervisor(path=tmp_path / "uncompleted.sqlite3")
    workflow = create_universal_workflow(
        "ctf_static_artifact_review",
        intake_id=intake["intake_id"],
        planning_preview_id=plan["plan_id"],
        challenge_id="not-yet-completed",
        supervisor=supervisor,
    )
    with pytest.raises(WorkflowOutcomeLedgerError, match="fully completed"):
        record_verified_workflow_completion(
            workflow["workflow_id"],
            supervisor=supervisor,
            store_root=tmp_path / "outcomes.sqlite3",
        )
