from __future__ import annotations

import base64
import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from mythic_brain.ctf_text_encoding import analyze_text_encodings
from mythic_brain.ctf_static_artifacts import analyze_ctf_artifacts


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
        instructions="Offline reverse engineering CTF static artifact-review encoding test fixture.",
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
        lambda intake_id: intake_module.load_intake(intake_id, store_root=intake_store),
    )
    monkeypatch.setattr(
        static_module,
        "load_plan",
        lambda plan_id: planning_module.load_plan(
            plan_id, intake_store_root=intake_store, plan_store_root=plan_store
        ),
    )
    monkeypatch.setattr(static_module, "private_data_root", lambda: private_root)
    monkeypatch.setattr(
        workflow_module,
        "load_intake",
        lambda intake_id: intake_module.load_intake(intake_id, store_root=intake_store),
    )
    monkeypatch.setattr(
        workflow_module,
        "load_plan",
        lambda plan_id: planning_module.load_plan(
            plan_id, intake_store_root=intake_store, plan_store_root=plan_store
        ),
    )
    monkeypatch.setattr(workflow_module, "private_data_root", lambda: private_root)
    return intake, plan, private_root


def _verify_report(
    tmp_path: Path,
    report: dict,
    intake: dict,
    plan: dict,
) -> dict:
    from mythic_brain.ctf_static_artifact_workflow import verify_ctf_static_artifact_report

    report_path = tmp_path / "encoding-report.json"
    report_path.write_text(json.dumps(report, sort_keys=True), encoding="utf-8")
    return verify_ctf_static_artifact_report(
        intake["intake_id"],
        plan["plan_id"],
        report["challenge_id"],
        report_path,
    )


def _analyze(raw: bytes, source_path: str = "challenge.txt") -> dict:
    return analyze_text_encodings(
        raw,
        source_path=source_path,
        source_sha256=hashlib.sha256(raw).hexdigest(),
    )


def test_base64_flag_like_text_is_hypothesized_but_never_disclosed() -> None:
    flag = b"HTB{local_offline_fixture_only}"
    source = base64.b64encode(flag)

    result = _analyze(source)

    assert result["status"] == "analyzed"
    assert result["hypothesis_count"] >= 1
    candidate = next(
        item for item in result["hypotheses"] if item["pipeline"] == ["base64"]
    )
    assert candidate["classification"] == "flag_like_text_redacted"
    assert candidate["decoded_sha256"] == hashlib.sha256(flag).hexdigest()
    assert candidate["flag_value_disclosed"] is False
    assert "local_offline_fixture_only" not in candidate["decoded_preview"]
    assert candidate["independent_replay_required"] is True


def test_secret_like_decoded_assignments_are_redacted_from_preview() -> None:
    secret_text = b"the message says password=fixture_secret_value and continue safely"
    source = base64.b64encode(secret_text)

    result = _analyze(source)

    candidate = next(
        item for item in result["hypotheses"] if item["pipeline"] == ["base64"]
    )
    assert "fixture_secret_value" not in candidate["decoded_preview"]
    assert "[REDACTED]" in candidate["decoded_preview"]


def test_quoted_multiword_secret_assignment_is_fully_redacted_from_preview() -> None:
    secret_text = (
        b'the message says password="fixture secret phrase" and continue safely'
    )
    source = base64.b64encode(secret_text)

    result = _analyze(source)

    candidate = next(
        item for item in result["hypotheses"] if item["pipeline"] == ["base64"]
    )
    assert "fixture secret phrase" not in candidate["decoded_preview"]
    assert "[REDACTED]" in candidate["decoded_preview"]


def test_hypothesis_count_is_capped_even_with_many_decodable_lines() -> None:
    lines = [
        base64.b64encode(f"the message number {index:04d} carries useful words".encode())
        for index in range(64)
    ]
    result = _analyze(b"\n".join(lines))
    assert result["hypothesis_count"] <= 16
    assert len(result["hypotheses"]) <= 16
    assert result["decode_operations"] <= 320


def test_layered_base64_hex_pipeline_is_bounded_and_reproducible() -> None:
    message = b"the quick brown fox finds the message"
    source = base64.b64encode(message.hex().encode("ascii"))

    first = _analyze(source)
    second = _analyze(source)

    assert first == second
    candidate = next(
        item
        for item in first["hypotheses"]
        if item["pipeline"] == ["base64", "hex"]
    )
    assert candidate["decoded_sha256"] == hashlib.sha256(message).hexdigest()
    assert "the quick brown fox" in candidate["decoded_preview"]
    assert first["decode_operations"] <= 320
    assert candidate["source_sha256"] == hashlib.sha256(source).hexdigest()


@pytest.mark.parametrize(
    ("source", "pipeline"),
    [
        (base64.b32encode(b"the quick brown fox carries a message"), ["base32"]),
        (b"the quick brown fox carries a message".hex().encode("ascii"), ["hex"]),
        (b"aol jvumpkluaphs tlzzhnl pz olyl", ["caesar_shift_19"]),
    ],
)
def test_base32_hex_and_non_rot13_caesar_are_detected(
    source: bytes, pipeline: list[str]
) -> None:
    result = _analyze(source)
    assert any(item["pipeline"] == pipeline for item in result["hypotheses"])


@pytest.mark.parametrize(
    ("source", "pipeline"),
    [
        (b"uryyb jbeyq, guvf vf gur zrffntr", ["rot13"]),
        (b".... . .-.. .-.. --- / .-- --- .-. .-.. -..", ["morse"]),
        (b"01110100 01101000 01100101 00100000 01101101 01100101 01110011 01110011 01100001 01100111 01100101", ["binary_ascii"]),
        (b"%74%68%65%20%6d%65%73%73%61%67%65", ["url_percent"]),
    ],
)
def test_common_text_transforms_are_detected(source: bytes, pipeline: list[str]) -> None:
    result = _analyze(source)
    assert any(item["pipeline"] == pipeline for item in result["hypotheses"])


def test_binary_and_percent_decoders_bind_to_the_exact_encoded_run() -> None:
    message = b"the message"
    binary_run = b" ".join(f"{value:08b}".encode("ascii") for value in message)
    binary_line = b"encoded bytes: " + binary_run + b" unrelated 01010101"
    percent_run = b"%74%68%65%20%6d%65%73%73%61%67%65"
    percent_line = b"encoded value: " + percent_run + b" trailing marker"

    binary_result = _analyze(binary_line)
    percent_result = _analyze(percent_line)

    for result, source_line in (
        (binary_result, binary_line),
        (percent_result, percent_line),
    ):
        whole_line_hypotheses = [
            item
            for item in result["hypotheses"]
            if item["source_segment_sha256"] == hashlib.sha256(source_line).hexdigest()
        ]
        assert any(
            item["decoded_sha256"] == hashlib.sha256(message).hexdigest()
            for item in whole_line_hypotheses
        )


def test_non_text_input_and_oversized_source_are_bounded() -> None:
    binary = _analyze(b"\x00\xff\x00\x81\xfe")
    assert binary["status"] == "skipped_non_utf8_source"
    assert binary["hypotheses"] == []

    large = b"A" * (64 * 1024 + 100)
    bounded = _analyze(large)
    assert bounded["source_bytes_analyzed"] == 64 * 1024
    assert bounded["source_truncated"] is True
    assert bounded["decode_operations"] <= 320


def test_decode_operation_budget_counts_failed_attempts_too() -> None:
    lines = [base64.b64encode(f"opaque-sample-{index:04d}".encode()) for index in range(96)]
    result = _analyze(b"\n".join(lines))
    assert result["decode_operations"] == 320
    assert result["decode_operations"] <= 320


def test_mismatched_source_digest_is_rejected() -> None:
    with pytest.raises(ValueError, match="does not match"):
        analyze_text_encodings(
            b"the quick brown fox carries a message",
            source_path="challenge.txt",
            source_sha256="0" * 64,
        )


def test_supervisor_receipt_versions_are_adapter_specific() -> None:
    from mythic_brain.workflow_supervisor import WorkflowError, WorkflowSupervisor

    digest = "a" * 64
    validate = WorkflowSupervisor._validate_local_step_receipt
    for adapter_id in (
        "ctf_static_artifact_preflight",
        "ctf_static_artifact_analysis",
        "ctf_static_artifact_verification",
    ):
        receipt = {
            "schema_version": 1,
            "adapter_id": adapter_id,
            "adapter_version": 2,
            "output_sha256": digest,
            "output_ref": f"sha256:{digest}",
        }
        if adapter_id.endswith("verification"):
            receipt["source_artifact_sha256"] = digest
        assert validate(receipt, digest)["adapter_version"] == 2
        stale = {**receipt, "adapter_version": 1}
        with pytest.raises(WorkflowError, match="malformed or mismatched"):
            validate(stale, digest)

    router_receipt = {
        "schema_version": 1,
        "adapter_id": "ctf_router_web_firmware_preflight",
        "adapter_version": 1,
        "output_sha256": digest,
        "output_ref": f"sha256:{digest}",
    }
    assert validate(router_receipt, digest)["adapter_version"] == 1
    with pytest.raises(WorkflowError, match="malformed or mismatched"):
        validate({**router_receipt, "adapter_version": 2}, digest)


def test_top_level_static_report_contains_reproducible_encoding_hypotheses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flag = b"HTB{offline_fixture_redacted}"
    source = base64.b64encode(flag)
    intake, plan, _private_root = _prepare_intake(tmp_path, monkeypatch, source)

    first = analyze_ctf_artifacts(intake["intake_id"], plan["plan_id"], "encoding-fixture")
    second = analyze_ctf_artifacts(intake["intake_id"], plan["plan_id"], "encoding-fixture")

    artifact = first["artifacts"][0]
    hypotheses = artifact["encoding_analysis"]["hypotheses"]
    assert first["schema_version"] == 2
    assert first["adapter_version"] == 2
    assert any(item["pipeline"] == ["base64"] for item in hypotheses)
    assert first["text_encoding_summary"]["top_level_hypothesis_count"] >= 1
    assert first["text_encoding_summary"]["decoded_content_persisted"] is False
    assert first["text_encoding_summary"]["engine_version"] == 1
    assert first["execution_policy"]["decoded_outputs_written_to_disk"] is False
    assert any(item["category"] == "text_encoding_hypothesis" for item in first["findings"])
    assert "offline_fixture_redacted" not in str(first)
    assert first["report_sha256"] == second["report_sha256"]
    verification = _verify_report(tmp_path, first, intake, plan)
    assert verification["status"] == "independently_verified"
    assert verification["network_access"] is False


def test_archive_member_text_encodings_are_analyzed_without_disk_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flag = b"CTF{zip_member_fixture_redacted}"
    archive_path = tmp_path / "encoding-challenge.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("notes/encoded.txt", base64.b64encode(flag).decode("ascii"))
    archive_bytes = archive_path.read_bytes()
    intake, plan, _private_root = _prepare_intake(tmp_path, monkeypatch, archive_bytes)

    report = analyze_ctf_artifacts(intake["intake_id"], plan["plan_id"], "archive-encoding")
    artifact = report["artifacts"][0]
    member = next(
        item
        for item in artifact["format_metadata"]["member_analysis"]
        if item["name"] == "notes/encoded.txt"
    )

    assert any(
        item["pipeline"] == ["base64"]
        for item in member["encoding_analysis"]["hypotheses"]
    )
    assert report["text_encoding_summary"]["archive_member_hypothesis_count"] >= 1
    assert member["name"] == "notes/encoded.txt"
    assert not (tmp_path / "notes").exists()
    assert "zip_member_fixture_redacted" not in str(report)
    verification = _verify_report(tmp_path, report, intake, plan)
    assert verification["status"] == "independently_verified"
