from __future__ import annotations

import json
import sqlite3
import struct
import zipfile
from pathlib import Path

import pytest

import mythic
from mythic_brain.goal_execution import (
    GoalExecutionError,
    _digest,
    cancel_goal_execution,
    load_goal_execution,
    prepare_goal_execution,
    recover_goal_execution,
    run_goal_execution,
)
from mythic_brain.goal_interface import create_goal
from mythic_brain.capability_resolver import resolve_goal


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


def _prepare_source_goal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[dict, Path]:
    private = tmp_path / "private-data"
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(private))
    source = tmp_path / "challenge.elf"
    source.write_bytes(_minimal_elf64())
    goal = create_goal(
        f'Analyze this CTF reverse engineering challenge file "{source}" and document evidence.',
        artifact_paths=[source],
    )
    return goal, source


def _fake_router_web_debugfs(_image: Path, command: str) -> str:
    if command == "ls -l /opt/router-web-panel":
        return (
            "debugfs 1.47.2\n"
            "  208 100755 (1) 0 0 97 2024-11-06 run.sh\n"
            "  209 100640 (1) 0 0 24 2024-11-06 flag.txt\n"
            "  210 40755 (2) 0 0 1024 2024-11-06 templates\n"
        )
    if command == "ls -l /opt/router-web-panel/templates":
        return "debugfs 1.47.2\n  211 100644 (1) 0 0 120 2024-11-06 admin.mustache\n"
    if command == "ls -l /opt/router-management":
        return "debugfs 1.47.2\n  212 100644 (1) 0 0 88 2024-11-06 config.cfg\n"
    if command == "cat /opt/router-web-panel/run.sh":
        return "debugfs 1.47.2\n#!/bin/sh\necho ready\n"
    if command == "cat /opt/router-web-panel/templates/admin.mustache":
        return "debugfs 1.47.2\n<div>{{{user_content}}}</div>\n"
    if command == "cat /opt/router-management/config.cfg":
        return "debugfs 1.47.2\nPassword = HTB{LOCAL_ONLY_FIXTURE}\nPORT = 1337\n"
    raise AssertionError(f"unexpected debugfs command: {command}")


def _make_router_web_archive(path: Path) -> None:
    rootfs = bytearray(2048)
    rootfs[1080:1082] = b"\x53\xef"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("router_web/rootfs.ext2", bytes(rootfs))
        archive.writestr("router_web/versatile-pb.dtb", bytes.fromhex("d00dfeed") + b"fixture")
        archive.writestr("router_web/zImage", b"kernel-fixture")
        archive.writestr(
            "router_web/run.sh",
            "#!/bin/sh\nqemu-system-arm -M versatilepb\n",
        )


def test_prepare_creates_only_awaiting_approval_local_read_only_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    goal, source = _prepare_source_goal(tmp_path, monkeypatch)

    prepared = prepare_goal_execution(goal["goal_id"])

    assert goal["status"] == "awaiting_capability_resolution"
    assert prepared["task_class_id"] == "ctf_static_artifact_review"
    assert prepared["workflow_state"] == "awaiting_approval"
    assert prepared["execution_started"] is False
    assert prepared["network_access"] is False
    assert prepared["workflow_approval_code"]
    assert prepared["execution_policy"]["read_only"] is True
    assert prepared["execution_policy"]["approval_state_at_prepare"] == "not_approved"
    details = load_goal_execution(prepared["execution_id"])
    assert [item["step_id"] for item in details["workflow_steps"]] == [
        "preflight", "analyze", "verify"
    ]
    assert source.read_bytes() == _minimal_elf64()

    record_path = Path(prepared["record_path"])
    raw_record = json.loads(record_path.read_text(encoding="utf-8"))
    assert "workflow_approval_code" not in raw_record
    assert prepared["workflow_approval_code"] not in record_path.read_text(encoding="utf-8")


def test_prepare_is_idempotent_for_the_same_goal_and_returns_same_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)

    first = prepare_goal_execution(goal["goal_id"])
    second = prepare_goal_execution(goal["goal_id"])

    assert second["execution_id"] == first["execution_id"]
    assert second["workflow_id"] == first["workflow_id"]
    assert second["workflow_approval_code"] == first["workflow_approval_code"]
    assert second["workflow_state"] == "awaiting_approval"


def test_run_requires_both_explicit_local_read_only_confirmation_and_valid_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])

    with pytest.raises(GoalExecutionError, match="confirm-local-read-only"):
        run_goal_execution(
            prepared["execution_id"],
            workflow_approval_code=prepared["workflow_approval_code"],
            confirm_local_read_only=False,
        )
    with pytest.raises(GoalExecutionError, match="does not match"):
        run_goal_execution(
            prepared["execution_id"],
            workflow_approval_code="incorrect-approval-code",
            confirm_local_read_only=True,
        )

    still_waiting = load_goal_execution(prepared["execution_id"])
    assert still_waiting["workflow_state"] == "awaiting_approval"
    assert still_waiting["execution_started"] is False


def test_run_executes_registered_offline_analysis_and_independent_verifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    goal, source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])

    result = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
    )

    assert result["status"] == "completed_independently_verified"
    assert result["workflow"]["state"] == "completed"
    assert result["workflow"]["event_chain_valid"] is True
    assert result["completion_verification"]["independently_verified"] is True
    assert result["completion_verification"]["verification_step_state"] == "succeeded"
    assert result["completion_verification"]["objective_truth_status"] == "not_established_by_local_workflow_completion"
    assert result["network_access"] is False
    assert result["source_mutation"] is False
    assert result["code_execution_of_supplied_artifacts"] is False
    assert [item["state"] for item in result["workflow"]["steps"]] == [
        "succeeded", "succeeded", "succeeded"
    ]
    assert source.read_bytes() == _minimal_elf64()

    repeated = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
    )
    assert repeated["status"] == "already_completed_independently_verified"
    assert repeated["completion_verification"]["independently_verified"] is True


def test_completed_workflow_with_failed_assessment_is_reported_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import mythic_brain.goal_execution as goal_execution_module

    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])

    monkeypatch.setattr(
        goal_execution_module,
        "_verified_result",
        lambda *_args, **_kwargs: {
            "status": "not_independently_verified",
            "independently_verified": False,
            "failure_codes": ["test_assessment_failure"],
            "objective_truth_status": "not_established_by_local_workflow_completion",
        },
    )

    result = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
    )

    assert result["workflow"]["state"] == "completed"
    assert result["status"] == "completed_unverified"
    assert result["completion_verification"]["independently_verified"] is False

    repeated = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
    )
    assert repeated["status"] == "completed_unverified"


def test_remote_capable_challenge_profile_is_not_in_stage_7c_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    private = tmp_path / "private-data"
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(private))
    source = tmp_path / "dynamic_paths.elf"
    source.write_bytes(_minimal_elf64())
    goal = create_goal(
        f'Solve the HTB Dynamic Paths challenge at 93.184.216.34:49152 using "{source}".',
        artifact_paths=[source],
    )
    resolution = resolve_goal(goal["goal_id"])
    assert resolution["status"] == "supported_pending_approval"
    assert resolution["matched_task_class_id"] == "ctf_dynamic_paths_execution"

    with pytest.raises(GoalExecutionError, match="only permits"):
        prepare_goal_execution(goal["goal_id"])

    # Capability resolution is advisory; the Stage 7C coordinator must not
    # create a workflow for a task that is outside its local-only allowlist.
    assert not (private / "orchestration" / "workflows.sqlite3").exists()


def test_rehashed_execution_record_cannot_enable_network_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])
    path = Path(prepared["record_path"])
    record = json.loads(path.read_text(encoding="utf-8"))
    record["execution_policy"]["network_access"] = True
    record["integrity_sha256"] = _digest(record)
    path.write_text(json.dumps(record), encoding="utf-8")

    with pytest.raises(GoalExecutionError, match="execution policy"):
        load_goal_execution(prepared["execution_id"])


def test_persisted_workflow_cannot_change_a_read_only_step_to_remote_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])
    workflow_db = tmp_path / "private-data" / "orchestration" / "workflows.sqlite3"

    with sqlite3.connect(workflow_db) as connection:
        connection.execute(
            "UPDATE workflow_steps SET effect='remote_mutation' WHERE workflow_id=? AND step_id='analyze'",
            (prepared["workflow_id"],),
        )

    with pytest.raises(GoalExecutionError, match="supervisor integrity validation"):
        load_goal_execution(prepared["execution_id"])


def test_cancel_prepared_workflow_persists_terminal_cancellation_without_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])

    cancelled = cancel_goal_execution(
        prepared["execution_id"],
        reason="Operator no longer needs this local review.",
    )

    assert cancelled["workflow_state"] == "cancelled"
    assert cancelled["still_running_steps"] == []
    assert cancelled["worker_terminated_by_request"] is False
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    supervisor = WorkflowSupervisor()
    event_count = len(supervisor.events(prepared["workflow_id"]))
    repeated = cancel_goal_execution(
        prepared["execution_id"],
        reason="Repeated cancellation request.",
        supervisor=supervisor,
    )
    assert repeated["workflow_state"] == "cancelled"
    assert len(supervisor.events(prepared["workflow_id"])) == event_count
    details = load_goal_execution(prepared["execution_id"])
    assert details["workflow_state"] == "cancelled"
    assert details["execution_started"] is False
    with pytest.raises(GoalExecutionError, match="cannot be executed"):
        run_goal_execution(
            prepared["execution_id"],
            workflow_approval_code=prepared["workflow_approval_code"],
            confirm_local_read_only=True,
        )


def test_recovery_requires_previous_worker_stop_and_retries_only_read_only_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])
    supervisor = WorkflowSupervisor()
    supervisor.approve_workflow(
        prepared["workflow_id"],
        prepared["workflow_approval_code"],
        confirm_authorized_lab=False,
    )
    supervisor.claim_step(prepared["workflow_id"], "preflight")

    with pytest.raises(GoalExecutionError, match="confirm-previous-process-stopped"):
        recover_goal_execution(
            prepared["execution_id"],
            note="Process stopped.",
            confirm_previous_process_stopped=False,
        )

    result = recover_goal_execution(
        prepared["execution_id"],
        note="Confirmed the prior MYTHIC worker process has stopped.",
        confirm_previous_process_stopped=True,
    )

    assert result["workflow_state"] == "ready"
    assert result["retry_authorized_steps"] == ["preflight"]
    assert result["adapter_invoked_during_recovery"] is False
    assert result["network_access"] is False
    assert result["automatic_replay"] is False
    details = load_goal_execution(prepared["execution_id"])
    preflight = next(item for item in details["workflow_steps"] if item["step_id"] == "preflight")
    assert preflight["state"] == "pending"
    assert preflight["not_before_at"] is not None

    delayed = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
    )
    assert delayed["status"] == "retry_backoff"
    assert delayed["network_access"] is False


def test_cancel_running_workflow_then_recovery_marks_uncertain_step_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])
    supervisor = WorkflowSupervisor()
    supervisor.approve_workflow(
        prepared["workflow_id"],
        prepared["workflow_approval_code"],
        confirm_authorized_lab=False,
    )
    supervisor.claim_step(prepared["workflow_id"], "preflight")

    cancelled = cancel_goal_execution(
        prepared["execution_id"],
        reason="Operator requests cancellation while preflight is active.",
    )
    assert cancelled["workflow_state"] == "cancellation_requested"
    assert cancelled["still_running_steps"] == ["preflight"]
    assert cancelled["worker_terminated_by_request"] is False

    recovered = recover_goal_execution(
        prepared["execution_id"],
        note="Confirmed the worker process has stopped after cancellation.",
        confirm_previous_process_stopped=True,
    )
    assert recovered["workflow_state"] == "cancelled"
    assert {item["step_id"]: item["outcome"] for item in recovered["reconciled_steps"]} == {
        "preflight": "cancelled"
    }
    assert recovered["retry_authorized_steps"] == []
    assert load_goal_execution(prepared["execution_id"])["workflow_state"] == "cancelled"


def test_recovery_rebinds_static_report_after_crash_before_step_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.ctf_static_artifacts import analyze_ctf_artifacts
    from mythic_brain.ctf_static_artifact_workflow import (
        _analysis_directory,
        _sha,
        _write_json_once,
        preflight_ctf_static_artifacts,
    )
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])
    supervisor = WorkflowSupervisor()
    supervisor.approve_workflow(
        prepared["workflow_id"],
        prepared["workflow_approval_code"],
        confirm_authorized_lab=False,
    )
    contract = supervisor.task_contract(prepared["workflow_id"])
    inputs = contract["inputs"]
    preflight = preflight_ctf_static_artifacts(
        inputs["intake_id"], inputs["planning_preview_id"], inputs["challenge_id"]
    )
    preflight_digest = _sha(preflight)
    preflight_claim = supervisor.claim_step(prepared["workflow_id"], "preflight")
    supervisor.complete_step(
        prepared["workflow_id"],
        "preflight",
        preflight_claim["lease_token"],
        output_sha256=preflight_digest,
        receipt={
            "schema_version": 1,
            "adapter_id": "ctf_static_artifact_preflight",
            "adapter_version": 2,
            "output_sha256": preflight_digest,
            "output_ref": f"sha256:{preflight_digest}",
        },
    )
    supervisor.record_component_handoff(
        prepared["workflow_id"],
        "intake",
        "ctf_static_artifact_adapter",
        artifact_sha256=preflight_digest,
        artifact_kind="preflight_manifest",
        trust_state="source_provenance_preserved",
        step_id="preflight",
    )

    # Model a crash after the immutable output is written but before
    # WorkflowSupervisor.complete_step persists its success receipt.
    claim = supervisor.claim_step(prepared["workflow_id"], "analyze")
    report = analyze_ctf_artifacts(
        inputs["intake_id"], inputs["planning_preview_id"], inputs["challenge_id"]
    )
    analysis_path = _analysis_directory(prepared["workflow_id"]) / "analysis.json"
    _write_json_once(analysis_path, report)
    assert claim["step_id"] == "analyze"

    recovered = recover_goal_execution(
        prepared["execution_id"],
        note="Confirmed worker stopped after writing immutable static report.",
        confirm_previous_process_stopped=True,
        supervisor=supervisor,
    )

    assert recovered["workflow_state"] == "ready"
    assert recovered["reconciled_steps"] == [
        {"step_id": "analyze", "outcome": "succeeded_from_independently_verified_preserved_report"}
    ]
    assert "analyze" in recovered["restored_component_handoffs"]
    analysis_step = next(
        item for item in load_goal_execution(prepared["execution_id"], supervisor=supervisor)["workflow_steps"]
        if item["step_id"] == "analyze"
    )
    assert analysis_step["state"] == "succeeded"

    result = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
        supervisor=supervisor,
    )
    assert result["status"] == "completed_independently_verified"
    assert result["completion_verification"]["independently_verified"] is True


def test_recovery_rebinds_orphan_router_web_report_after_crash_before_step_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain import ctf_router_web_firmware as firmware
    from mythic_brain.ctf_router_web_workflow import _receipt, _sha
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    private = tmp_path / "private-data"
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(private))
    monkeypatch.setattr(firmware, "_run_debugfs", _fake_router_web_debugfs)
    archive = tmp_path / "router_web.zip"
    _make_router_web_archive(archive)
    goal = create_goal(
        f'Analyze the Router Web firmware archive "{archive}" and document static findings.',
        artifact_paths=[archive],
    )
    prepared = prepare_goal_execution(goal["goal_id"])
    supervisor = WorkflowSupervisor()
    supervisor.approve_workflow(
        prepared["workflow_id"],
        prepared["workflow_approval_code"],
        confirm_authorized_lab=False,
    )
    contract = supervisor.task_contract(prepared["workflow_id"])
    inputs = contract["inputs"]
    preflight = firmware.preflight_router_web_firmware(
        inputs["intake_id"], inputs["planning_preview_id"]
    )
    preflight_digest = _sha(preflight)
    preflight_claim = supervisor.claim_step(prepared["workflow_id"], "preflight")
    supervisor.complete_step(
        prepared["workflow_id"],
        "preflight",
        preflight_claim["lease_token"],
        output_sha256=preflight_digest,
        receipt=_receipt("ctf_router_web_firmware_preflight", preflight_digest),
    )
    supervisor.record_component_handoff(
        prepared["workflow_id"],
        "intake",
        "router_web_firmware_adapter",
        artifact_sha256=preflight_digest,
        artifact_kind="preflight_manifest",
        trust_state="source_provenance_preserved",
        step_id="preflight",
    )

    # Simulate a process stop after the immutable Router Web report/event chain
    # is persisted but before the workflow success receipt is committed.
    analyze_claim = supervisor.claim_step(prepared["workflow_id"], "analyze")
    orphan = firmware.analyze_router_web_firmware(
        inputs["intake_id"],
        planning_preview_id=inputs["planning_preview_id"],
    )
    assert analyze_claim["step_id"] == "analyze"
    assert Path(orphan["report_path"]).is_file()

    recovered = recover_goal_execution(
        prepared["execution_id"],
        note="Confirmed worker stopped after preserving the Router Web report.",
        confirm_previous_process_stopped=True,
        supervisor=supervisor,
    )

    assert recovered["workflow_state"] == "ready"
    assert recovered["reconciled_steps"] == [
        {"step_id": "analyze", "outcome": "succeeded_from_independently_verified_preserved_report"}
    ]
    assert "analyze" in recovered["restored_component_handoffs"]
    analysis_receipt = supervisor.step_receipt(prepared["workflow_id"], "analyze")
    assert analysis_receipt["run_id"] == orphan["run_id"]

    result = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
        supervisor=supervisor,
    )
    assert result["status"] == "completed_independently_verified"
    assert result["completion_verification"]["independently_verified"] is True


def test_goal_cli_exposes_persisted_cancel_and_confirmed_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])
    mythic.main(
        [
            "goal", "cancel", prepared["execution_id"],
            "--reason", "Operator cancels this prepared workflow.",
        ]
    )
    cancelled_output = capsys.readouterr().out
    cancelled, _end = json.JSONDecoder().raw_decode(cancelled_output)
    assert cancelled["workflow_state"] == "cancelled"

    # A separate prepared execution exercises the CLI recovery attestation.
    other_source = tmp_path / "other-local.elf"
    other_source.write_bytes(_minimal_elf64())
    other_goal = create_goal(
        f'Analyze this CTF reverse engineering challenge file "{other_source}" and document evidence.',
        artifact_paths=[other_source],
    )
    other = prepare_goal_execution(other_goal["goal_id"])
    supervisor = WorkflowSupervisor()
    supervisor.approve_workflow(
        other["workflow_id"],
        other["workflow_approval_code"],
        confirm_authorized_lab=False,
    )
    supervisor.claim_step(other["workflow_id"], "preflight")
    mythic.main(
        [
            "goal", "recover", other["execution_id"],
            "--note", "Confirmed prior worker process has stopped.",
            "--confirm-previous-process-stopped",
        ]
    )
    recovered_output = capsys.readouterr().out
    recovered, _end = json.JSONDecoder().raw_decode(recovered_output)
    assert recovered["workflow_state"] == "ready"
    assert recovered["retry_authorized_steps"] == ["preflight"]
    assert recovered["adapter_invoked_during_recovery"] is False


def test_router_web_firmware_goal_runs_through_its_local_read_only_verifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain import ctf_router_web_firmware as firmware

    private = tmp_path / "private-data"
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(private))
    monkeypatch.setattr(firmware, "_run_debugfs", _fake_router_web_debugfs)
    archive = tmp_path / "router_web.zip"
    _make_router_web_archive(archive)
    goal = create_goal(
        f'Analyze the Router Web firmware archive "{archive}" and document static findings.',
        artifact_paths=[archive],
    )

    resolution = resolve_goal(goal["goal_id"])
    assert resolution["status"] == "supported_pending_approval"
    assert resolution["matched_task_class_id"] == "ctf_router_web_firmware_analysis"

    prepared = prepare_goal_execution(goal["goal_id"])
    result = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
    )

    assert result["status"] == "completed_independently_verified"
    assert result["workflow"]["task_class"] == "ctf_router_web_firmware_analysis"
    assert result["completion_verification"]["independently_verified"] is True
    assert result["network_access"] is False
    assert "LOCAL_ONLY_FIXTURE" not in json.dumps(result)


def test_contract_and_scope_tampering_in_workflow_is_detected_before_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mythic_brain.workflow_supervisor import WorkflowSupervisor

    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)
    prepared = prepare_goal_execution(goal["goal_id"])
    supervisor = WorkflowSupervisor()
    original = supervisor.get_workflow(prepared["workflow_id"])
    assert original["task_class"] == "ctf_static_artifact_review"

    # A different approval code is not enough to bind a modified or different workflow.
    other_source = tmp_path / "other-challenge.elf"
    other_source.write_bytes(_minimal_elf64())
    other_goal = create_goal(
        f'Analyze this CTF reverse engineering challenge file "{other_source}" and document evidence.',
        artifact_paths=[other_source],
    )
    other = prepare_goal_execution(other_goal["goal_id"])
    with pytest.raises(GoalExecutionError, match="workflow"):
        run_goal_execution(
            prepared["execution_id"],
            workflow_approval_code=other["workflow_approval_code"],
            confirm_local_read_only=True,
        )


def test_goal_cli_exposes_prepare_and_execution_show_without_leaking_approval_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    goal, _source = _prepare_source_goal(tmp_path, monkeypatch)

    mythic.main(["goal", "prepare", goal["goal_id"]])
    prepared_output = capsys.readouterr().out
    prepared, _end = json.JSONDecoder().raw_decode(prepared_output)
    approval_code = prepared["workflow_approval_code"]
    assert prepared["workflow_state"] == "awaiting_approval"
    assert approval_code

    mythic.main(
        [
            "goal", "run", prepared["execution_id"],
            "--approval-code", approval_code,
            "--confirm-local-read-only",
        ]
    )
    run_output = capsys.readouterr().out
    run_result, _end = json.JSONDecoder().raw_decode(run_output)
    assert run_result["status"] == "completed_independently_verified"
    assert run_result["completion_verification"]["independently_verified"] is True

    mythic.main(["goal", "execution-show", prepared["execution_id"]])
    shown_output = capsys.readouterr().out
    shown, _end = json.JSONDecoder().raw_decode(shown_output)
    assert shown["execution_id"] == prepared["execution_id"]
    assert shown["workflow_state"] == "completed"
    assert shown["completion_verification"]["independently_verified"] is True
    assert "workflow_approval_code" not in shown
    assert approval_code not in shown_output
