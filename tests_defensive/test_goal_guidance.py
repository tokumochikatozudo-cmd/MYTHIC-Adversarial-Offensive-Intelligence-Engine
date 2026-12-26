from __future__ import annotations

import struct
import sys
import zipfile
from pathlib import Path

import mythic
from mythic_brain import ctf_router_web_firmware as router_web
from mythic_brain.goal_guidance import run_guided_goal
from mythic_brain.goal_interface import create_goal
from mythic_brain.goal_execution import load_goal_execution
from mythic_brain.workflow_supervisor import WorkflowSupervisor


def _minimal_elf64() -> bytes:
    ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    return struct.pack(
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


def _make_router_web_archive(path: Path) -> None:
    rootfs = bytearray(2048)
    rootfs[1080:1082] = b"\x53\xef"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("router_web/rootfs.ext2", bytes(rootfs))
        archive.writestr(
            "router_web/versatile-pb.dtb", bytes.fromhex("d00dfeed") + b"fixture"
        )
        archive.writestr("router_web/zImage", b"kernel-fixture")
        archive.writestr(
            "router_web/run.sh", "#!/bin/sh\nqemu-system-arm -M versatilepb\n"
        )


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
    raise AssertionError(f"unexpected read-only debugfs command: {command}")


def _goal(tmp_path: Path, monkeypatch) -> tuple[dict, Path, bytes]:
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(tmp_path / "private-data"))
    source = tmp_path / "challenge.elf"
    source_bytes = _minimal_elf64()
    source.write_bytes(source_bytes)
    goal = create_goal(
        f'Analyze this CTF reverse engineering challenge file "{source}" and document evidence.',
        artifact_paths=[source],
    )
    return goal, source, source_bytes


def test_guided_goal_requires_plain_language_approval_and_keeps_codes_hidden(
    tmp_path: Path, monkeypatch
) -> None:
    goal, _source, _source_bytes = _goal(tmp_path, monkeypatch)
    supervisor = WorkflowSupervisor()
    reviewed: list[dict] = []

    result = run_guided_goal(
        goal["goal_id"],
        approve=lambda summary: reviewed.append(summary) or False,
        supervisor=supervisor,
    )

    assert result["status"] == "approval_declined"
    assert result["execution_started"] is False
    assert result["network_access"] is False
    assert reviewed[0]["task_type"] == "Offline challenge-file analysis"
    assert reviewed[0]["input_files"] == [{"name": "challenge.elf", "size_bytes": len(_source_bytes)}]
    assert reviewed[0]["steps"] == [
        "Check the supplied files and safety limits",
        "Run the registered offline analysis",
        "Independently verify the saved report",
    ]
    assert reviewed[0]["boundaries"] == {
        "local_files_only": True,
        "read_only": True,
        "network_access": False,
        "source_files_modified": False,
        "supplied_code_executed": False,
    }

    execution = load_goal_execution(result["execution_id"], supervisor=supervisor)
    assert execution["workflow_state"] == "awaiting_approval"
    assert execution["execution_started"] is False
    assert all(step["state"] == "pending" for step in execution["workflow_steps"])
    assert "workflow_approval_code" not in result


def test_guided_goal_runs_the_real_workflow_and_reports_each_verified_step(
    tmp_path: Path, monkeypatch
) -> None:
    goal, source, original_source = _goal(tmp_path, monkeypatch)
    supervisor = WorkflowSupervisor()
    reviewed: list[dict] = []
    progress: list[dict] = []

    result = run_guided_goal(
        goal["goal_id"],
        approve=lambda summary: reviewed.append(summary) or True,
        progress=progress.append,
        supervisor=supervisor,
    )

    assert reviewed
    assert result["status"] == "completed_independently_verified"
    assert result["workflow_state"] == "completed"
    assert result["completion_verification"]["independently_verified"] is True
    assert result["network_access"] is False
    assert result["source_mutation"] is False
    assert result["code_execution_of_supplied_artifacts"] is False
    assert result["report_path"]
    assert Path(result["report_path"]).is_file()
    assert source.read_bytes() == original_source

    completed_steps = {
        event["step"]
        for event in progress
        if event.get("event") == "step_state" and event.get("state") == "succeeded"
    }
    assert completed_steps == {
        "Check the supplied files and safety limits",
        "Run the registered offline analysis",
        "Independently verify the saved report",
    }
    assert any(event.get("event") == "approved" for event in progress)
    assert "workflow_approval_code" not in str(result)


def test_guided_router_web_profile_runs_and_verifies_without_booting_firmware(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(tmp_path / "private-data"))
    monkeypatch.setattr(router_web, "_run_debugfs", _fake_router_web_debugfs)
    archive = tmp_path / "router_web.zip"
    _make_router_web_archive(archive)
    goal = create_goal(
        f'Analyze the Router Web firmware archive "{archive}" and document static findings.',
        artifact_paths=[archive],
    )
    reviewed: list[dict] = []
    progress: list[dict] = []

    result = run_guided_goal(
        goal["goal_id"],
        approve=lambda summary: reviewed.append(summary) or True,
        progress=progress.append,
    )

    assert result["status"] == "completed_independently_verified"
    assert reviewed[0]["task_type"] == "Offline Router Web firmware analysis"
    assert reviewed[0]["boundaries"]["network_access"] is False
    assert result["network_access"] is False
    assert result["completion_verification"]["independently_verified"] is True
    assert result["workflow_state"] == "completed"
    assert {
        event["step"]
        for event in progress
        if event.get("event") == "step_state" and event.get("state") == "succeeded"
    } == {
        "Check the supplied files and safety limits",
        "Run the registered offline analysis",
        "Independently verify the saved report",
    }
    assert "LOCAL_ONLY_FIXTURE" not in str(result)


def test_guided_goal_rechecks_completed_result_without_requiring_new_approval(
    tmp_path: Path, monkeypatch
) -> None:
    goal, _source, _original_source = _goal(tmp_path, monkeypatch)
    supervisor = WorkflowSupervisor()

    first = run_guided_goal(
        goal["goal_id"],
        approve=lambda _summary: True,
        supervisor=supervisor,
    )
    assert first["status"] == "completed_independently_verified"

    def unexpected_approval(_summary: dict) -> bool:
        raise AssertionError("an already-completed workflow must not request new execution approval")

    repeated = run_guided_goal(
        goal["goal_id"],
        approve=unexpected_approval,
        supervisor=supervisor,
    )

    assert repeated["status"] == "already_completed_independently_verified"
    assert repeated["workflow_state"] == "completed"
    assert repeated["completion_verification"]["independently_verified"] is True
    assert "No new analysis step was started" in repeated["message"]


def test_guided_goal_does_not_replay_an_interrupted_workflow_without_recovery(
    tmp_path: Path, monkeypatch
) -> None:
    goal, _source, _original_source = _goal(tmp_path, monkeypatch)
    supervisor = WorkflowSupervisor()
    from mythic_brain.goal_execution import prepare_goal_execution

    prepared = prepare_goal_execution(goal["goal_id"], supervisor=supervisor)
    supervisor.approve_workflow(
        prepared["workflow_id"],
        prepared["workflow_approval_code"],
        confirm_authorized_lab=False,
    )
    supervisor.claim_step(prepared["workflow_id"], "preflight")
    approval_calls: list[dict] = []

    result = run_guided_goal(
        goal["goal_id"],
        approve=lambda summary: approval_calls.append(summary) or True,
        supervisor=supervisor,
    )

    assert result["status"] == "needs_recovery_review"
    assert result["workflow_state"] == "running"
    assert result["execution_started"] is True
    assert result["network_access"] is False
    assert approval_calls == []
    details = supervisor.get_workflow(prepared["workflow_id"])
    assert next(step for step in details["steps"] if step["step_id"] == "preflight")["state"] == "running"


def test_guided_goal_does_not_prepare_an_unsupported_request(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(tmp_path / "private-data"))
    goal = create_goal("Build a new desktop calendar application with reminders.")
    approval_calls: list[dict] = []

    result = run_guided_goal(
        goal["goal_id"],
        approve=lambda summary: approval_calls.append(summary) or True,
    )

    assert result["status"] == "not_runnable"
    assert result["execution_started"] is False
    assert result["network_access"] is False
    assert approval_calls == []
    assert result["resolution_status"] in {
        "unsupported",
        "planner_only",
        "contract_only_unimplemented",
        "no_executable_adapter",
    }


def test_interactive_console_completes_supported_goal_without_showing_internal_ids(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    source = tmp_path / "challenge.elf"
    original_source = _minimal_elf64()
    source.write_bytes(original_source)
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(tmp_path / "private-data"))
    commands = iter(
        [
            f'Analyze this CTF reverse engineering challenge file "{source}" and document evidence.',
            "NO",
            f'Analyze this CTF reverse engineering challenge file "{source}" and document evidence.',
            "YES",
            "exit",
        ]
    )
    prompts: list[str] = []

    def fake_input(prompt: str) -> str:
        prompts.append(prompt)
        return next(commands)

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(sys, "argv", ["mythic.py", "agent"])

    mythic.main()

    output = capsys.readouterr().out
    assert "Ready. Describe the result you need in everyday language." in output
    assert "Local reasoning backend" not in output
    assert "orchestrate adapter-catalog" not in output
    assert any("Start this exact analysis? Type YES to approve" in prompt for prompt in prompts)
    assert "Check the supplied files and safety limits — complete" in output
    assert "Run the registered offline analysis — complete" in output
    assert "Independently verify the saved report — complete" in output
    assert "Cancelled. No analysis step was started." in output
    assert "The local analysis finished, and its report passed independent verification." in output
    assert sum("Start this exact analysis? Type YES to approve" in prompt for prompt in prompts) == 2
    assert "goal-" not in output
    assert "execution-" not in output
    assert "workflow_approval_code" not in output
    assert "does not prove that a remote challenge or broader objective is solved" in output
    assert source.read_bytes() == original_source
