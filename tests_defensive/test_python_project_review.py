from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

import mythic
import pytest

from mythic_brain.capability_resolver import resolve_goal
from mythic_brain.goal_execution import (
    prepare_goal_execution,
    recover_goal_execution,
    run_goal_execution,
)
from mythic_brain.goal_guidance import run_guided_goal
from mythic_brain.goal_interface import create_goal
from mythic_brain.python_project_review import (
    PythonProjectReviewError,
    analyze_python_project_review,
    verify_python_project_review,
)
from mythic_brain.workflow_supervisor import WorkflowSupervisor


def _project(tmp_path: Path, monkeypatch) -> tuple[dict, Path, Path, dict[str, bytes]]:
    private = tmp_path / "private-data"
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(private))
    project = tmp_path / "python-project"
    project.mkdir()
    sentinel = tmp_path / "project-code-was-executed.txt"
    app = (
        "import pickle\n"
        "import requests\n"
        "import subprocess\n"
        "from pathlib import Path\n"
        "\n"
        "TOKEN = 'STATIC_REVIEW_MUST_NOT_COPY_LITERAL'\n"
        "def evaluate(value):\n"
        "    return eval(value)\n"
        "\n"
        "def invoke(command):\n"
        "    return subprocess.run(command, shell=True)\n"
        "\n"
        "def fetch(url):\n"
        "    return requests.get(url, verify=False)\n"
        "\n"
        "def restore(payload):\n"
        "    return pickle.loads(payload)\n"
        f"\nPath({str(sentinel)!r}).write_text('executed', encoding='utf-8')\n"
    ).encode("utf-8")
    helper = (
        "def normalize_name(value: str) -> str:\n"
        "    return value.strip().casefold()\n"
    ).encode("utf-8")
    (project / "app.py").write_bytes(app)
    (project / "helper.py").write_bytes(helper)
    (project / "pyproject.toml").write_text(
        '[project]\nname = "fixture-project"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    goal = create_goal(
        "Please review this Python project defensively and report static source evidence.",
        artifact_paths=[project],
    )
    return goal, project, sentinel, {"app.py": app, "helper.py": helper}


def test_resolver_and_guided_workflow_review_preserved_python_sources_end_to_end(
    tmp_path: Path, monkeypatch
) -> None:
    goal, project, sentinel, original = _project(tmp_path, monkeypatch)
    resolution = resolve_goal(goal["goal_id"])

    assert resolution["status"] == "supported_pending_approval"
    assert resolution["matched_task_class_id"] == "python_project_static_review"
    assert resolution["adapter"]["execution_kind"] == "python_project_review_workflow"
    assert resolution["execution"]["execution_started"] is False
    assert resolution["execution"]["network_access"] is False

    progress: list[dict] = []
    reviewed: list[dict] = []
    supervisor = WorkflowSupervisor()
    result = run_guided_goal(
        goal["goal_id"],
        approve=lambda summary: reviewed.append(summary) or True,
        progress=progress.append,
        supervisor=supervisor,
    )

    assert result["status"] == "completed_independently_verified"
    assert result["workflow_state"] == "completed"
    assert result["completion_verification"]["independently_verified"] is True
    assert reviewed[0]["task_type"] == "Offline Python project defensive review"
    assert reviewed[0]["boundaries"] == {
        "local_files_only": True,
        "read_only": True,
        "network_access": False,
        "source_files_modified": False,
        "supplied_code_executed": False,
    }
    assert not sentinel.exists()
    assert (project / "app.py").read_bytes() == original["app.py"]
    assert (project / "helper.py").read_bytes() == original["helper.py"]

    succeeded = {
        event["step"]
        for event in progress
        if event.get("event") == "step_state" and event.get("state") == "succeeded"
    }
    assert succeeded == {
        "Check the supplied files and safety limits",
        "Run the registered offline analysis",
        "Independently verify the saved report",
    }

    report_path = Path(result["report_path"])
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["policy"] == {
        "network_access": False,
        "source_mutation": False,
        "project_code_executed": False,
        "project_code_imported": False,
        "dynamic_testing": False,
        "scanner": "stdlib_ast_only",
    }
    assert report["scanner"]["scanned_files"] == 2
    assert report["scanner"]["finding_count"] == 4
    assert {item["evidence"]["source_id"] for item in report["scanner"]["findings"]} == {
        "PY-DYNAMIC-EVAL",
        "PY-SUBPROCESS-SHELL-TRUE",
        "PY-TLS-VERIFY-FALSE",
        "PY-UNSAFE-PICKLE",
    }
    assert all(item["human_review_status"] == "pending" for item in report["scanner"]["findings"])
    assert all(item["evidence"]["line_start"] > 0 for item in report["scanner"]["findings"])
    serialized = json.dumps(report)
    assert "STATIC_REVIEW_MUST_NOT_COPY_LITERAL" not in serialized
    assert "Path(" not in serialized
    assert result["analysis_summary"]["scanned_files"] == 2
    assert result["analysis_summary"]["finding_count"] == 4
    assert result["analysis_summary"]["human_review_required"] is True
    assert result["analysis_summary"]["intake_advisories"] == [
        "python_import_dependencies_not_declared"
    ]

    verification = verify_python_project_review(result["workflow_id"])
    assert verification["status"] == "independently_verified_python_source_review"
    assert verification["independent_reproduction_valid"] is True
    assert verification["source_artifacts_valid"] is True
    assert verification["project_code_executed"] is False


def test_declined_python_review_stays_awaiting_approval_and_starts_no_steps(
    tmp_path: Path, monkeypatch
) -> None:
    goal, _project_path, sentinel, _original = _project(tmp_path, monkeypatch)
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
    assert reviewed[0]["task_type"] == "Offline Python project defensive review"
    details = supervisor.get_workflow(result["workflow_id"])
    assert details["state"] == "awaiting_approval"
    assert all(step["state"] == "pending" for step in details["steps"])
    assert not sentinel.exists()


def test_python_preflight_failure_does_not_leave_a_preparing_execution_intent(
    tmp_path: Path, monkeypatch
) -> None:
    goal, _project_path, _sentinel, _original = _project(tmp_path, monkeypatch)
    from mythic_brain import python_project_review

    def fail_preflight(_intake_id: str, _plan_id: str) -> dict:
        raise PythonProjectReviewError("fixture source blob changed before preparation")

    monkeypatch.setattr(
        python_project_review, "preflight_python_project_review", fail_preflight
    )
    with pytest.raises(
        PythonProjectReviewError,
        match="fixture source blob changed before preparation",
    ):
        prepare_goal_execution(goal["goal_id"], supervisor=WorkflowSupervisor())

    intent_records = (
        tmp_path / "private-data" / "goals" / "executions" / "records"
    )
    assert not intent_records.exists() or not list(
        intent_records.glob("execution-intent-*.json")
    )


def test_python_archive_member_is_scanned_from_preserved_blob_without_extraction(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(tmp_path / "private-data"))
    archive = tmp_path / "project-source.zip"
    source = b"def safe(value):\n    return eval(value)\n"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
        output.writestr("project/app.py", source)

    goal = create_goal(
        f'Review this Python project archive "{archive}" for defensive static issues.',
        artifact_paths=[archive],
    )
    resolution = resolve_goal(goal["goal_id"])
    assert resolution["matched_task_class_id"] == "python_project_static_review"

    result = run_guided_goal(goal["goal_id"], approve=lambda _summary: True)
    assert result["status"] == "completed_independently_verified"
    report = json.loads(Path(result["report_path"]).read_text(encoding="utf-8"))
    assert report["scanner"]["finding_count"] == 1
    assert report["input_coverage"]["preserved_archive_member_count"] == 1
    assert report["intake_advisories"] == ["dependency_manifest_not_detected"]
    assert report["scanner"]["findings"][0]["evidence"]["path"] == (
        "project-source.zip!/project/app.py"
    )
    assert not (tmp_path / "project" / "app.py").exists()


def test_guided_python_project_review_honors_declared_source_encoding(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(tmp_path / "private-data"))
    project = tmp_path / "latin1-project"
    project.mkdir()
    source = (
        b"# -*- coding: latin-1 -*-\n"
        b"caf\xe9 = 'cr\xe8me'\n"
        b"def evaluate(value):\n"
        b"    return eval(value)\n"
    )
    (project / "cafe.py").write_bytes(source)

    goal = create_goal(
        "Review this Python project defensively and identify risky source patterns.",
        artifact_paths=[project],
    )
    result = run_guided_goal(goal["goal_id"], approve=lambda _summary: True)

    assert result["status"] == "completed_independently_verified"
    report = json.loads(Path(result["report_path"]).read_text(encoding="utf-8"))
    assert report["scanner"]["status"] == "completed"
    assert report["scanner"]["scanned_files"] == 1
    assert report["scanner"]["parse_errors"] == 0
    assert report["scanner"]["finding_count"] == 1
    assert report["scanner"]["findings"][0]["evidence"]["source_id"] == (
        "PY-DYNAMIC-EVAL"
    )

    verification = verify_python_project_review(result["workflow_id"])
    assert verification["independent_reproduction_valid"] is True


def test_python_project_report_tampering_fails_independent_reproduction(
    tmp_path: Path, monkeypatch
) -> None:
    goal, _project_path, _sentinel, _original = _project(tmp_path, monkeypatch)
    result = run_guided_goal(goal["goal_id"], approve=lambda _summary: True)
    report_path = Path(result["report_path"])
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["scanner"]["findings"].clear()
    report_path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(PythonProjectReviewError, match="differs from independent AST reproduction"):
        verify_python_project_review(result["workflow_id"])


def test_recovery_reconciles_orphan_python_report_only_after_independent_verification(
    tmp_path: Path, monkeypatch
) -> None:
    goal, _project_path, _sentinel, _original = _project(tmp_path, monkeypatch)
    supervisor = WorkflowSupervisor()
    prepared = prepare_goal_execution(goal["goal_id"], supervisor=supervisor)
    supervisor.approve_workflow(
        prepared["workflow_id"],
        prepared["workflow_approval_code"],
        confirm_authorized_lab=False,
    )
    preflight_claim = supervisor.claim_step(prepared["workflow_id"], "preflight")
    from mythic_brain.python_project_review import preflight_python_project_review

    contract = supervisor.task_contract(prepared["workflow_id"])
    intake_id = contract["inputs"]["intake_id"]
    plan_id = contract["inputs"]["planning_preview_id"]
    preflight = preflight_python_project_review(intake_id, plan_id)
    import hashlib

    digest = hashlib.sha256(
        json.dumps(preflight, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    supervisor.complete_step(
        prepared["workflow_id"],
        "preflight",
        preflight_claim["lease_token"],
        output_sha256=digest,
        receipt={
            "schema_version": 1,
            "adapter_id": "python_project_static_review_preflight",
            "adapter_version": 1,
            "output_sha256": digest,
            "output_ref": f"sha256:{digest}",
        },
    )
    supervisor.record_component_handoff(
        prepared["workflow_id"],
        "intake",
        "python_source_review_adapter",
        artifact_sha256=digest,
        artifact_kind="preflight_manifest",
        trust_state="source_provenance_preserved",
        step_id="preflight",
    )
    analyze_claim = supervisor.claim_step(prepared["workflow_id"], "analyze")
    analysis = analyze_python_project_review(intake_id, plan_id, prepared["workflow_id"])
    assert Path(analysis["report_path"]).is_file()
    assert analyze_claim["step_id"] == "analyze"

    recovered = recover_goal_execution(
        prepared["execution_id"],
        note="Confirmed the previous Python source review worker stopped after writing its report.",
        confirm_previous_process_stopped=True,
        supervisor=supervisor,
    )

    assert recovered["workflow_state"] == "ready"
    assert recovered["reconciled_steps"] == [
        {"step_id": "analyze", "outcome": "succeeded_from_independently_verified_preserved_report"}
    ]
    assert "analyze" in recovered["restored_component_handoffs"]
    receipt = supervisor.step_receipt(prepared["workflow_id"], "analyze")
    assert receipt["output_sha256"] == analysis["report_sha256"]

    result = run_goal_execution(
        prepared["execution_id"],
        workflow_approval_code=prepared["workflow_approval_code"],
        confirm_local_read_only=True,
        supervisor=supervisor,
    )
    assert result["status"] == "completed_independently_verified"
    assert result["completion_verification"]["independently_verified"] is True


def test_completed_python_review_reuse_rechecks_saved_report_without_reapproval(
    tmp_path: Path, monkeypatch
) -> None:
    goal, _project_path, _sentinel, _original = _project(tmp_path, monkeypatch)
    supervisor = WorkflowSupervisor()
    initial = run_guided_goal(
        goal["goal_id"],
        approve=lambda _summary: True,
        supervisor=supervisor,
    )
    assert initial["status"] == "completed_independently_verified"

    def unexpected_approval(_summary: dict) -> bool:
        raise AssertionError("completed Python review must not request execution approval again")

    repeated = run_guided_goal(
        goal["goal_id"],
        approve=unexpected_approval,
        supervisor=supervisor,
    )
    assert repeated["status"] == "already_completed_independently_verified"
    assert repeated["completion_verification"]["independently_verified"] is True
    assert repeated["analysis_summary"]["finding_count"] == 4
    assert repeated["report_path"] == initial["report_path"]


def test_mythic_console_guides_an_ordinary_python_project_request(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    goal, project, _sentinel, _original = _project(tmp_path, monkeypatch)
    # The console creates its own goal from the natural-language path request.
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(tmp_path / "console-private-data"))
    prompts: list[str] = []
    commands = iter(
        [
            f'Review this Python project defensively: "{project}"',
            "YES",
            "exit",
        ]
    )

    def fake_input(prompt: str) -> str:
        prompts.append(prompt)
        return next(commands)

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(sys, "argv", ["mythic.py", "agent"])

    mythic.main()

    output = capsys.readouterr().out
    assert "Offline Python project defensive review" in output
    assert "The local analysis finished, and its report passed independent verification." in output
    assert "Static pattern matches requiring human review: 4." in output
    assert "not confirmed vulnerabilities" in output
    assert "workflow_approval_code" not in output
    assert "execution-" not in output
    assert "goal-" not in output
    assert any("Start this exact analysis? Type YES to approve" in prompt for prompt in prompts)
