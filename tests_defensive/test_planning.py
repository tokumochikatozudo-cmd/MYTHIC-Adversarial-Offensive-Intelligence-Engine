from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from mythic_brain.intake import create_intake
from mythic_brain.planning import (
    PlanError,
    _canonical_digest,
    _validate_task_graph,
    create_plan,
    load_plan,
)


def _make_intake(
    tmp_path: Path,
    *,
    content: str = "# local source code\ndef calculate(value):\n    return value + 1\n",
    instructions: str = "Review the supplied local source code. Static review only; do not execute code.",
    missing: bool = False,
) -> tuple[dict, Path, Path]:
    source = tmp_path / "source.py"
    source.write_text(content, encoding="utf-8")
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("", encoding="utf-8")
    store = tmp_path / "intake-store"
    inputs = [source, manifest]
    if missing:
        inputs.append(tmp_path / "missing" / "required.py")
    record = create_intake(
        inputs,
        instructions=instructions,
        store_root=store,
    )
    return record, store, source


def test_clean_intake_creates_non_executing_plan_preview(tmp_path: Path) -> None:
    intake, intake_store, source = _make_intake(tmp_path)
    plan_store = tmp_path / "plan-store"

    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )

    assert plan["status"] == "proposed_for_human_review"
    assert plan["approval_state"] == "not_approved"
    assert plan["execution_authorized"] is False
    assert plan["readiness"]["substantive_review_ready"] is True
    assert plan["policy"]["no_model_invoked"] is True
    assert plan["policy"]["no_artex_task_created"] is True
    assert all(task["requires_code_execution"] is False for task in plan["tasks"])
    assert all(task["requires_network_access"] is False for task in plan["tasks"])
    assert all(task["requires_source_mutation"] is False for task in plan["tasks"])
    assert source.read_text(encoding="utf-8").startswith("# local source code")
    assert Path(plan["record_path"]).is_file()


def test_incomplete_intake_gates_substantive_tasks(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(tmp_path, missing=True)

    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )

    assert plan["status"] == "needs_operator_review"
    assert plan["readiness"]["operator_disposition_required"] is True
    tasks = {item["task_id"]: item for item in plan["tasks"]}
    assert tasks["P02"]["status"] == "proposed"
    assert tasks["P03"]["status"] == "blocked"
    assert tasks["P05"]["status"] == "blocked"
    assert tasks["P06"]["status"] == "blocked"
    assert (
        "referenced_input_missing" in plan["intake_issues"]
        or intake["status"] == "incomplete"
    )


def test_multi_domain_intake_creates_one_specialist_task_per_domain(
    tmp_path: Path,
) -> None:
    root = tmp_path / "source"
    root.mkdir()
    files = {
        "crypto.py": "# RSA cryptography signature and nonce review\n",
        "program.exe": "not executed; binary metadata only\n",
        "capture.pcap": "packet capture timeline for forensics\n",
        "app.html": "<html>web application authentication</html>\n",
        "dataset.csv": "value,score\n1,2\n",
    }
    for name, content in files.items():
        (root / name).write_text(content, encoding="utf-8")
    (root / "requirements.txt").write_text("", encoding="utf-8")
    intake_store = tmp_path / "intake-store"
    intake = create_intake(
        [root],
        instructions="Review cryptography, programming, web security, data analysis and digital forensics.",
        store_root=intake_store,
    )

    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )

    planned_capabilities = {
        task["capability"] for task in plan["tasks"] if task["task_id"].startswith("D")
    }
    assert "cryptography_review" in planned_capabilities
    assert "language_specific_code_review_and_testing" in planned_capabilities
    assert "digital_evidence_and_timeline_analysis" in planned_capabilities
    assert "secure_web_application_design_review" in planned_capabilities
    assert "data_quality_and_statistical_analysis" in planned_capabilities
    assert len(planned_capabilities) == len(
        [task for task in plan["tasks"] if task["task_id"].startswith("D")]
    )


def test_undetermined_domain_uses_general_review_task(tmp_path: Path) -> None:
    source = tmp_path / "opaque.txt"
    source.write_text(
        "opaque content without a recognizable domain signal", encoding="utf-8"
    )
    intake_store = tmp_path / "intake-store"
    intake = create_intake(
        [source],
        instructions="Please inspect this material.",
        store_root=intake_store,
    )

    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )

    general = next(task for task in plan["tasks"] if task["task_id"] == "D01")
    assert general["capability"] == "general_static_review"
    assert general["status"] == "blocked"
    assert plan["scope"]["primary_domain"] == "undetermined"


def test_dependency_candidates_are_exposed_without_claiming_missing_packages(
    tmp_path: Path,
) -> None:
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.py").write_text("import requests\n", encoding="utf-8")
    (root / "requirements.txt").write_text("urllib3>=2\n", encoding="utf-8")
    store = tmp_path / "intake-store"
    intake = create_intake([root], store_root=store)

    plan = create_plan(
        intake["intake_id"],
        intake_store_root=store,
        plan_store_root=tmp_path / "plan-store",
    )

    dependency_task = next(task for task in plan["tasks"] if task["task_id"] == "P04")
    assert dependency_task["status"] == "blocked"
    assert plan["scope"]["unresolved_dependency_candidates"] == ["requests"]
    assert "not confirmed" in dependency_task["purpose"].lower()


def test_plan_task_graph_is_topologically_ordered_and_bounded(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(tmp_path)
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )
    _validate_task_graph(plan["tasks"])
    assert len(plan["tasks"]) <= 24

    invalid = [
        {
            "task_id": "A01",
            "depends_on": ["B01"],
            "status": "proposed",
            "requires_code_execution": False,
            "requires_network_access": False,
            "requires_source_mutation": False,
        },
        {
            "task_id": "B01",
            "depends_on": [],
            "status": "proposed",
            "requires_code_execution": False,
            "requires_network_access": False,
            "requires_source_mutation": False,
        },
    ]
    with pytest.raises(PlanError, match="topological"):
        _validate_task_graph(invalid)


def test_plan_references_artifact_hashes_not_raw_source_content(tmp_path: Path) -> None:
    secret_like_source = "# local test marker\nVALUE = 'unique-source-content-123'\n"
    intake, intake_store, _ = _make_intake(tmp_path, content=secret_like_source)
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )

    serialized = json.dumps(plan)
    assert "unique-source-content-123" not in serialized
    assert plan["artifact_refs"][0]["sha256"] == intake["artifacts"][0]["sha256"]
    assert plan["artifact_refs"][0]["blob"] == intake["artifacts"][0]["blob"]


def test_plan_includes_preserved_archive_member_provenance(tmp_path: Path) -> None:
    archive = tmp_path / "evidence.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("src/review.py", "# source code\ndef main(): return 0\n")
    intake_store = tmp_path / "intake-store"
    intake = create_intake(
        [archive],
        instructions="Review local source code. Static review only; do not execute code.",
        store_root=intake_store,
    )

    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )

    member_ref = next(
        item for item in plan["artifact_refs"] if item["kind"] == "archive_member"
    )
    member = intake["artifacts"][0]["archive"]["members"][0]
    assert member_ref["relative_path"] == "src/review.py"
    assert member_ref["sha256"] == member["sha256"]


def test_plan_tasks_are_repeatable_for_the_same_intake(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(tmp_path)
    first = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plans-a",
    )
    second = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plans-b",
    )

    assert first["tasks"] == second["tasks"]
    assert first["scope"] == second["scope"]


def test_plan_can_be_resumed_and_source_intake_is_reverified(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(tmp_path)
    plan_store = tmp_path / "plan-store"
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )

    loaded = load_plan(
        plan["plan_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )

    assert loaded["plan_id"] == plan["plan_id"]
    assert loaded["integrity_sha256"] == plan["integrity_sha256"]

    intake_path = Path(intake["record_path"])
    altered = json.loads(intake_path.read_text(encoding="utf-8"))
    altered["status"] = "approved"
    intake_path.write_text(json.dumps(altered), encoding="utf-8")
    with pytest.raises(PlanError, match="source intake could not be re-verified"):
        load_plan(
            plan["plan_id"],
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        )


def test_plan_record_tampering_is_rejected(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(tmp_path)
    plan_store = tmp_path / "plan-store"
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )
    record_path = Path(plan["record_path"])
    tampered = json.loads(record_path.read_text(encoding="utf-8"))
    tampered["execution_authorized"] = True
    record_path.write_text(json.dumps(tampered), encoding="utf-8")

    with pytest.raises(PlanError, match="integrity"):
        load_plan(
            plan["plan_id"],
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        )


def test_rehashed_plan_cannot_add_execution_to_a_task(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(tmp_path)
    plan_store = tmp_path / "plan-store"
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )
    record_path = Path(plan["record_path"])
    altered = json.loads(record_path.read_text(encoding="utf-8"))
    altered["tasks"][0]["requires_code_execution"] = True
    altered["integrity_sha256"] = _canonical_digest(altered)
    record_path.write_text(json.dumps(altered), encoding="utf-8")

    with pytest.raises(PlanError, match="violates the non-executing"):
        load_plan(
            plan["plan_id"],
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        )


def test_plan_resume_rechecks_preserved_intake_blobs(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(tmp_path)
    plan_store = tmp_path / "plan-store"
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )
    blob = intake_store / intake["artifacts"][0]["blob"]
    blob.write_text("changed after plan creation", encoding="utf-8")

    with pytest.raises(PlanError, match="source intake could not be re-verified"):
        load_plan(
            plan["plan_id"],
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        )


def test_invalid_or_network_plan_store_is_rejected(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(tmp_path)
    with pytest.raises(PlanError, match="local path"):
        create_plan(
            intake["intake_id"],
            intake_store_root=intake_store,
            plan_store_root=Path(r"\\server\share\plans"),
        )

    with pytest.raises(PlanError, match="invalid plan ID"):
        load_plan("../outside")


def test_instruction_conflicts_remain_explicit_operator_gates(tmp_path: Path) -> None:
    intake, intake_store, _ = _make_intake(
        tmp_path,
        instructions="Offline review only; network access is required. Do not execute code.",
    )
    assert intake["status"] == "incomplete"
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )

    assert plan["status"] == "needs_operator_review"
    assert plan["instruction_conflicts"]
    assert plan["readiness"]["substantive_review_ready"] is False
