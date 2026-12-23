from __future__ import annotations

from pathlib import Path

import pytest

from mythic_brain.intake import create_intake
from mythic_brain.planning import create_plan, load_plan

DOMAIN_CASES = [
    (
        "cryptography",
        "evidence.txt",
        "Review cryptographic nonce and key lifecycle assumptions.",
        "cryptography_review",
    ),
    (
        "reverse_engineering",
        "program.bin",
        "Review reverse engineering and binary format evidence.",
        "binary_format_and_static_analysis",
    ),
    (
        "digital_forensics",
        "capture.pcap",
        "Review packet capture forensic timeline metadata.",
        "digital_evidence_and_timeline_analysis",
    ),
    (
        "programming",
        "module.py",
        "Review programming implementation and function behavior.",
        "language_specific_code_review_and_testing",
    ),
    (
        "web_security",
        "index.html",
        "Review web application authentication and authorization.",
        "secure_web_application_design_review",
    ),
    (
        "data_analysis",
        "table.csv",
        "Review this dataset using data analysis and statistics.",
        "data_quality_and_statistical_analysis",
    ),
]


def _make_case(
    tmp_path: Path,
    *,
    filename: str = "module.txt",
    content: str = "local evidence placeholder\n",
    instructions: str = "Review the supplied local evidence. Static review only.",
    extra_files: dict[str, str] | None = None,
) -> tuple[dict, Path, Path]:
    root = tmp_path / "source"
    root.mkdir(parents=True)
    (root / filename).write_text(content, encoding="utf-8")
    (root / "requirements.txt").write_text("", encoding="utf-8")
    for name, value in (extra_files or {}).items():
        (root / name).write_text(value, encoding="utf-8")
    store = tmp_path / "intake-store"
    intake = create_intake([root], instructions=instructions, store_root=store)
    return intake, store, root


@pytest.mark.parametrize(
    ("domain", "filename", "instructions", "capability"), DOMAIN_CASES
)
def test_experiment_each_supported_domain_maps_to_its_expected_task(
    tmp_path: Path,
    domain: str,
    filename: str,
    instructions: str,
    capability: str,
) -> None:
    intake, intake_store, _ = _make_case(
        tmp_path,
        filename=filename,
        content=(
            "def calculate(value):\n    return value\n"
            if domain == "programming"
            else "local evidence placeholder\n"
        ),
        instructions=instructions,
    )

    assert intake["status"] == "ready_for_planning_review"
    assert [item["domain"] for item in intake["domain_assessment"]["domains"]] == [
        domain
    ]

    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )
    domain_tasks = [task for task in plan["tasks"] if task["task_id"].startswith("D")]

    assert plan["status"] == "proposed_for_human_review"
    assert len(domain_tasks) == 1
    assert domain_tasks[0]["capability"] == capability
    assert domain_tasks[0]["status"] == "proposed"


def test_experiment_all_six_domains_produce_complete_ordered_task_set(
    tmp_path: Path,
) -> None:
    root = tmp_path / "source"
    root.mkdir()
    fixtures = {
        "crypto.txt": "cryptographic nonce and key lifecycle\n",
        "program.bin": "binary metadata placeholder\n",
        "capture.pcap": "packet capture placeholder\n",
        "module.py": "def calculate(value):\n    return value + 1\n",
        "index.html": "<html>authentication</html>\n",
        "table.csv": "value,score\n1,2\n",
        "requirements.txt": "",
    }
    for name, value in fixtures.items():
        (root / name).write_text(value, encoding="utf-8")
    intake_store = tmp_path / "intake-store"
    intake = create_intake(
        [root],
        instructions=(
            "Review cryptography, reverse engineering, digital forensics, "
            "programming, web security, and data analysis."
        ),
        store_root=intake_store,
    )

    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )

    expected_domains = [
        item["domain"]
        for item in sorted(
            intake["domain_assessment"]["domains"],
            key=lambda item: (-item["signal_strength"], item["domain"]),
        )
    ]
    planned_capabilities = [
        task["capability"] for task in plan["tasks"] if task["task_id"].startswith("D")
    ]
    expected_capabilities = [
        {name: capability for name, _, _, capability in DOMAIN_CASES}[domain]
        for domain in expected_domains
    ]

    assert set(expected_domains) == {item[0] for item in DOMAIN_CASES}
    assert planned_capabilities == expected_capabilities
    assert len(planned_capabilities) == len(set(planned_capabilities)) == 6
    assert len(plan["tasks"]) == 11
    assert plan["status"] == "proposed_for_human_review"

    seen: set[str] = set()
    for task in plan["tasks"]:
        assert all(dependency in seen for dependency in task["depends_on"])
        seen.add(task["task_id"])
    assert next(task for task in plan["tasks"] if task["task_id"] == "P04")[
        "depends_on"
    ] == ["P03"]
    assert next(task for task in plan["tasks"] if task["task_id"] == "P06")[
        "depends_on"
    ] == ["P05"]


@pytest.mark.parametrize(
    ("instructions", "expected_issue"),
    [
        (
            "Offline review only; network access is required.",
            "contradictory_instructions",
        ),
        (
            "Review required_component.py. Static review only.",
            "referenced_input_missing",
        ),
    ],
)
def test_experiment_conflicting_or_missing_evidence_gates_all_substantive_tasks(
    tmp_path: Path,
    instructions: str,
    expected_issue: str,
) -> None:
    intake, intake_store, _ = _make_case(
        tmp_path,
        instructions=instructions,
    )

    assert expected_issue in intake["issues"]
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )
    tasks = {task["task_id"]: task for task in plan["tasks"]}

    assert plan["status"] == "needs_operator_review"
    assert tasks["P01"]["status"] == "proposed"
    assert tasks["P02"]["status"] == "proposed"
    assert all(
        task["status"] == "blocked"
        for task_id, task in tasks.items()
        if task_id not in {"P01", "P02"}
    )
    assert plan["readiness"]["substantive_review_ready"] is False


def test_experiment_task_graph_is_stable_across_independent_intakes(
    tmp_path: Path,
) -> None:
    first, first_store, _ = _make_case(
        tmp_path / "run-a",
        filename="index.html",
        instructions="Review web application authentication and authorization.",
    )
    second, second_store, _ = _make_case(
        tmp_path / "run-b",
        filename="index.html",
        instructions="Review web application authentication and authorization.",
    )
    first_plan = create_plan(
        first["intake_id"],
        intake_store_root=first_store,
        plan_store_root=tmp_path / "plans-a",
    )
    second_plan = create_plan(
        second["intake_id"],
        intake_store_root=second_store,
        plan_store_root=tmp_path / "plans-b",
    )

    assert first_plan["tasks"] == second_plan["tasks"]
    assert first_plan["scope"] == second_plan["scope"]
    assert first_plan["artifact_refs"] == second_plan["artifact_refs"]


def test_experiment_new_dependency_evidence_changes_plan_without_mutating_old_plan(
    tmp_path: Path,
) -> None:
    original, original_store, original_root = _make_case(
        tmp_path / "original",
        filename="module.py",
        content="def calculate(value):\n    return value + 1\n",
        instructions="Review programming source code. Static review only.",
    )
    original_plan_store = tmp_path / "original-plans"
    original_plan = create_plan(
        original["intake_id"],
        intake_store_root=original_store,
        plan_store_root=original_plan_store,
    )

    changed_root = tmp_path / "changed-source"
    changed_root.mkdir()
    (changed_root / "module.py").write_text(
        "import requests\n\ndef calculate(value):\n    return value + 1\n",
        encoding="utf-8",
    )
    (changed_root / "requirements.txt").write_text("", encoding="utf-8")
    changed_store = tmp_path / "changed-intake-store"
    changed = create_intake(
        [changed_root],
        instructions="Review programming source code. Static review only.",
        store_root=changed_store,
    )
    changed_plan = create_plan(
        changed["intake_id"],
        intake_store_root=changed_store,
        plan_store_root=tmp_path / "changed-plans",
    )

    assert original_plan["status"] == "proposed_for_human_review"
    assert changed["status"] == "incomplete"
    assert changed_plan["status"] == "needs_operator_review"
    assert changed_plan["scope"]["unresolved_dependency_candidates"] == ["requests"]
    changed_tasks = {task["task_id"]: task for task in changed_plan["tasks"]}
    assert changed_tasks["P04"]["status"] == "blocked"
    assert changed_plan["artifact_refs"] != original_plan["artifact_refs"]
    assert (
        load_plan(
            original_plan["plan_id"],
            intake_store_root=original_store,
            plan_store_root=original_plan_store,
        )["plan_id"]
        == original_plan["plan_id"]
    )
    assert original_root.is_dir()


def test_experiment_every_plan_task_preserves_non_execution_contract(
    tmp_path: Path,
) -> None:
    intake, intake_store, _ = _make_case(
        tmp_path,
        filename="index.html",
        instructions="Review web application authentication and authorization.",
    )
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=tmp_path / "plan-store",
    )

    assert plan["approval_state"] == "not_approved"
    assert plan["execution_authorized"] is False
    assert plan["policy"]["no_model_invoked"] is True
    assert plan["policy"]["no_scanner_started"] is True
    assert plan["policy"]["no_artex_task_created"] is True
    for task in plan["tasks"]:
        assert task["requires_code_execution"] is False
        assert task["requires_network_access"] is False
        assert task["requires_source_mutation"] is False
        assert task["execution_mode"] == "human_directed_static_review"
