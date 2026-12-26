from __future__ import annotations

from pathlib import Path

from mythic_brain.solver_generalization import run_solver_generalization_benchmark


def test_frozen_solver_generalization_benchmark_scores_supported_families(
    tmp_path: Path,
) -> None:
    report = run_solver_generalization_benchmark(
        repo_root=tmp_path,
        include_external_projects=False,
    )

    assert report["completed"] is True
    assert report["benchmark_version"] == "1.1.0"
    assert len(report["dataset"]["sha256"]) == 64
    assert "first_party_worktree_dirty" in report["environment"]
    assert "submodule_revisions" in report["environment"]

    python_ast = report["scored_results"]["python_ast"]
    assert python_ast["cases"] == 17
    assert python_ast["scored_positive_cases"] == 10
    assert python_ast["known_unsupported_cases"] == 1
    assert python_ast["precision"] == 1.0
    assert python_ast["recall"] == 1.0
    assert python_ast["f1"] == 1.0
    assert python_ast["negative_case_false_positive_rate"] == 0.0
    assert python_ast["known_unsupported_abstention_rate"] == 1.0
    assert python_ast["policy"] == {
        "source_execution": False,
        "imports_performed": False,
        "network_access": False,
        "source_mutation": False,
    }

    encoding = report["scored_results"]["text_encoding"]
    assert encoding["supported_transform_cases"] == 8
    assert encoding["supported_transform_detected"] == 8
    assert encoding["supported_transform_recall"] == 1.0
    assert encoding["negative_control_false_positive_rate"] == 0.0
    assert encoding["known_unsupported_abstention_rate"] == 1.0
    assert all(item["decoded_content_stored"] is False for item in encoding["per_case"])

    artifacts = report["scored_results"]["ctf_artifact_triage"]
    assert artifacts["cases"] == 15
    assert artifacts["format_accuracy"] == 1.0
    assert artifacts["source_files_unchanged"] is True
    assert artifacts["execution_policy"]["network_access"] is False
    assert artifacts["execution_policy"]["artifact_execution"] is False
    assert artifacts["guided_workflow"]["report_independently_verified"] is True
    assert artifacts["guided_workflow"]["source_files_unchanged"] is True

    guided_python = report["scored_results"]["guided_python_project"]
    assert guided_python["guided_status"] == "completed_independently_verified"
    assert guided_python["all_expected_rules_observed"] is True
    assert guided_python["source_files_unchanged"] is True
    assert guided_python["report_independently_verified"] is True
    assert guided_python["network_access"] is False
    assert guided_python["supplied_code_execution"] is False

    routing = report["scored_results"]["goal_routing_phrase_holdout"]
    assert routing["cases"] == 7
    assert routing["routing_accuracy"] == 1.0

    external = report["unlabelled_out_of_distribution_projects"]
    assert external["projects"] == []
    assert "disabled" in external["interpretation"]


def test_generalization_benchmark_labels_shadowed_alias_as_known_unsupported() -> None:
    from mythic_brain.solver_generalization import _python_holdout_cases

    cases = _python_holdout_cases()
    unsupported = [item for item in cases if item["class"] == "known_unsupported"]

    assert len(unsupported) == 1
    assert all(item["expected"] == [] for item in unsupported)
    assert all(item.get("limitation") for item in unsupported)
