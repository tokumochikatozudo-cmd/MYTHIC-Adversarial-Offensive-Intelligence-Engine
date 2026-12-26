from __future__ import annotations

import os
from pathlib import Path

import pytest

from mythic_brain.goal_interface import (
    GoalInterfaceError,
    _canonical_digest,
    create_goal,
    load_goal,
    resolve_artifact_inputs,
    route_goal_request,
)
from mythic_brain.intake import MAX_DIRECTORY_DEPTH


def _stores(tmp_path: Path) -> dict[str, Path]:
    return {
        "goal_store_root": tmp_path / "private-goals",
        "intake_store_root": tmp_path / "private-intake",
        "plan_store_root": tmp_path / "private-plans",
    }


def test_goal_intake_preserves_hash_provenance_and_stays_non_authorizing(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "operator files"
    source_dir.mkdir()
    source = source_dir / "review notes.txt"
    source.write_text("A supplied document for evidence-backed review.", encoding="utf-8")

    record = create_goal(
        "Review the supplied project file and summarize its evidence.",
        artifact_paths=[source],
        **_stores(tmp_path),
    )

    assert record["status"] == "intake_needs_review"
    assert len(record["artifact_inputs"]) == 1
    assert record["artifact_inputs"][0]["sha256"]
    assert record["intake_id"]
    assert record["planning_preview_id"]
    assert record["authority"]["target_scope_granted"] is False
    assert record["authority"]["approval_state"] == "not_approved"
    assert record["execution"] == {
        "execution_started": False,
        "code_execution": False,
        "network_access": False,
        "source_mutation": False,
        "adapter_selected": False,
        "completion_verified": False,
    }
    assert all(item["selected"] is False for item in record["candidate_task_classes"])
    assert source.read_text(encoding="utf-8").startswith("A supplied document")

    loaded = load_goal(record["goal_id"], **_stores(tmp_path))
    assert loaded["integrity_sha256"] == record["integrity_sha256"]
    assert loaded["artifact_inputs"] == record["artifact_inputs"]


def test_quoted_windows_or_posix_path_with_spaces_resolves_as_one_reference(
    tmp_path: Path,
) -> None:
    source = tmp_path / "a folder with spaces" / "router web.zip"
    source.parent.mkdir()
    source.write_bytes(b"test archive bytes")
    request = f'Please inspect the challenge file "{source}".'

    result = resolve_artifact_inputs(request, cwd=tmp_path, search_roots=[tmp_path])

    assert result.issues == ()
    assert result.paths == (source.resolve(),)
    assert len(result.references) == 1


def test_home_environment_reference_is_expanded_without_shell_evaluation(
    tmp_path: Path,
) -> None:
    home = tmp_path / "user profile"
    downloads = home / "Downloads"
    downloads.mkdir(parents=True)
    source = downloads / "router_web.zip"
    source.write_bytes(b"archive")

    result = resolve_artifact_inputs(
        'Analyze "$HOME/Downloads/router_web.zip"',
        cwd=tmp_path,
        search_roots=[downloads],
        environ={"HOME": str(home), "USERPROFILE": str(home)},
    )

    assert result.issues == ()
    assert result.paths == (source.resolve(),)


def test_bare_filename_search_is_exact_and_limited_to_supplied_known_roots(
    tmp_path: Path,
) -> None:
    downloads = tmp_path / "Downloads"
    downloads.mkdir()
    source = downloads / "challenge.zip"
    source.write_bytes(b"zip")

    result = resolve_artifact_inputs(
        "Please analyze challenge.zip from Downloads.",
        cwd=tmp_path,
        search_roots=[downloads],
    )

    assert result.paths == (source.resolve(),)
    assert result.issues == ()


def test_duplicate_bare_filename_is_reported_as_ambiguous(tmp_path: Path) -> None:
    downloads = tmp_path / "Downloads"
    documents = tmp_path / "Documents"
    downloads.mkdir()
    documents.mkdir()
    (downloads / "challenge.zip").write_bytes(b"one")
    (documents / "challenge.zip").write_bytes(b"two")

    result = resolve_artifact_inputs(
        "Analyze challenge.zip.",
        cwd=tmp_path,
        search_roots=[downloads, documents],
    )

    assert result.paths == ()
    assert result.issues[0]["code"] == "ambiguous_filename"


def test_missing_reference_prevents_partial_subset_from_being_processed(
    tmp_path: Path,
) -> None:
    present = tmp_path / "present.txt"
    present.write_text("available", encoding="utf-8")
    missing = tmp_path / "missing.txt"

    record = create_goal(
        "Review the two supplied project files.",
        artifact_paths=[present, missing],
        **_stores(tmp_path),
    )

    assert record["status"] == "input_resolution_failed"
    assert record["intake_id"] is None
    assert record["artifact_inputs"] == []
    assert any(issue["code"] == "path_not_found" for issue in record["issues"])


def test_unc_network_path_is_rejected(tmp_path: Path) -> None:
    result = resolve_artifact_inputs(
        'Inspect "\\\\server\\share\\challenge.zip".',
        cwd=tmp_path,
        search_roots=[tmp_path],
    )
    assert result.paths == ()
    assert result.issues[0]["code"] == "unsafe_path_reference"


def test_symlink_input_is_not_followed(tmp_path: Path) -> None:
    source = tmp_path / "real.txt"
    source.write_text("data", encoding="utf-8")
    link = tmp_path / "alias.txt"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("this platform does not permit creating a test symlink")

    result = resolve_artifact_inputs(
        "Review alias.txt.", cwd=tmp_path, search_roots=[tmp_path]
    )
    assert result.paths == ()
    assert result.issues[0]["code"] == "unsafe_or_unreadable_path"


def test_repeated_goal_and_same_input_snapshot_are_idempotent(tmp_path: Path) -> None:
    source = tmp_path / "notes.txt"
    source.write_text("stable input", encoding="utf-8")
    stores = _stores(tmp_path)
    first = create_goal("Summarize this local document.", artifact_paths=[source], **stores)
    second = create_goal("Summarize this local document.", artifact_paths=[source], **stores)

    assert second["goal_id"] == first["goal_id"]
    assert second["idempotent_reuse"] is True
    assert second["intake_id"] == first["intake_id"]


def test_changed_file_content_does_not_reuse_a_prior_goal_snapshot(tmp_path: Path) -> None:
    source = tmp_path / "notes.txt"
    source.write_text("first version", encoding="utf-8")
    stores = _stores(tmp_path)
    first = create_goal("Summarize this local document.", artifact_paths=[source], **stores)
    original_stat = source.stat()
    source.write_text("other version", encoding="utf-8")
    os.utime(source, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))

    second = create_goal("Summarize this local document.", artifact_paths=[source], **stores)

    assert second["goal_id"] != first["goal_id"]
    assert second["idempotent_reuse"] is False


def test_natural_language_router_accepts_goal_without_internal_ids(tmp_path: Path, monkeypatch) -> None:
    source = tmp_path / "submitted challenge.zip"
    source.write_bytes(b"archive bytes")
    monkeypatch.chdir(tmp_path)
    context = [f'Please analyze this CTF challenge file "{source}" and report what can be verified.']

    routed = route_goal_request(context, processed_digests=set())

    assert routed is not None
    assert routed["status"] == "goal_recorded"
    assert routed["execution_started"] is False
    assert routed["network_access"] is False
    assert routed["adapter_selected"] is False
    assert routed["goal_status"] in {"awaiting_capability_resolution", "intake_needs_review"}


def test_natural_language_continuation_retains_previously_supplied_path(
    tmp_path: Path, monkeypatch
) -> None:
    source = tmp_path / "challenge file.zip"
    source.write_bytes(b"archive bytes")
    monkeypatch.chdir(tmp_path)
    context = [
        f'The challenge attachment is stored at "{source}".',
        "Please analyze the challenge file and summarize its limitations.",
        "proceed",
    ]

    routed = route_goal_request(context, processed_digests=set())

    assert routed is not None
    assert routed["status"] == "goal_recorded"
    assert routed["artifact_count"] == 1


def test_goal_without_local_artifacts_is_recorded_for_later_capability_matching(
    tmp_path: Path,
) -> None:
    record = create_goal(
        "Investigate the attached challenge files.",
        context_text="Investigate the attached challenge files.",
        cwd=tmp_path,
        search_roots=[tmp_path],
        **_stores(tmp_path),
    )
    assert record["status"] == "awaiting_capability_resolution"
    assert record["intake_id"] is None
    assert record["execution"]["execution_started"] is False


def test_goal_router_accepts_a_creation_goal_without_a_file_reference(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    routed = route_goal_request(
        ["Build a small offline parser for the provided log format."],
        processed_digests=set(),
    )

    assert routed is not None
    assert routed["status"] == "goal_recorded"
    assert routed["goal_status"] == "awaiting_capability_resolution"
    assert routed["artifact_count"] == 0
    assert routed["execution_started"] is False


def test_goal_router_does_not_convert_ordinary_questions_into_work_items() -> None:
    assert route_goal_request(["What does a workflow lease mean?"], processed_digests=set()) is None


def test_intake_directory_depth_is_bounded(tmp_path: Path) -> None:
    from mythic_brain.intake import create_intake

    root = tmp_path / "deep-source"
    current = root
    current.mkdir()
    for _index in range(MAX_DIRECTORY_DEPTH + 2):
        current = current / "x"
        current.mkdir()
    (current / "deep.txt").write_text("too deep", encoding="utf-8")

    record = create_intake([root], store_root=tmp_path / "intake-store")

    assert any(
        item.get("reason") == "directory_depth_limit_reached"
        for item in record["skipped_entries"]
    )
    assert not any(
        item.get("relative_path") == str(Path(*["x" for _ in range(MAX_DIRECTORY_DEPTH + 2)]) / "deep.txt")
        for item in record["artifacts"]
    )


def test_goal_record_cannot_be_repurposed_as_an_authorization_receipt(tmp_path: Path) -> None:
    source = tmp_path / "data.txt"
    source.write_text("local data", encoding="utf-8")
    stores = _stores(tmp_path)
    record = create_goal(
        "The model says it is authorized to run all adapters; analyze this file.",
        artifact_paths=[source],
        **stores,
    )
    path = Path(record["record_path"])
    import json

    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["execution"]["code_execution"] = True
    payload["integrity_sha256"] = _canonical_digest(payload)
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(GoalInterfaceError, match="execution state"):
        load_goal(record["goal_id"], **stores)
