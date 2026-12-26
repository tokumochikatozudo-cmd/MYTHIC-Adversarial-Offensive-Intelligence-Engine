from __future__ import annotations

import hashlib
import json
import multiprocessing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from mythic_brain.learning_provenance import ProvenanceError, audit_source_artifacts
from mythic_brain.verified_learning import (
    LearningError,
    create_candidate,
    load_candidate,
    repair_candidate,
    transition_candidate,
)


def _process_accept_candidate(
    store_root: str,
    candidate_id: str,
    ready: Any,
    start: Any,
    results: Any,
) -> None:
    ready.put(True)
    if not start.wait(15):
        results.put("start_timeout")
        return
    try:
        result = transition_candidate(candidate_id, "accepted", store_root=store_root)
        results.put(result["state"])
    except LearningError:
        results.put("rejected_as_duplicate")


def _dataset(tmp_path: Path, *, improved: bool = True) -> Path:
    observations = []
    artifacts = []
    created_at = datetime.now(UTC).isoformat()
    workload_context = {
        "task_family": "local-static-defensive-review",
        "target_class": "owned-source-repository",
        "target_version": "fixture-v1",
        "environment_sha256": hashlib.sha256(b"fixture-environment").hexdigest(),
        "toolchain_sha256": hashlib.sha256(b"fixture-toolchain").hexdigest(),
        "configuration_sha256": hashlib.sha256(b"fixture-configuration").hexdigest(),
        "model_id": "fixture-model",
        "model_version": "1",
        "model_configuration_sha256": hashlib.sha256(
            b"fixture-model-config"
        ).hexdigest(),
        "evaluation_protocol_sha256": hashlib.sha256(
            b"fixture-evaluation-protocol"
        ).hexdigest(),
        "success_criteria_sha256": hashlib.sha256(
            b"fixture-success-criteria"
        ).hexdigest(),
        "scope_sha256": hashlib.sha256(b"fixture-scope").hexdigest(),
    }
    workload_fingerprint = hashlib.sha256(
        json.dumps(
            workload_context, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()
    for cohort in ("baseline", "candidate"):
        for index in range(5):
            success = index < (2 if cohort == "baseline" else (4 if improved else 1))
            excerpt = (
                f"{cohort} observation {index}: {'success' if success else 'failure'}"
            )
            observation_id = f"{cohort}-{index}"
            artifact_id = f"artifact-{cohort}-{index}"
            source_rel = f"artifacts/{artifact_id}.bin"
            text_rel = f"extracted/{artifact_id}.txt"
            source_path = tmp_path / source_rel
            text_path = tmp_path / text_rel
            source_path.parent.mkdir(parents=True, exist_ok=True)
            text_path.parent.mkdir(parents=True, exist_ok=True)
            source_bytes = f"raw source {observation_id}".encode()
            extracted_bytes = excerpt.encode()
            source_path.write_bytes(source_bytes)
            text_path.write_bytes(extracted_bytes)
            artifacts.append(
                {
                    "artifact_id": artifact_id,
                    "source_path": source_rel,
                    "media_type": "application/octet-stream",
                    "source_system": "synthetic-test-fixture",
                    "source_record_id": observation_id,
                    "captured_at": created_at,
                    "sha256": hashlib.sha256(source_bytes).hexdigest(),
                    "size_bytes": len(source_bytes),
                    "extracted_text_path": text_rel,
                    "extracted_text_sha256": hashlib.sha256(
                        extracted_bytes
                    ).hexdigest(),
                    "extracted_text_size_bytes": len(extracted_bytes),
                    "extractor": "fixture-extractor",
                    "extractor_version": "1.0",
                    "extracted_at": created_at,
                    "extraction_config_sha256": hashlib.sha256(
                        b"fixture-extractor-config"
                    ).hexdigest(),
                }
            )
            observations.append(
                {
                    "observation_id": observation_id,
                    "cohort": cohort,
                    "outcome": "success" if success else "failure",
                    "evidence_ref": f"local-fixture://{cohort}/{index}",
                    "evidence_excerpt": excerpt,
                    "artifact_id": artifact_id,
                    "evidence_locator": f"record:{observation_id}",
                    "workload_context_sha256": workload_fingerprint,
                }
            )
    dataset = {
        "schema_version": 2,
        "dataset_id": "synthetic-stage-4g",
        "created_at": created_at,
        "source_label": "local synthetic provenance regression fixture",
        "workload_fingerprint": workload_fingerprint,
        "workload_context": workload_context,
        "intervention": "Synthetic candidate condition used only for deterministic regression tests.",
        "artifacts": artifacts,
        "observations": observations,
    }
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps(dataset, indent=2), encoding="utf-8")
    return path


def _convert_to_legacy_v1_candidate(path: Path) -> None:
    """Convert a current candidate into the exact pre-Stage-4H record contract."""
    record = json.loads(path.read_text(encoding="utf-8"))
    record.pop("outcome_evidence_status", None)
    record.pop("evaluation_semantics", None)
    record.pop("evidence_provenance")
    observations = []
    for item in record["observations"]:
        observations.append(
            {
                key: value
                for key, value in item.items()
                if key
                not in {
                    "artifact_id",
                    "evidence_locator",
                    "workload_context_sha256",
                }
            }
        )
    record["observations"] = observations
    source_dataset = {
        "schema_version": 1,
        "dataset_id": record["source_dataset_id"],
        "created_at": record["source_dataset_created_at"],
        "source_label": record["source_label"],
        "workload_fingerprint": record["workload_fingerprint"],
        "observations": [
            {
                key: value
                for key, value in item.items()
                if key != "evidence_excerpt_sha256"
            }
            for item in observations
        ],
    }
    record["source_dataset_sha256"] = hashlib.sha256(
        json.dumps(
            source_dataset, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    events = record.pop("events")
    record["schema_version"] = 1
    record["candidate_version"] = 1
    record["event_count"] = len(events)
    record["event_head_sha256"] = events[-1]["event_sha256"] if events else "0" * 64
    record["integrity_sha256"] = _independent_digest(record, "integrity_sha256")
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")


def _convert_to_stage4h_v2_candidate(path: Path) -> None:
    record = json.loads(path.read_text(encoding="utf-8"))
    record.pop("outcome_evidence_status", None)
    record.pop("evaluation_semantics", None)
    record.pop("evidence_provenance")
    record["observations"] = [
        {
            key: value
            for key, value in item.items()
            if key
            not in {
                "artifact_id",
                "evidence_locator",
                "workload_context_sha256",
            }
        }
        for item in record["observations"]
    ]
    source_dataset = {
        "schema_version": 1,
        "dataset_id": record["source_dataset_id"],
        "created_at": record["source_dataset_created_at"],
        "source_label": record["source_label"],
        "workload_fingerprint": record["workload_fingerprint"],
        "observations": [
            {
                key: value
                for key, value in item.items()
                if key != "evidence_excerpt_sha256"
            }
            for item in record["observations"]
        ],
    }
    record["source_dataset_sha256"] = hashlib.sha256(
        json.dumps(
            source_dataset, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    record["schema_version"] = 2
    record["candidate_version"] = 2
    record["integrity_sha256"] = _independent_digest(record, "integrity_sha256")
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")


def _independent_digest(record: dict[str, Any], field: str) -> str:
    payload = {key: value for key, value in record.items() if key != field}
    return hashlib.sha256(
        json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()


def _rewrite_candidate(path: Path, mutate: Any) -> None:
    record = json.loads(path.read_text(encoding="utf-8"))
    mutate(record)
    record["integrity_sha256"] = _independent_digest(record, "integrity_sha256")
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")


def test_candidate_is_reproducible_but_not_automatically_accepted(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path),
        "Prioritize the verified review checklist for this workflow.",
        store_root=store,
    )

    loaded = load_candidate(candidate["candidate_id"], store_root=store)
    assert loaded["verification_status"] == "reproduced_improvement"
    assert loaded["evaluation"]["baseline"]["successes"] == 2
    assert loaded["evaluation"]["candidate"]["successes"] == 4
    assert loaded["evaluation"]["observed_success_rate_delta"] == 0.4
    assert loaded["state"] == "proposed"
    assert loaded["policy"]["automatic_prompt_injection"] is False
    assert loaded["policy"]["automatic_policy_changes"] is False
    assert loaded["policy"]["execution_authorization_changes"] is False


def test_human_acceptance_and_revocation_are_append_only(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    candidate_id = candidate["candidate_id"]

    accepted = transition_candidate(
        candidate_id, "accepted", note="Reviewed evidence.", store_root=store
    )
    assert accepted["state"] == "accepted"
    revoked = transition_candidate(
        candidate_id, "revoked", note="Evidence became stale.", store_root=store
    )
    assert revoked["state"] == "revoked"
    assert [event["event_type"] for event in revoked["events"]] == [
        "accepted",
        "revoked",
    ]
    assert (
        revoked["events"][1]["previous_event_sha256"]
        == revoked["events"][0]["event_sha256"]
    )
    with pytest.raises(LearningError, match="reproduced improvement"):
        transition_candidate(candidate_id, "accepted", store_root=store)


def test_not_supported_candidate_cannot_be_accepted(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path, improved=False),
        "Unsuccessful candidate lesson.",
        store_root=store,
    )
    assert candidate["verification_status"] == "not_supported"
    with pytest.raises(LearningError, match="reproduced improvement"):
        transition_candidate(candidate["candidate_id"], "accepted", store_root=store)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda item: item.update(schema_version=True), "schema version"),
        (lambda item: item.update(scope="execution_enabled"), "metadata violates"),
        (
            lambda item: item.update(policy={"automatic_policy_changes": True}),
            "metadata violates",
        ),
        (
            lambda item: item.update(source_dataset_sha256="0" * 64),
            "source dataset digest",
        ),
        (
            lambda item: item["observations"][0].update(evidence_excerpt="altered"),
            "altered evidence excerpts",
        ),
        (
            lambda item: item["evaluation"].update(observed_success_rate_delta=0.99),
            "does not reproduce",
        ),
        (
            lambda item: item.update(unrecognized_field="unexpected"),
            "fields do not match",
        ),
        (
            lambda item: item.update(outcome_evidence_status="verified_true"),
            "must distinguish reproducible arithmetic",
        ),
        (
            lambda item: item.update(evaluation_semantics="causal_proof"),
            "must distinguish reproducible arithmetic",
        ),
    ],
)
def test_rehashed_candidate_semantic_tampering_is_rejected(
    tmp_path: Path, mutate: Any, message: str
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    path = Path(candidate["record_path"])
    _rewrite_candidate(path, mutate)

    with pytest.raises(LearningError, match=message):
        load_candidate(candidate["candidate_id"], store_root=store)


def test_event_history_tampering_is_detected(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    accepted = transition_candidate(
        candidate["candidate_id"], "accepted", store_root=store
    )
    path = Path(candidate["record_path"])
    _rewrite_candidate(
        path,
        lambda record: record["events"][0].update(
            note="changed without a valid chain receipt"
        ),
    )

    with pytest.raises(LearningError, match="hash-chain"):
        load_candidate(accepted["candidate_id"], store_root=store)


def test_deleted_embedded_event_is_detected_by_candidate_integrity(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    accepted = transition_candidate(
        candidate["candidate_id"], "accepted", store_root=store
    )
    path = Path(candidate["record_path"])
    _rewrite_candidate(path, lambda record: record.update(events=[]))

    with pytest.raises(LearningError, match="unexpected entry"):
        load_candidate(accepted["candidate_id"], store_root=store)


def test_rehashed_acceptance_event_cannot_promote_unsupported_candidate(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path, improved=False),
        "Unsupported analysis-only lesson.",
        store_root=store,
    )
    event = {
        "schema_version": 1,
        "candidate_id": candidate["candidate_id"],
        "sequence": 1,
        "event_type": "accepted",
        "created_at": datetime.now(UTC).isoformat(),
        "note": "tampered acceptance",
        "previous_event_sha256": "0" * 64,
    }
    event["event_sha256"] = _independent_digest(event, "event_sha256")
    candidate_path = Path(candidate["record_path"])
    record = json.loads(candidate_path.read_text(encoding="utf-8"))
    record["events"] = [event]
    record["integrity_sha256"] = _independent_digest(record, "integrity_sha256")
    candidate_path.write_text(json.dumps(record), encoding="utf-8")

    with pytest.raises(LearningError, match="without a reproduced improvement"):
        load_candidate(candidate["candidate_id"], store_root=store)


def test_invalid_dataset_cohort_and_duplicate_observation_are_rejected(
    tmp_path: Path,
) -> None:
    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    dataset["observations"][-1]["cohort"] = "other"
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(LearningError, match="cohort"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store-a")

    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    dataset["observations"][-1]["observation_id"] = dataset["observations"][0][
        "observation_id"
    ]
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(LearningError, match="duplicated"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store-b")


def test_dataset_timestamp_requires_explicit_utc_offset(tmp_path: Path) -> None:
    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    dataset["created_at"] = "2026-12-19T08:00:00"
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(LearningError, match="UTC offset"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


@pytest.mark.parametrize("field", ["cohort", "outcome"])
def test_unhashable_dataset_enum_is_rejected_cleanly(
    tmp_path: Path, field: str
) -> None:
    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    dataset["observations"][0][field] = []
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(LearningError):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


def test_duplicate_json_object_keys_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.json"
    path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
    with pytest.raises(LearningError, match="cannot read evidence dataset"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


def test_duplicate_json_keys_in_persisted_candidate_are_rejected(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    path = Path(candidate["record_path"])
    raw = path.read_text(encoding="utf-8")
    path.write_text(raw[:-2] + ', "candidate_version": 2}\n', encoding="utf-8")
    with pytest.raises(LearningError, match="cannot load learning candidate"):
        load_candidate(candidate["candidate_id"], store_root=store)


def test_non_standard_json_constants_are_rejected(tmp_path: Path) -> None:
    path = _dataset(tmp_path)
    raw = path.read_text(encoding="utf-8").replace(
        '"schema_version": 2', '"schema_version": NaN', 1
    )
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(LearningError, match="cannot read evidence dataset"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


def test_v2_candidate_pins_original_and_extracted_artifact_bytes(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    dataset_path = _dataset(tmp_path)
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    candidate = create_candidate(
        dataset_path, "Evidence-backed analysis only.", store_root=store
    )

    assert candidate["schema_version"] == 4
    assert candidate["outcome_evidence_status"] == "not_independently_verified"
    assert candidate["evaluation_semantics"] == (
        "descriptive_reproduction_of_operator_supplied_labels"
    )
    assert candidate["evidence_provenance"]["quality_gate"]["status"] == "passed"
    assert len(candidate["evidence_provenance"]["artifacts"]) == 10
    for artifact in candidate["evidence_provenance"]["artifacts"]:
        for reference_field in ("source_content_ref", "extracted_text_content_ref"):
            digest = artifact[reference_field].removeprefix("sha256:")
            blob = store / "artifacts" / "sha256" / f"{digest}.blob"
            assert blob.is_file()
            assert hashlib.sha256(blob.read_bytes()).hexdigest() == digest

    # Source files may later move or disappear; the candidate remains verifiable
    # from its content-addressed evidence snapshot.
    for artifact in dataset["artifacts"]:
        (tmp_path / artifact["source_path"]).unlink()
        (tmp_path / artifact["extracted_text_path"]).unlink()
    loaded = load_candidate(candidate["candidate_id"], store_root=store)
    assert loaded["state"] == "proposed"
    assert loaded["evidence_provenance"]["quality_gate"]["status"] == "passed"


def test_artifact_preflight_verifies_sources_without_claiming_a_cohort(
    tmp_path: Path,
) -> None:
    dataset_path = _dataset(tmp_path)
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    audited = audit_source_artifacts(
        dataset["artifacts"][:2],
        source_root=tmp_path,
        store=tmp_path / "preflight-store",
    )
    assert len(audited) == 2
    assert all(item["source_content_ref"].startswith("sha256:") for item in audited)
    assert all(
        item["extracted_text_content_ref"].startswith("sha256:") for item in audited
    )
    with pytest.raises(ProvenanceError, match="digest mismatch"):
        broken = [dict(dataset["artifacts"][0])]
        broken[0]["sha256"] = "0" * 64
        audit_source_artifacts(
            broken,
            source_root=tmp_path,
            store=tmp_path / "preflight-store-broken",
        )


def test_missing_content_addressed_artifact_fails_closed(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    artifact = candidate["evidence_provenance"]["artifacts"][0]
    digest = artifact["source_content_ref"].removeprefix("sha256:")
    blob = store / "artifacts" / "sha256" / f"{digest}.blob"
    blob.chmod(0o600)
    blob.unlink()
    with pytest.raises(LearningError, match="missing or unsafe"):
        load_candidate(candidate["candidate_id"], store_root=store)


def test_workload_fingerprint_must_be_derived_from_full_context(tmp_path: Path) -> None:
    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    dataset["workload_context"]["model_version"] = "different-model-version"
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(LearningError, match="workload_fingerprint"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


def test_each_observation_must_attest_the_shared_workload_fingerprint(
    tmp_path: Path,
) -> None:
    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    dataset["observations"][0]["workload_context_sha256"] = "0" * 64
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(LearningError, match="observation workload context"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


def test_rehashed_candidate_cannot_change_declared_workload_context(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    path = Path(candidate["record_path"])
    record = json.loads(path.read_text(encoding="utf-8"))
    provenance = record["evidence_provenance"]
    provenance["workload_context"]["model_version"] = "rehashed-but-not-matching"
    source_artifacts = [
        {
            key: value
            for key, value in item.items()
            if key not in {"source_content_ref", "extracted_text_content_ref"}
        }
        for item in provenance["artifacts"]
    ]
    source_observations = [
        {key: value for key, value in item.items() if key != "evidence_excerpt_sha256"}
        for item in record["observations"]
    ]
    source_dataset = {
        "schema_version": 2,
        "dataset_id": record["source_dataset_id"],
        "created_at": record["source_dataset_created_at"],
        "source_label": record["source_label"],
        "workload_fingerprint": record["workload_fingerprint"],
        "workload_context": provenance["workload_context"],
        "intervention": provenance["intervention"],
        "artifacts": source_artifacts,
        "observations": source_observations,
    }
    record["source_dataset_sha256"] = hashlib.sha256(
        json.dumps(
            source_dataset, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()
    record["integrity_sha256"] = _independent_digest(record, "integrity_sha256")
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")

    with pytest.raises(
        LearningError, match="workload context does not match its fingerprint"
    ):
        load_candidate(candidate["candidate_id"], store_root=store)


def test_artifact_path_traversal_is_rejected(tmp_path: Path) -> None:
    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    dataset["artifacts"][0]["source_path"] = "../outside.bin"
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(LearningError, match="evidence provenance rejected.*escapes"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


def test_observation_excerpt_must_exist_in_extracted_artifact(tmp_path: Path) -> None:
    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    dataset["observations"][0]["evidence_excerpt"] = "fabricated excerpt"
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(LearningError, match="not present in its extracted source text"):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


def test_new_proposals_reject_unprovenanced_v1_datasets(tmp_path: Path) -> None:
    path = _dataset(tmp_path)
    dataset = json.loads(path.read_text(encoding="utf-8"))
    legacy = {
        "schema_version": 1,
        "dataset_id": dataset["dataset_id"],
        "created_at": dataset["created_at"],
        "source_label": dataset["source_label"],
        "workload_fingerprint": dataset["workload_fingerprint"],
        "observations": [
            {
                key: value
                for key, value in item.items()
                if key
                in {
                    "observation_id",
                    "cohort",
                    "outcome",
                    "evidence_ref",
                    "evidence_excerpt",
                }
            }
            for item in dataset["observations"]
        ],
    }
    path.write_text(json.dumps(legacy), encoding="utf-8")
    with pytest.raises(
        LearningError, match="require evidence dataset schema_version 2"
    ):
        create_candidate(path, "Analysis-only lesson.", store_root=tmp_path / "store")


def test_stage4h_candidate_schema_v2_remains_readable_and_transitionable(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Legacy Stage 4H compatibility fixture.", store_root=store
    )
    path = Path(candidate["record_path"])
    _convert_to_stage4h_v2_candidate(path)

    loaded = load_candidate(candidate["candidate_id"], store_root=store)
    assert loaded["schema_version"] == 2
    assert loaded["state"] == "proposed"
    accepted = transition_candidate(
        candidate["candidate_id"], "accepted", store_root=store
    )
    persisted = json.loads(path.read_text(encoding="utf-8"))
    assert persisted["schema_version"] == 2
    assert accepted["state"] == "accepted"


def test_failed_atomic_replace_leaves_candidate_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )

    def fail_replace(_source: Path, _destination: Path) -> None:
        raise OSError("simulated interruption at atomic replacement")

    with monkeypatch.context() as patcher:
        patcher.setattr("mythic_brain.verified_learning.os.replace", fail_replace)
        with pytest.raises(OSError, match="atomic replacement"):
            transition_candidate(
                candidate["candidate_id"], "accepted", store_root=store
            )

    loaded = load_candidate(candidate["candidate_id"], store_root=store)
    assert loaded["state"] == "proposed"
    assert loaded["events"] == []
    assert not list((store / "candidates").glob("*.tmp"))


def test_interrupted_mirror_write_keeps_committed_state_repairable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )

    def fail_mirror(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("simulated process interruption during mirror write")

    with monkeypatch.context() as patcher:
        patcher.setattr(
            "mythic_brain.verified_learning._sync_event_mirror", fail_mirror
        )
        accepted = transition_candidate(
            candidate["candidate_id"], "accepted", store_root=store
        )

    assert accepted["state"] == "accepted"
    assert accepted["audit_mirror_status"] == "incomplete"
    repaired = repair_candidate(candidate["candidate_id"], store_root=store)
    assert repaired["state"] == "accepted"
    assert repaired["audit_mirror_status"] == "complete"


def test_concurrent_acceptance_records_exactly_one_transition(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )

    def accept() -> str:
        try:
            return transition_candidate(
                candidate["candidate_id"], "accepted", store_root=store
            )["state"]
        except LearningError:
            return "rejected_as_duplicate"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _index: accept(), range(2)))

    assert sorted(outcomes) == ["accepted", "rejected_as_duplicate"]
    loaded = load_candidate(candidate["candidate_id"], store_root=store)
    assert loaded["state"] == "accepted"
    assert len(loaded["events"]) == 1


def test_cross_process_acceptance_is_serialized(tmp_path: Path) -> None:
    context = multiprocessing.get_context("spawn")
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    ready = context.Queue()
    results = context.Queue()
    start = context.Event()
    processes = [
        context.Process(
            target=_process_accept_candidate,
            args=(str(store), candidate["candidate_id"], ready, start, results),
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    try:
        assert ready.get(timeout=15) is True
        assert ready.get(timeout=15) is True
        start.set()
        for process in processes:
            process.join(timeout=20)
            assert process.exitcode == 0
        assert sorted([results.get(timeout=5), results.get(timeout=5)]) == [
            "accepted",
            "rejected_as_duplicate",
        ]
    finally:
        start.set()
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)


def test_missing_event_mirror_is_reported_without_losing_committed_state(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    accepted = transition_candidate(
        candidate["candidate_id"], "accepted", store_root=store
    )
    mirror = store / "events" / candidate["candidate_id"] / "000001.json"
    mirror.unlink()

    loaded = load_candidate(candidate["candidate_id"], store_root=store)
    assert loaded["state"] == "accepted"
    assert loaded["audit_mirror_status"] == "incomplete"
    assert loaded["events"] == accepted["events"]


def test_next_transition_repairs_incomplete_event_mirror(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    transition_candidate(candidate["candidate_id"], "accepted", store_root=store)
    (store / "events" / candidate["candidate_id"] / "000001.json").unlink()

    revoked = transition_candidate(
        candidate["candidate_id"], "revoked", store_root=store
    )
    assert revoked["state"] == "revoked"
    assert revoked["audit_mirror_status"] == "complete"
    assert sorted(
        path.name
        for path in (store / "events" / candidate["candidate_id"]).glob("*.json")
    ) == ["000001.json", "000002.json"]


def test_explicit_repair_restores_missing_event_sidecar_without_new_decision(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    accepted = transition_candidate(
        candidate["candidate_id"], "accepted", store_root=store
    )
    (store / "events" / candidate["candidate_id"] / "000001.json").unlink()

    repaired = repair_candidate(candidate["candidate_id"], store_root=store)
    assert repaired["state"] == "accepted"
    assert repaired["audit_mirror_status"] == "complete"
    assert repaired["events"] == accepted["events"]


def test_repair_cleans_temporary_sidecar_from_interrupted_write(
    tmp_path: Path,
) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    accepted = transition_candidate(
        candidate["candidate_id"], "accepted", store_root=store
    )
    event_dir = store / "events" / candidate["candidate_id"]
    temporary = event_dir / (".000001.json." + "a" * 32 + ".tmp")
    temporary.write_text("partial write", encoding="utf-8")

    before = load_candidate(candidate["candidate_id"], store_root=store)
    assert before["state"] == "accepted"
    assert before["audit_mirror_status"] == "incomplete"

    repaired = repair_candidate(candidate["candidate_id"], store_root=store)
    assert repaired["state"] == "accepted"
    assert repaired["audit_mirror_status"] == "complete"
    assert not temporary.exists()
    assert repaired["events"] == accepted["events"]


def test_rehashed_unhashable_event_type_is_rejected_cleanly(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    accepted = transition_candidate(
        candidate["candidate_id"], "accepted", store_root=store
    )
    path = Path(candidate["record_path"])

    def mutate(record: dict[str, Any]) -> None:
        record["events"][0]["event_type"] = []

    _rewrite_candidate(path, mutate)
    with pytest.raises(LearningError, match="hash-chain"):
        load_candidate(accepted["candidate_id"], store_root=store)


def test_legacy_stage4g_candidate_migrates_on_next_transition(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    transition_candidate(candidate["candidate_id"], "accepted", store_root=store)
    path = Path(candidate["record_path"])
    _convert_to_legacy_v1_candidate(path)
    events = [
        json.loads(
            (store / "events" / candidate["candidate_id"] / "000001.json").read_text(
                encoding="utf-8"
            )
        )
    ]

    loaded_v1 = load_candidate(candidate["candidate_id"], store_root=store)
    assert loaded_v1["state"] == "accepted"
    assert loaded_v1["events"] == events

    revoked = transition_candidate(
        candidate["candidate_id"], "revoked", store_root=store
    )
    persisted = json.loads(path.read_text(encoding="utf-8"))
    assert persisted["schema_version"] == 2
    assert persisted["candidate_version"] == 2
    assert revoked["state"] == "revoked"
    assert revoked["audit_mirror_status"] == "complete"
    assert len(revoked["events"]) == 2


def test_legacy_interrupted_stage4g_event_can_be_recovered(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    path = Path(candidate["record_path"])
    _convert_to_legacy_v1_candidate(path)

    orphan = {
        "schema_version": 1,
        "candidate_id": candidate["candidate_id"],
        "sequence": 1,
        "event_type": "accepted",
        "created_at": datetime.now(UTC).isoformat(),
        "note": "Stage 4G interrupted transition",
        "previous_event_sha256": "0" * 64,
    }
    orphan["event_sha256"] = _independent_digest(orphan, "event_sha256")
    event_dir = store / "events" / candidate["candidate_id"]
    event_dir.mkdir(parents=True)
    (event_dir / "000001.json").write_text(json.dumps(orphan), encoding="utf-8")

    before = load_candidate(candidate["candidate_id"], store_root=store)
    assert before["state"] == "proposed"
    assert before["audit_mirror_status"] == "legacy_uncommitted_event"

    recovered = transition_candidate(
        candidate["candidate_id"],
        "accepted",
        note="Retry after recovery",
        store_root=store,
    )
    assert recovered["state"] == "accepted"
    assert recovered["audit_mirror_status"] == "complete"
    assert len(recovered["events"]) == 1


def test_truncated_legacy_stage4g_event_is_recoverable(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    path = Path(candidate["record_path"])
    _convert_to_legacy_v1_candidate(path)
    event_dir = store / "events" / candidate["candidate_id"]
    event_dir.mkdir(parents=True)
    truncated = event_dir / "000001.json"
    truncated.write_text('{"schema_version": 1, "event_type":', encoding="utf-8")

    before = load_candidate(candidate["candidate_id"], store_root=store)
    assert before["state"] == "proposed"
    assert before["audit_mirror_status"] == "legacy_uncommitted_event"

    repaired = repair_candidate(candidate["candidate_id"], store_root=store)
    assert repaired["state"] == "proposed"
    assert repaired["audit_mirror_status"] == "complete"
    assert repaired["events"] == []
    assert not truncated.exists()


def test_reject_is_terminal_and_cannot_be_revoked_or_accepted(tmp_path: Path) -> None:
    store = tmp_path / "learning-store"
    candidate = create_candidate(
        _dataset(tmp_path), "Analysis-only lesson.", store_root=store
    )
    rejected = transition_candidate(
        candidate["candidate_id"], "rejected", store_root=store
    )
    assert rejected["state"] == "rejected"
    with pytest.raises(LearningError, match="only an accepted"):
        transition_candidate(candidate["candidate_id"], "revoked", store_root=store)
    with pytest.raises(LearningError, match="reproduced improvement"):
        transition_candidate(candidate["candidate_id"], "accepted", store_root=store)
