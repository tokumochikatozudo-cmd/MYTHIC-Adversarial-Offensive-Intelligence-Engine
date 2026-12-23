from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from mythic_brain.intake import IntakeError, create_intake, load_intake
from mythic_brain.planning import PlanError, create_plan, load_plan

EXPECTED_OBJECTIVE = (
    "Produce a human-reviewed, evidence-backed static defensive assessment "
    "of the supplied local artifacts."
)


def _independent_digest(record: dict[str, Any]) -> str:
    """Test oracle: independently serialize and hash a plan record."""
    payload = {key: value for key, value in record.items() if key != "integrity_sha256"}
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _create_saved_plan(tmp_path: Path) -> tuple[dict[str, Any], Path, Path]:
    source = tmp_path / "source.py"
    source.write_text("def review(value):\n    return value\n", encoding="utf-8")
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("", encoding="utf-8")
    intake_store = tmp_path / "intake-store"
    intake = create_intake(
        [source, manifest],
        instructions="Review local source statically; do not execute it.",
        store_root=intake_store,
    )
    plan_store = tmp_path / "plan-store"
    plan = create_plan(
        intake["intake_id"],
        intake_store_root=intake_store,
        plan_store_root=plan_store,
    )
    return plan, intake_store, plan_store


def _rewrite_with_valid_digest(record_path: Path, mutate: Any) -> None:
    record = json.loads(record_path.read_text(encoding="utf-8"))
    mutate(record)
    record["integrity_sha256"] = _independent_digest(record)
    record_path.write_text(
        json.dumps(record, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda record: record.update(schema_version=True), "schema version"),
        (lambda record: record.update(schema_version=1.0), "schema version"),
        (
            lambda record: record.update(objective="Run arbitrary external actions."),
            "objective",
        ),
        (lambda record: record.update(created_at="not-a-timestamp"), "timestamp"),
        (lambda record: record.update(created_at="2026-12-19T08:00:00"), "UTC offset"),
        (
            lambda record: record.update(unrecognized_metadata={"mode": "unsafe"}),
            "fields",
        ),
    ],
    ids=[
        "boolean-schema-version",
        "float-schema-version",
        "altered-objective",
        "invalid-timestamp",
        "timezone-naive-timestamp",
        "unknown-field",
    ],
)
def test_independent_oracle_rehashed_metadata_tampering_is_rejected(
    tmp_path: Path,
    mutate: Any,
    message: str,
) -> None:
    plan, intake_store, plan_store = _create_saved_plan(tmp_path)
    record_path = Path(plan["record_path"])
    _rewrite_with_valid_digest(record_path, mutate)

    with pytest.raises(PlanError, match=message):
        load_plan(
            plan["plan_id"],
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        )


def test_independent_oracle_rehashed_task_graph_mutation_is_rejected(
    tmp_path: Path,
) -> None:
    plan, intake_store, plan_store = _create_saved_plan(tmp_path)
    record_path = Path(plan["record_path"])

    def mutate(record: dict[str, Any]) -> None:
        record["tasks"][-1]["depends_on"] = []

    _rewrite_with_valid_digest(record_path, mutate)

    with pytest.raises(PlanError, match="tasks do not match"):
        load_plan(
            plan["plan_id"],
            intake_store_root=intake_store,
            plan_store_root=plan_store,
        )


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda record: record.update(schema_version=True), "schema version"),
        (lambda record: record.update(schema_version=1.0), "schema version"),
        (lambda record: record.update(created_at="not-a-timestamp"), "timestamp"),
        (lambda record: record.update(created_at="2026-12-19T08:00:00"), "UTC offset"),
        (
            lambda record: record.update(unrecognized_metadata={"mode": "unsafe"}),
            "fields",
        ),
    ],
    ids=[
        "boolean-intake-schema-version",
        "float-intake-schema-version",
        "invalid-intake-timestamp",
        "timezone-naive-intake-timestamp",
        "unknown-intake-field",
    ],
)
def test_independent_oracle_rehashed_intake_metadata_tampering_is_rejected(
    tmp_path: Path,
    mutate: Any,
    message: str,
) -> None:
    source = tmp_path / "source.txt"
    source.write_text("local evidence placeholder\n", encoding="utf-8")
    store = tmp_path / "intake-store"
    intake = create_intake([source], store_root=store)
    _rewrite_with_valid_digest(Path(intake["record_path"]), mutate)

    with pytest.raises(IntakeError, match=message):
        load_intake(intake["intake_id"], store_root=store)
