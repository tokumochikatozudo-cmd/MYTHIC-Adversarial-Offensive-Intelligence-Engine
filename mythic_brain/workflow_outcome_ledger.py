from __future__ import annotations

"""Append-only attestations for independently verified MYTHIC workflows.

A record proves only that a registered verifier accepted its bound output and
that the workflow supervisor's audit chain is valid. It does not prove that
the external objective is universally true, that supplied experiment labels
are accurate, or that a learning/policy change is justified.
"""

import hashlib
import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mythic_paths import private_data_root

from .workflow_supervisor import WorkflowError, WorkflowSupervisor

ZERO_DIGEST = "0" * 64
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
WORKFLOW_RE = re.compile(r"wf-[0-9a-f]{32}")

VERIFIER_PROFILES: dict[str, tuple[str, str]] = {
    "ctf_static_artifact_review": (
        "ctf_static_artifact_verification",
        "offline_static_report_reproduced",
    ),
    "ctf_router_web_firmware_analysis": (
        "ctf_router_web_firmware_verification",
        "firmware_analysis_report_reproduced",
    ),
    "ctf_dynamic_paths_execution": (
        "ctf_dynamic_paths_verification",
        "registered_single_session_result_verified",
    ),
    "ctf_crypto_blessed_execution": (
        "ctf_crypto_blessed_verification",
        "registered_single_session_result_verified",
    ),
    "ctf_tunnelmadness_execution": (
        "ctf_tunnelmadness_verification",
        "registered_single_session_result_verified",
    ),
}


class WorkflowOutcomeLedgerError(RuntimeError):
    """A verified workflow cannot be safely attested in the outcome ledger."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _default_store() -> Path:
    return private_data_root() / "learning" / "verified-workflow-outcomes.sqlite3"


def _safe_database_path(value: str | Path | None) -> Path:
    path = Path(value) if value is not None else _default_store()
    absolute = Path(os.path.abspath(path))
    cursor = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        cursor = cursor / part
        try:
            if cursor.is_symlink() or (
                hasattr(cursor, "is_junction") and cursor.is_junction()
            ):
                raise WorkflowOutcomeLedgerError(
                    "workflow outcome ledger path contains a symlink or junction"
                )
        except OSError as exc:
            raise WorkflowOutcomeLedgerError(
                "workflow outcome ledger path cannot be inspected"
            ) from exc
    absolute.parent.mkdir(parents=True, exist_ok=True)
    if absolute.exists() and not absolute.is_file():
        raise WorkflowOutcomeLedgerError(
            "workflow outcome ledger path is not a regular file"
        )
    return absolute


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path, timeout=15, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=15000")
    connection.execute("PRAGMA synchronous=FULL")
    return connection


def _initialize(path: Path) -> None:
    with closing(_connect(path)) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS verified_workflow_outcomes (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                workflow_id TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                record_json TEXT NOT NULL,
                record_sha256 TEXT NOT NULL,
                previous_event_sha256 TEXT NOT NULL,
                event_sha256 TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS verified_workflow_outcomes_no_update
            BEFORE UPDATE ON verified_workflow_outcomes
            BEGIN
                SELECT RAISE(ABORT, 'verified workflow outcome records are append-only');
            END
            """
        )
        connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS verified_workflow_outcomes_no_delete
            BEFORE DELETE ON verified_workflow_outcomes
            BEGIN
                SELECT RAISE(ABORT, 'verified workflow outcome records are append-only');
            END
            """
        )


def _validate_workflow_evidence(
    workflow_id: str,
    supervisor: WorkflowSupervisor,
) -> dict[str, Any]:
    if not isinstance(workflow_id, str) or not WORKFLOW_RE.fullmatch(workflow_id):
        raise WorkflowOutcomeLedgerError("workflow ID is invalid")

    try:
        workflow = supervisor.get_workflow(workflow_id)
        contract = supervisor.task_contract(workflow_id)
        events = supervisor.events(workflow_id)
        handoffs = supervisor.component_handoffs(workflow_id)
    except WorkflowError as exc:
        raise WorkflowOutcomeLedgerError(
            f"workflow supervisor evidence failed validation: {exc}"
        ) from exc

    if (
        workflow.get("state") != "completed"
        or workflow.get("completion_semantics")
        != "workflow_steps_completed_not_external_objective"
        or workflow.get("event_chain_valid") is not True
        or not workflow.get("steps")
        or any(item.get("state") != "succeeded" for item in workflow["steps"])
    ):
        raise WorkflowOutcomeLedgerError(
            "only a fully completed workflow with a valid supervisor event chain can be recorded"
        )

    task_class = workflow.get("task_class")
    if (
        not isinstance(contract, dict)
        or contract.get("task_id") != workflow.get("task_id")
        or contract.get("task_class", {}).get("id") != task_class
        or _sha(contract) != workflow.get("contract_sha256")
        or _sha(contract.get("scope")) != workflow.get("scope_sha256")
        or len(events) != workflow.get("event_count")
    ):
        raise WorkflowOutcomeLedgerError(
            "workflow contract identity or event-count binding is inconsistent"
        )
    profile = VERIFIER_PROFILES.get(task_class)
    if profile is None:
        raise WorkflowOutcomeLedgerError(
            "task class has no approved independent-verifier profile for this ledger"
        )
    expected_capability, outcome_kind = profile
    final_step = workflow["steps"][-1]
    if (
        final_step.get("capability") != expected_capability
        or final_step.get("effect") != "read_only"
        or final_step.get("state") != "succeeded"
    ):
        raise WorkflowOutcomeLedgerError(
            "final workflow step does not match the registered read-only verifier"
        )

    try:
        receipt = supervisor.step_receipt(workflow_id, final_step["step_id"])
    except WorkflowError as exc:
        raise WorkflowOutcomeLedgerError("final verifier receipt is unavailable") from exc
    if (
        not isinstance(receipt, dict)
        or receipt.get("adapter_id") != expected_capability
        or type(receipt.get("adapter_version")) is not int
        or receipt.get("adapter_version") < 1
        or not isinstance(receipt.get("output_sha256"), str)
        or not DIGEST_RE.fullmatch(receipt["output_sha256"])
        or receipt.get("output_ref") != f"sha256:{receipt['output_sha256']}"
    ):
        raise WorkflowOutcomeLedgerError(
            "final verifier receipt does not match the registered task capability"
        )

    source_digest = receipt.get("source_artifact_sha256")
    if (
        not isinstance(source_digest, str)
        or not DIGEST_RE.fullmatch(source_digest)
    ):
        raise WorkflowOutcomeLedgerError(
            "final verifier must bind its result to an independently verifiable source artifact digest"
        )

    expected_handoff_digest = source_digest
    matching_handoff = [
        item
        for item in handoffs
        if isinstance(item, dict)
        and item.get("source_component") == "completion_verifier"
        and item.get("destination_component") == "evidence_ledger"
        and item.get("trust_state") == "independently_verified"
        and item.get("artifact_sha256") == expected_handoff_digest
        and item.get("step_id") == final_step["step_id"]
    ]
    if len(matching_handoff) != 1:
        raise WorkflowOutcomeLedgerError(
            "workflow lacks one matching independently-verified evidence-ledger handoff"
        )

    terminal_events = [
        event
        for event in events
        if event.get("step_id") == final_step["step_id"]
        and event.get("event_type") == "step_succeeded"
    ]
    if len(terminal_events) != 1:
        raise WorkflowOutcomeLedgerError(
            "final verifier does not have exactly one committed success event"
        )
    event_receipt = terminal_events[0].get("payload", {}).get("receipt")
    if event_receipt != receipt:
        raise WorkflowOutcomeLedgerError(
            "current verifier receipt differs from its hash-chain committed event"
        )

    return {
        "schema_version": 1,
        "record_type": "verified_workflow_completion",
        "workflow_id": workflow_id,
        "task_id": workflow["task_id"],
        "task_class": task_class,
        "contract_sha256": workflow["contract_sha256"],
        "scope_sha256": workflow["scope_sha256"],
        "workflow_state": "completed",
        "completion_semantics": workflow["completion_semantics"],
        "event_count": workflow["event_count"],
        "event_chain_head_sha256": events[-1]["event_hash"] if events else ZERO_DIGEST,
        "verifier": {
            "step_id": final_step["step_id"],
            "capability": expected_capability,
            "adapter_id": receipt["adapter_id"],
            "adapter_version": receipt["adapter_version"],
            "output_sha256": receipt["output_sha256"],
            "source_artifact_sha256": source_digest,
        },
        "evidence_handoff": {
            "source_component": "completion_verifier",
            "destination_component": "evidence_ledger",
            "artifact_sha256": matching_handoff[0]["artifact_sha256"],
            "trust_state": "independently_verified",
            "step_id": matching_handoff[0]["step_id"],
        },
        "outcome_kind": outcome_kind,
        "verification_scope": "registered_adapter_verifier_contract_only",
        "objective_truth_status": "not_established_by_workflow_completion",
        "experiment_labels_independently_verified": False,
        "learning_candidate_eligible": False,
        "automatic_policy_change_allowed": False,
        "execution_authorization_change_allowed": False,
    }


def _read_and_verify(
    path: Path, *, connection: sqlite3.Connection | None = None
) -> list[dict[str, Any]]:
    owned = connection is None
    db = connection or _connect(path)
    try:
        rows = db.execute(
            """
            SELECT sequence, workflow_id, created_at, record_json,
                   record_sha256, previous_event_sha256, event_sha256
            FROM verified_workflow_outcomes
            ORDER BY sequence
            """
        ).fetchall()
        previous = ZERO_DIGEST
        results: list[dict[str, Any]] = []
        for expected_sequence, row in enumerate(rows, start=1):
            try:
                record = json.loads(row["record_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise WorkflowOutcomeLedgerError(
                    "workflow outcome ledger contains invalid JSON"
                ) from exc
            if not isinstance(record, dict):
                raise WorkflowOutcomeLedgerError(
                    "workflow outcome ledger contains a non-object record"
                )
            body = {
                "sequence": row["sequence"],
                "workflow_id": row["workflow_id"],
                "created_at": row["created_at"],
                "record": record,
                "record_sha256": row["record_sha256"],
                "previous_event_sha256": row["previous_event_sha256"],
            }
            expected_record_sha = _sha(record)
            expected_event_sha = _sha(body)
            if (
                row["sequence"] != expected_sequence
                or record.get("workflow_id") != row["workflow_id"]
                or row["previous_event_sha256"] != previous
                or row["record_sha256"] != expected_record_sha
                or row["event_sha256"] != expected_event_sha
            ):
                raise WorkflowOutcomeLedgerError(
                    "workflow outcome ledger sequence, digest or hash chain is invalid"
                )
            previous = row["event_sha256"]
            results.append(
                {
                    **record,
                    "sequence": row["sequence"],
                    "created_at": row["created_at"],
                    "record_sha256": row["record_sha256"],
                    "previous_event_sha256": row["previous_event_sha256"],
                    "event_sha256": row["event_sha256"],
                }
            )
        return results
    finally:
        if owned:
            db.close()


def record_verified_workflow_completion(
    workflow_id: str,
    *,
    supervisor: WorkflowSupervisor | None = None,
    store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Append an attestation limited to a registered verifier's exact claim."""
    store = _safe_database_path(store_root)
    _initialize(store)
    supervisor = supervisor or WorkflowSupervisor()
    record = _validate_workflow_evidence(workflow_id, supervisor)
    record_sha = _sha(record)
    created_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    with closing(_connect(store)) as connection:
        try:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT sequence, record_json, record_sha256, previous_event_sha256, event_sha256, created_at "
                "FROM verified_workflow_outcomes WHERE workflow_id=?",
                (workflow_id,),
            ).fetchone()
            if existing is not None:
                if existing["record_sha256"] != record_sha or json.loads(
                    existing["record_json"]
                ) != record:
                    raise WorkflowOutcomeLedgerError(
                        "workflow already has a ledger entry with different verified evidence"
                    )
                connection.commit()
                return next(
                    item
                    for item in _read_and_verify(store)
                    if item["workflow_id"] == workflow_id
                )

            prior = connection.execute(
                "SELECT sequence, event_sha256 FROM verified_workflow_outcomes ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous = prior["event_sha256"] if prior else ZERO_DIGEST
            sequence = (int(prior["sequence"]) + 1) if prior else 1
            event_body = {
                "sequence": sequence,
                "workflow_id": workflow_id,
                "created_at": created_at,
                "record": record,
                "record_sha256": record_sha,
                "previous_event_sha256": previous,
            }
            event_sha = _sha(event_body)
            connection.execute(
                """
                INSERT INTO verified_workflow_outcomes(
                    sequence, workflow_id, created_at, record_json, record_sha256,
                    previous_event_sha256, event_sha256
                ) VALUES(?,?,?,?,?,?,?)
                """,
                (
                    sequence,
                    workflow_id,
                    created_at,
                    _canonical(record).decode("utf-8"),
                    record_sha,
                    previous,
                    event_sha,
                ),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    return next(
        item
        for item in _read_and_verify(store)
        if item["workflow_id"] == workflow_id
    )


def list_verified_workflow_outcomes(
    *, store_root: str | Path | None = None
) -> list[dict[str, Any]]:
    """Return all workflow verifier attestations after checking the full ledger."""
    store = _safe_database_path(store_root)
    if not store.exists():
        return []
    _initialize(store)
    return _read_and_verify(store)
