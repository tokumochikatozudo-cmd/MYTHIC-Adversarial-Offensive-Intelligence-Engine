"""Trusted, privacy-minimizing measurements from MYTHIC execution boundaries.

Events are emitted by instrumented adapters, never accepted from model output or
operator-supplied benchmark JSON. The local SQLite chain detects accidental or
unauthorized edits; it is provenance evidence, not a cryptographic signature by
an external hardware trust root.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from statistics import median
from threading import Lock
from time import monotonic, sleep
from typing import Any

from .workflow_supervisor import default_workflow_path

SCHEMA_VERSION = 1
_INITIALIZE_LOCK = Lock()
BOUNDARIES = frozenset(
    {
        "openmythos_route",
        "nariq_inference",
        "local_model_inference",
        "artex_http",
        "evidence_retrieval",
        "workflow_step",
        "completion_verifier",
        "ctf_protocol_session",
    }
)
TRUSTED_PROVIDERS = {
    "openmythos_route": frozenset({"OpenMythos"}),
    "nariq_inference": frozenset({"nariq"}),
    "local_model_inference": frozenset({"ollama"}),
    "artex_http": frozenset({"ARTEX"}),
    "evidence_retrieval": frozenset({"ARTEX"}),
    "workflow_step": frozenset({"evidence_provenance_validation"}),
    "completion_verifier": frozenset({"MYTHIC"}),
    "ctf_protocol_session": frozenset(
        {"HTB-crypto_blessed-v2", "HTB-dynamic_paths-v1"}
    ),
}
REQUIRED_CONTEXT = {
    "openmythos_route": ("plan_id",),
    "nariq_inference": ("plan_id",),
    "local_model_inference": ("plan_id",),
    "artex_http": ("workflow_id", "plan_id"),
    "evidence_retrieval": ("workflow_id", "plan_id"),
    "workflow_step": ("workflow_id", "plan_id"),
    "completion_verifier": ("workflow_id", "plan_id"),
    "ctf_protocol_session": ("workflow_id", "plan_id"),
}
OUTCOMES = frozenset({"success", "error"})
_CONTEXT: ContextVar[dict[str, str] | None] = ContextVar(
    "mythic_telemetry_context", default=None
)


class TelemetryError(ValueError):
    """Raised when a telemetry event or ledger fails integrity validation."""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _has_link_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            if current.is_symlink() or (
                hasattr(current, "is_junction") and current.is_junction()
            ):
                return True
        except OSError:
            return True
    return False


def default_telemetry_path() -> Path:
    return default_workflow_path().with_name("execution-telemetry.sqlite3")


@contextmanager
def telemetry_context(**identity: str) -> Iterator[None]:
    """Bind non-secret plan/workflow identity to nested boundary measurements."""
    allowed = {"plan_id", "workflow_id", "task_id", "task_class_id"}
    if set(identity) - allowed or any(
        not isinstance(v, str) or not v for v in identity.values()
    ):
        raise TelemetryError("telemetry context contains invalid identity fields")
    merged = {**(_CONTEXT.get() or {}), **identity}
    token = _CONTEXT.set(merged)
    try:
        yield
    finally:
        _CONTEXT.reset(token)


class TelemetryLedger:
    """Append-only SQLite event chain with transactional global sequencing."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else default_telemetry_path()
        if _has_link_component(self.path):
            raise TelemetryError(
                "telemetry database path contains a symlink or junction"
            )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if _has_link_component(self.path.parent):
            raise TelemetryError(
                "telemetry database directory contains a symlink or junction"
            )
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=15000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _initialize(self) -> None:
        # Multiple workflow workers can construct a ledger for the same file at
        # once. SQLite may return SQLITE_BUSY immediately when concurrent
        # connections switch the database into WAL mode, even with busy_timeout
        # configured. Serialize in-process schema initialization and retain a
        # bounded retry for another process initializing the same ledger.
        with _INITIALIZE_LOCK:
            db = self._connect()
            try:
                deadline = monotonic() + 15.0
                while True:
                    try:
                        db.execute("PRAGMA journal_mode=WAL")
                        break
                    except sqlite3.OperationalError as exc:
                        remaining = deadline - monotonic()
                        if "locked" not in str(exc).casefold() or remaining <= 0:
                            raise
                        sleep(min(0.025, remaining))

                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version not in {0, SCHEMA_VERSION}:
                    raise TelemetryError("telemetry ledger schema version is unsupported")
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS telemetry_events (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_json TEXT NOT NULL,
                        previous_sha256 TEXT NOT NULL,
                        event_sha256 TEXT NOT NULL UNIQUE
                    );
                    CREATE TRIGGER IF NOT EXISTS telemetry_no_update
                    BEFORE UPDATE ON telemetry_events BEGIN SELECT RAISE(ABORT, 'append-only telemetry'); END;
                    CREATE TRIGGER IF NOT EXISTS telemetry_no_delete
                    BEFORE DELETE ON telemetry_events BEGIN SELECT RAISE(ABORT, 'append-only telemetry'); END;
                """)
                db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            finally:
                db.close()

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(event, dict) or set(event) != {
            "event_id",
            "captured_at",
            "boundary",
            "provider",
            "operation",
            "outcome",
            "duration_ms",
            "request_bytes",
            "response_bytes",
            "prompt_tokens",
            "completion_tokens",
            "http_status",
            "identity",
        }:
            raise TelemetryError("telemetry event fields do not match schema v1")
        if event["boundary"] not in BOUNDARIES or event["outcome"] not in OUTCOMES:
            raise TelemetryError("telemetry boundary or outcome is unsupported")
        for key in ("duration_ms", "request_bytes", "response_bytes"):
            if type(event[key]) is not int or event[key] < 0 or event[key] > 86_400_000:
                raise TelemetryError(f"telemetry {key} is invalid")
        for key in ("prompt_tokens", "completion_tokens", "http_status"):
            if event[key] is not None and (
                type(event[key]) is not int or event[key] < 0
            ):
                raise TelemetryError(f"telemetry {key} is invalid")
        if not isinstance(event["identity"], dict) or set(event["identity"]) - {
            "plan_id",
            "workflow_id",
            "task_id",
            "task_class_id",
        }:
            raise TelemetryError("telemetry identity is malformed")
        if not isinstance(event["event_id"], str) or not re.fullmatch(
            r"tev-[0-9a-f]{32}", event["event_id"]
        ):
            raise TelemetryError("telemetry event ID is malformed")
        try:
            captured = datetime.fromisoformat(str(event["captured_at"]))
        except ValueError as exc:
            raise TelemetryError("telemetry capture timestamp is malformed") from exc
        if captured.tzinfo is None:
            raise TelemetryError("telemetry capture timestamp must include a timezone")
        if any(
            not isinstance(v, str) or len(v) > 128 for v in event["identity"].values()
        ):
            raise TelemetryError("telemetry identity value is malformed")
        if not isinstance(event["provider"], str) or len(event["provider"]) > 64:
            raise TelemetryError("telemetry provider is malformed")
        if not isinstance(event["operation"], str) or len(event["operation"]) > 80:
            raise TelemetryError("telemetry operation is malformed")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT sequence, event_sha256 FROM telemetry_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            sequence = (row["sequence"] + 1) if row else 1
            previous = row["event_sha256"] if row else "0" * 64
            event_json = _canonical(event)
            event_hash = _digest(
                {"sequence": sequence, "event": event, "previous_sha256": previous}
            )
            db.execute(
                "INSERT INTO telemetry_events(sequence,event_json,previous_sha256,event_sha256) VALUES(?,?,?,?)",
                (sequence, event_json, previous, event_hash),
            )
            db.commit()
            return {
                "sequence": sequence,
                **event,
                "previous_sha256": previous,
                "event_sha256": event_hash,
            }
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def read_verified(self, *, limit: int = 10000) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise TelemetryError("telemetry read limit must be 1-10000")
        db = self._connect()
        try:
            db.execute("BEGIN")
            total = db.execute("SELECT COUNT(*) FROM telemetry_events").fetchone()[0]
            if total > limit:
                raise TelemetryError(
                    "telemetry ledger exceeds one verified read window; export or archive it before summarizing"
                )
            rows = db.execute(
                "SELECT sequence,event_json,previous_sha256,event_sha256 FROM telemetry_events ORDER BY sequence LIMIT ?",
                (limit,),
            ).fetchall()
            db.commit()
        finally:
            db.close()
        previous = "0" * 64
        result = []
        for expected, row in enumerate(rows, 1):
            try:
                event = json.loads(row["event_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise TelemetryError("telemetry event JSON is corrupt") from exc
            digest = _digest(
                {"sequence": expected, "event": event, "previous_sha256": previous}
            )
            if (
                row["sequence"] != expected
                or row["previous_sha256"] != previous
                or row["event_sha256"] != digest
            ):
                raise TelemetryError(
                    "telemetry hash chain or sequence validation failed"
                )
            result.append(
                {
                    "sequence": expected,
                    **event,
                    "previous_sha256": previous,
                    "event_sha256": digest,
                }
            )
            previous = digest
        return result


def summarize_trusted_telemetry(
    events: list[dict[str, Any]], *, workflow_id: str | None = None
) -> dict[str, Any]:
    """Summarize verified boundary events, optionally scoped to one workflow.

    The complete ledger chain is verified before filtering so a workflow subset
    cannot disguise a missing, reordered, or tampered global event.
    """
    if not isinstance(events, list):
        raise TelemetryError("telemetry summary requires a verified event list")
    previous = "0" * 64
    for expected, event in enumerate(events, 1):
        if not isinstance(event, dict) or event.get("sequence") != expected:
            raise TelemetryError(
                "telemetry summary requires a complete verified ledger sequence"
            )
        supplied = event.get("event_sha256")
        event_body = {
            key: value
            for key, value in event.items()
            if key not in {"sequence", "previous_sha256", "event_sha256"}
        }
        if event.get("previous_sha256") != previous or supplied != _digest(
            {"sequence": expected, "event": event_body, "previous_sha256": previous}
        ):
            raise TelemetryError("telemetry summary rejected an unverified event")
        previous = supplied
    if workflow_id is not None and (
        not isinstance(workflow_id, str)
        or not re.fullmatch(r"wf-[0-9a-f]{32}", workflow_id)
    ):
        raise TelemetryError(
            "workflow-scoped telemetry summary requires a valid workflow ID"
        )
    selected_events = (
        [
            event
            for event in events
            if event.get("identity", {}).get("workflow_id") == workflow_id
        ]
        if workflow_id is not None
        else events
    )
    summaries = {}
    trusted_event_count = 0
    trusted_source_event_count = 0
    unbound_source_event_count = 0
    for boundary in sorted(BOUNDARIES):
        source_selected = [
            event
            for event in selected_events
            if event.get("boundary") == boundary
            and event.get("provider") in TRUSTED_PROVIDERS[boundary]
        ]
        bound_selected = [
            event
            for event in source_selected
            if all(
                event.get("identity", {}).get(key) for key in REQUIRED_CONTEXT[boundary]
            )
        ]
        trusted_source_event_count += len(bound_selected)
        unbound_source_event_count += len(source_selected) - len(bound_selected)
        selected = [
            event
            for event in bound_selected
            if type(event.get("duration_ms")) is int and event["duration_ms"] > 0
        ]
        durations = [
            event["duration_ms"]
            for event in selected
            if event.get("outcome") == "success"
        ]
        trusted_event_count += len(selected)
        errors = sum(event.get("outcome") == "error" for event in selected)
        summaries[boundary] = {
            "observations": len(selected),
            "excluded_unbound_events": len(source_selected) - len(bound_selected),
            "excluded_invalid_measurements": len(bound_selected) - len(selected),
            "successful_observations": len(durations),
            "error_observations": errors,
            "median_success_duration_ms": median(durations) if durations else None,
            "p95_success_duration_ms": sorted(durations)[
                max(0, math.ceil(len(durations) * 0.95) - 1)
            ]
            if durations
            else None,
            "minimum_observation_gate_met": len(durations) >= 5 and len(selected) >= 5,
        }
    body = {
        "schema_version": SCHEMA_VERSION,
        "event_count": len(events),
        "selected_event_count": len(selected_events),
        "workflow_id": workflow_id,
        "trusted_event_count": trusted_event_count,
        "ignored_untrusted_source_events": len(events)
        - trusted_source_event_count
        - unbound_source_event_count,
        "ignored_unbound_events": unbound_source_event_count,
        "ignored_invalid_measurement_events": trusted_source_event_count
        - trusted_event_count,
        "first_sequence": selected_events[0]["sequence"] if selected_events else None,
        "last_sequence": selected_events[-1]["sequence"] if selected_events else None,
        "last_event_sha256": selected_events[-1]["event_sha256"]
        if selected_events
        else None,
        "boundaries": summaries,
        "adaptive_decision_eligible": False,
        "limitations": [
            "A local hash chain detects modification but is not an external hardware-backed signature.",
            "Boundary timing is not an end-to-end objective-quality or security-success metric.",
            "Adaptive profile changes still require paired verified workloads and explicit human approval.",
        ],
    }
    return {**body, "summary_sha256": _digest(body)}


def persist_telemetry_summary(
    summary: dict[str, Any], *, ledger_path: Path | None = None
) -> str:
    """Persist a summary as an immutable content-addressed local artifact."""
    if not isinstance(summary, dict) or summary.get("schema_version") != SCHEMA_VERSION:
        raise TelemetryError("telemetry summary artifact has an unsupported schema")
    raw = _canonical(summary).encode("utf-8")
    artifact_sha256 = hashlib.sha256(raw).hexdigest()
    base = (ledger_path or default_telemetry_path()).parent
    directory = base / "artifacts" / "sha256"
    if _has_link_component(directory):
        raise TelemetryError(
            "telemetry artifact directory contains a symlink or junction"
        )
    directory.mkdir(parents=True, exist_ok=True)
    if _has_link_component(directory):
        raise TelemetryError(
            "telemetry artifact directory changed to a symlink or junction"
        )
    target = directory / f"{artifact_sha256}.json"
    if target.is_symlink():
        raise TelemetryError("existing telemetry artifact is a symlink")
    if target.exists():
        if not target.is_file() or target.read_bytes() != raw:
            raise TelemetryError(
                "existing telemetry artifact conflicts with its content hash"
            )
        return artifact_sha256
    temporary = directory / f".{artifact_sha256}.{uuid.uuid4().hex}.tmp"
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if target.exists():
            if target.is_symlink() or target.read_bytes() != raw:
                raise TelemetryError(
                    "concurrent telemetry artifact conflicts with its content hash"
                )
        else:
            os.replace(temporary, target)
        try:
            target.chmod(0o444)
        except OSError:
            pass
    finally:
        temporary.unlink(missing_ok=True)
    return artifact_sha256


def workflow_telemetry_summary(workflow_id: str) -> tuple[dict[str, Any], str | None]:
    """Build and persist a workflow-scoped summary from the verified global ledger."""
    ledger = TelemetryLedger()
    events = ledger.read_verified()
    summary = summarize_trusted_telemetry(events, workflow_id=workflow_id)
    if summary["selected_event_count"] == 0:
        return summary, None
    return summary, persist_telemetry_summary(summary, ledger_path=ledger.path)


def record_boundary_event(
    *,
    boundary: str,
    provider: str,
    operation: str,
    outcome: str,
    duration_ms: int,
    request_bytes: int = 0,
    response_bytes: int = 0,
    prompt_tokens: int | None = None,
    completion_tokens: int | None = None,
    http_status: int | None = None,
    identity: dict[str, str] | None = None,
    ledger: TelemetryLedger | None = None,
) -> dict[str, Any]:
    """Record metadata only; never accept prompt, response, target or credentials."""
    context = dict(_CONTEXT.get() or {})
    if identity:
        if set(identity) - {"plan_id", "workflow_id", "task_id", "task_class_id"}:
            raise TelemetryError("telemetry identity contains unsupported fields")
        context.update(identity)
    # Millisecond telemetry has a 1 ms lower resolution; a rounded zero is not
    # a meaningful performance observation.
    if type(duration_ms) is int and duration_ms == 0:
        duration_ms = 1
    event = {
        "event_id": f"tev-{uuid.uuid4().hex}",
        "captured_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "boundary": boundary,
        "provider": provider[:64],
        "operation": operation[:80],
        "outcome": outcome,
        "duration_ms": duration_ms,
        "request_bytes": request_bytes,
        "response_bytes": response_bytes,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "http_status": http_status,
        "identity": context,
    }
    return (ledger or TelemetryLedger()).append(event)
