"""Bounded MYTHIC workflow for the operator-spawned HTB Dynamic Paths CTF."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from mythic_paths import private_data_root
from typing import Any

from .ctf_instance import CTFInstanceError, validate_ctf_endpoint
from .execution_telemetry import (
    TelemetryError,
    TelemetryLedger,
    record_boundary_event,
    telemetry_context,
)
from .intake import load_intake
from .planning import PlanError, load_plan

CHALLENGE_ID = "dynamic_paths"
SOLVER_VERSION = "1.0.0"
TELEMETRY_PROVIDER = "HTB-dynamic_paths-v1"
FLAG_RE = re.compile(r"^HTB\{[^}\r\n]{1,200}\}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class DynamicPathsError(RuntimeError):
    """Raised when the pinned Dynamic Paths workflow is invalid or unverifiable."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _root() -> Path:
    base = private_data_root()
    return base / "ctf" / CHALLENGE_ID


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


def _write_atomic(path: Path, raw: bytes) -> None:
    if _has_link_component(path.parent) or path.is_symlink():
        raise DynamicPathsError("run artifact path contains a symlink or junction")
    path.parent.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path.parent) or path.is_symlink():
        raise DynamicPathsError("run artifact path changed to a symlink or junction")
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists() and path.read_bytes() != raw:
            raise DynamicPathsError(
                f"refusing to overwrite conflicting artifact: {path.name}"
            )
        if not path.exists():
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _append_event(
    path: Path, run_id: str, event_type: str, payload: dict[str, Any]
) -> dict[str, Any]:
    if _has_link_component(path.parent) or path.is_symlink():
        raise DynamicPathsError("event history path contains a symlink or junction")
    events = _read_events(path) if path.exists() else []
    body = {
        "sequence": len(events) + 1,
        "run_id": run_id,
        "event_type": event_type,
        "captured_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "payload": payload,
        "previous_sha256": events[-1]["event_sha256"] if events else "0" * 64,
    }
    event = {**body, "event_sha256": _sha(_canonical(body))}
    with path.open("ab") as handle:
        handle.write(_canonical(event) + b"\n")
        handle.flush()
        os.fsync(handle.fileno())
    return event


def _read_events(path: Path) -> list[dict[str, Any]]:
    if _has_link_component(path.parent) or path.is_symlink():
        raise DynamicPathsError("event history contains a symlink or junction")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise DynamicPathsError("event history is unavailable") from exc
    result: list[dict[str, Any]] = []
    previous = "0" * 64
    for expected, line in enumerate(lines, 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise DynamicPathsError("event history contains invalid JSON") from exc
        if not isinstance(event, dict):
            raise DynamicPathsError("event is not a JSON object")
        body = {key: value for key, value in event.items() if key != "event_sha256"}
        if (
            event.get("sequence") != expected
            or event.get("previous_sha256") != previous
            or event.get("event_sha256") != _sha(_canonical(body))
        ):
            raise DynamicPathsError("event chain or sequence validation failed")
        previous = event["event_sha256"]
        result.append(event)
    return result


def _verify_protocol_transcript(raw: bytes, flag: str) -> dict[str, int]:
    """Reconstruct both directions from length-framed socket transcript records."""
    server = bytearray()
    client = bytearray()
    offset = 0
    header = re.compile(rb"< (SERVER|CLIENT) ([0-9]{1,8}) >\n")
    while offset < len(raw):
        match = header.match(raw, offset)
        if match is None:
            raise DynamicPathsError(
                "session transcript contains an invalid direction/length frame"
            )
        direction = match.group(1)
        length = int(match.group(2))
        start = match.end()
        end = start + length
        if end > len(raw):
            raise DynamicPathsError("session transcript contains a truncated frame")
        target = server if direction == b"SERVER" else client
        target.extend(raw[start:end])
        offset = end
    round_markers = re.findall(rb"(?m)^Test\s+([0-9]{1,3})/100\s*$", bytes(server))
    expected_markers = [str(number).encode("ascii") for number in range(1, 101)]
    answers = bytes(client).splitlines()
    if round_markers != expected_markers:
        raise DynamicPathsError(
            "server transcript does not contain the exact 1..100 round sequence"
        )
    if len(answers) != 100 or any(
        re.fullmatch(rb"[0-9]+", item) is None for item in answers
    ):
        raise DynamicPathsError(
            "client transcript does not contain exactly 100 integer answers"
        )
    if flag.encode("ascii") not in server:
        raise DynamicPathsError(
            "returned flag is not present in the captured server transcript"
        )
    return {"server_round_markers": len(round_markers), "client_answers": len(answers)}


def _verified_inputs(
    intake_id: str, planning_preview_id: str
) -> tuple[dict[str, Any], dict[str, Any], bytes, str]:
    try:
        intake = load_intake(intake_id)
        preview = load_plan(planning_preview_id)
    except (PlanError, OSError, ValueError) as exc:
        raise DynamicPathsError(
            f"MYTHIC intake or planning preview is invalid: {exc}"
        ) from exc
    if (
        preview.get("intake_id") != intake_id
        or preview.get("status") != "proposed_for_human_review"
        or preview.get("execution_authorized") is not False
        or preview.get("scope", {}).get("primary_domain") != "programming"
    ):
        raise DynamicPathsError(
            "planning preview must match this programming intake and remain non-authorizing"
        )
    refs = preview.get("artifact_refs")
    if not isinstance(refs, list) or not any(
        item.get("relative_path") == "challenge_statement.md"
        and isinstance(item.get("sha256"), str)
        for item in refs
        if isinstance(item, dict)
    ):
        raise DynamicPathsError(
            "planning preview does not bind the preserved challenge statement"
        )
    artifact = next(
        (
            item
            for item in intake.get("artifacts", [])
            if item.get("relative_path") == "challenge_statement.md"
        ),
        None,
    )
    if not isinstance(artifact, dict) or artifact.get("status") != "preserved":
        raise DynamicPathsError(
            "intake does not contain a preserved challenge statement"
        )
    store = private_data_root() / "intake"
    blob_path = (store / str(artifact.get("blob", ""))).resolve(strict=True)
    try:
        blob_path.relative_to(store.resolve(strict=True))
    except ValueError as exc:
        raise DynamicPathsError(
            "challenge statement blob resolves outside the MYTHIC content store"
        ) from exc
    statement = blob_path.read_bytes()
    digest = _sha(statement)
    if digest != artifact.get("sha256"):
        raise DynamicPathsError(
            "preserved challenge statement failed SHA-256 verification"
        )
    if not any(
        isinstance(item, dict)
        and item.get("relative_path") == "challenge_statement.md"
        and item.get("sha256") == digest
        for item in refs
    ):
        raise DynamicPathsError(
            "planning preview statement hash differs from the preserved intake"
        )
    decoded = statement.decode("utf-8-sig")
    for required in ("Dynamic Paths", "HTB"):
        if required.casefold() not in decoded.casefold():
            raise DynamicPathsError(
                f"challenge statement is missing its pinned identity: {required}"
            )
    return intake, preview, statement, digest


def _validate_endpoint(host: str, port: int) -> tuple[str, int]:
    try:
        return validate_ctf_endpoint(host, port)
    except CTFInstanceError as exc:
        raise DynamicPathsError(str(exc)) from exc


def run_dynamic_paths(
    intake_id: str,
    *,
    planning_preview_id: str,
    confirm_authorized_instance: bool,
    host: str,
    port: int,
    on_run_created: Callable[[dict[str, Any]], None] | None = None,
    orchestration_workflow_id: str | None = None,
) -> dict[str, Any]:
    if confirm_authorized_instance is not True:
        raise DynamicPathsError(
            "explicit confirmation of the operator-spawned HTB instance is required"
        )
    host, port = _validate_endpoint(host, port)
    if orchestration_workflow_id is not None and not re.fullmatch(
        r"wf-[0-9a-f]{32}", orchestration_workflow_id
    ):
        raise DynamicPathsError("orchestration workflow ID is malformed")
    _intake, preview, _statement, statement_sha = _verified_inputs(
        intake_id, planning_preview_id
    )
    solver_source = (
        Path(__file__).resolve().parents[1] / "scripts" / "ctf_dynamic_paths_solver.py"
    )
    if not solver_source.is_file() or _has_link_component(solver_source):
        raise DynamicPathsError(
            "reviewed Dynamic Paths solver source is missing or linked"
        )
    solver_bytes = solver_source.read_bytes()
    solver_sha = _sha(solver_bytes)
    run_id = f"dp-{uuid.uuid4().hex}"
    run_dir = _root() / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    if _has_link_component(run_dir):
        raise DynamicPathsError("new run directory contains a symlink or junction")
    snapshot = run_dir / "solver.py"
    _write_atomic(snapshot, solver_bytes)
    transcript_path = run_dir / "transcript.bin"
    _write_atomic(transcript_path, b"")
    plan = {
        "schema_version": 1,
        "run_id": run_id,
        "workflow_id": run_id,
        "orchestration_workflow_id": orchestration_workflow_id,
        "task_class_id": "ctf_dynamic_paths",
        "challenge_id": CHALLENGE_ID,
        "intake_id": intake_id,
        "planning_preview_id": planning_preview_id,
        "planning_preview_integrity_sha256": preview["integrity_sha256"],
        "challenge_statement_sha256": statement_sha,
        "endpoint": {"host": host, "port": port, "protocol": "TCP"},
        "solver_version": SOLVER_VERSION,
        "solver_sha256": solver_sha,
        "solver_snapshot_sha256": _sha(snapshot.read_bytes()),
        "authorization": "operator_confirmed_spawned_htb_ctf_instance",
        "network_policy": {
            "connections": 1,
            "host_discovery": False,
            "port_scanning": False,
            "endpoint_expansion": False,
            "automatic_retry": False,
            "remote_command_execution": False,
        },
        "created_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }
    plan["plan_sha256"] = _sha(_canonical(plan))
    _write_atomic(run_dir / "plan.json", _canonical(plan) + b"\n")
    events_path = run_dir / "events.jsonl"
    _append_event(
        events_path,
        run_id,
        "workflow_created",
        {
            "plan_sha256": plan["plan_sha256"],
            "intake_id": intake_id,
            "planning_preview_id": planning_preview_id,
        },
    )
    _append_event(
        events_path,
        run_id,
        "endpoint_pinned",
        {"host": host, "port": port, "single_connection_only": True},
    )
    _append_event(
        events_path,
        run_id,
        "solver_snapshotted",
        {
            "solver_sha256": solver_sha,
            "solver_snapshot_sha256": plan["solver_snapshot_sha256"],
        },
    )

    execution: dict[str, Any] | None = None
    failure: dict[str, Any] | None = None
    telemetry_receipt = None
    try:
        if on_run_created is not None:
            on_run_created(
                {
                    "run_id": run_id,
                    "plan_sha256": plan["plan_sha256"],
                    "endpoint": {"host": host, "port": port, "protocol": "TCP"},
                }
            )
        completed = subprocess.run(
            [
                sys.executable,
                str(snapshot),
                "--host",
                host,
                "--port",
                str(port),
                "--transcript-path",
                str(transcript_path),
                "--confirm-authorized-htb-instance",
            ],
            cwd=str(run_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=240,
            check=False,
            shell=False,
        )
        if completed.returncode != 0:
            try:
                solver_error = json.loads(completed.stderr)
            except json.JSONDecodeError:
                solver_error = {
                    "error": "solver_failed",
                    "message": completed.stderr[:1000],
                }
            metrics = (
                solver_error.get("metrics") if isinstance(solver_error, dict) else None
            )
            if isinstance(metrics, dict):
                failure = {
                    "kind": str(solver_error.get("error") or "solver_failed"),
                    "detail": str(solver_error.get("message") or "solver failed")[
                        :1000
                    ],
                    "diagnostics": metrics,
                }
            else:
                failure = {
                    "kind": "solver_failed",
                    "detail": str(solver_error.get("message") or "solver failed")[
                        :1000
                    ],
                }
            _append_event(
                events_path,
                run_id,
                "remote_session_uncertain",
                {
                    "returncode": completed.returncode,
                    "no_automatic_retry": True,
                    "failure_kind": failure["kind"],
                },
            )
        else:
            try:
                execution = json.loads(completed.stdout)
            except json.JSONDecodeError as exc:
                raise DynamicPathsError("solver returned malformed JSON") from exc
            if (
                not isinstance(execution, dict)
                or execution.get("challenge_id") != CHALLENGE_ID
                or execution.get("host") != host
                or execution.get("port") != port
                or execution.get("completed_rounds") != 100
                or execution.get("total_rounds") != 100
                or not isinstance(execution.get("flag"), str)
                or not FLAG_RE.fullmatch(execution["flag"])
                or execution.get("transcript_sha256")
                != _sha(transcript_path.read_bytes())
            ):
                raise DynamicPathsError(
                    "solver result failed endpoint, round-count, flag, or transcript validation"
                )
    except subprocess.TimeoutExpired:
        execution = None
        failure = {
            "kind": "session_timeout",
            "detail": "240-second solver deadline expired",
        }
        _append_event(
            events_path,
            run_id,
            "remote_session_uncertain",
            {"no_automatic_retry": True, "failure_kind": "session_timeout"},
        )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        DynamicPathsError,
        subprocess.SubprocessError,
    ) as exc:
        execution = None
        failure = {"kind": type(exc).__name__, "detail": str(exc)[:1000]}
        _append_event(
            events_path,
            run_id,
            "remote_session_uncertain",
            {"no_automatic_retry": True, "failure_kind": type(exc).__name__},
        )

    measured = execution
    if measured is None and failure is not None:
        measured = (
            failure.get("diagnostics")
            if isinstance(failure.get("diagnostics"), dict)
            else None
        )
    if (
        isinstance(measured, dict)
        and type(measured.get("duration_ms")) is int
        and measured["duration_ms"] > 0
    ):
        try:
            with telemetry_context(
                plan_id=planning_preview_id,
                workflow_id=orchestration_workflow_id or run_id,
                task_id=CHALLENGE_ID,
                task_class_id="ctf_dynamic_paths",
            ):
                telemetry_receipt = record_boundary_event(
                    boundary="ctf_protocol_session",
                    provider=TELEMETRY_PROVIDER,
                    operation="single_dynamic_paths_session",
                    outcome="success" if execution is not None else "error",
                    duration_ms=measured["duration_ms"],
                    request_bytes=measured.get("request_bytes", 0),
                    response_bytes=measured.get("response_bytes", 0),
                )
            _append_event(
                events_path,
                run_id,
                "execution_telemetry_recorded",
                {
                    "sequence": telemetry_receipt["sequence"],
                    "event_sha256": telemetry_receipt["event_sha256"],
                    "outcome": telemetry_receipt["outcome"],
                },
            )
        except (
            TelemetryError,
            OSError,
            ValueError,
            RuntimeError,
            sqlite3.Error,
        ) as exc:
            failure = failure or {
                "kind": "telemetry_persistence_failed",
                "detail": str(exc)[:1000],
            }
            _append_event(
                events_path,
                run_id,
                "telemetry_persistence_failed",
                {"error_type": type(exc).__name__},
            )
    else:
        _append_event(
            events_path,
            run_id,
            "telemetry_not_emitted",
            {"reason": "no verified execution-boundary timing available"},
        )

    transcript_sha = (
        _sha(transcript_path.read_bytes()) if transcript_path.is_file() else None
    )
    if execution is None:
        report = {
            "schema_version": 1,
            "run_id": run_id,
            "workflow_id": run_id,
            "orchestration_workflow_id": orchestration_workflow_id,
            "plan_id": planning_preview_id,
            "challenge_id": CHALLENGE_ID,
            "status": "uncertain",
            "summary": "The remote session did not return a verifiable 100-round result. Do not replay this run.",
            "endpoint": {"host": host, "port": port},
            "intake_id": intake_id,
            "planning_preview_id": planning_preview_id,
            "challenge_statement_sha256": statement_sha,
            "solver_sha256": solver_sha,
            "transcript_sha256": transcript_sha,
            "failure": failure,
            "telemetry_sequence": telemetry_receipt["sequence"]
            if telemetry_receipt
            else None,
            "telemetry_event_sha256": telemetry_receipt["event_sha256"]
            if telemetry_receipt
            else None,
            "human_review_required": True,
        }
        report["report_sha256"] = _sha(_canonical(report))
        _write_atomic(run_dir / "report.json", _canonical(report) + b"\n")
        _write_atomic(
            run_dir / "report.md",
            (
                f"# HTB Dynamic Paths — uncertain\n\nRun: `{run_id}`\n\n{report['summary']}\n\nNo automatic retry is permitted.\n"
            ).encode(),
        )
        _append_event(
            events_path,
            run_id,
            "run_closed_uncertain",
            {"report_sha256": report["report_sha256"], "no_replay": True},
        )
        verify_dynamic_paths_run(run_id)
        return {**report, "run_directory": str(run_dir)}

    flag_bytes = (execution["flag"] + "\n").encode("utf-8")
    _write_atomic(run_dir / "flag.txt", flag_bytes)
    public_execution = {key: value for key, value in execution.items() if key != "flag"}
    public_execution["flag_sha256"] = _sha(flag_bytes)
    _write_atomic(run_dir / "execution.json", _canonical(public_execution) + b"\n")
    _append_event(
        events_path,
        run_id,
        "result_artifacts_persisted",
        {"flag_sha256": _sha(flag_bytes), "transcript_sha256": transcript_sha},
    )
    report = {
        "schema_version": 1,
        "run_id": run_id,
        "workflow_id": run_id,
        "orchestration_workflow_id": orchestration_workflow_id,
        "plan_id": planning_preview_id,
        "challenge_id": CHALLENGE_ID,
        "status": "completed_verified" if telemetry_receipt else "completed_unverified",
        "summary": "The spawned HTB challenge returned a flag after all 100 dynamic-programming rounds; local evidence and provenance checks passed.",
        "endpoint": {"host": host, "port": port},
        "intake_id": intake_id,
        "planning_preview_id": planning_preview_id,
        "challenge_statement_sha256": statement_sha,
        "solver_sha256": solver_sha,
        "transcript_sha256": transcript_sha,
        "flag_sha256": _sha(flag_bytes),
        "execution_sha256": _sha(_canonical(public_execution) + b"\n"),
        "completed_rounds": execution["completed_rounds"],
        "total_rounds": execution["total_rounds"],
        "duration_ms": execution["duration_ms"],
        "request_bytes": execution["request_bytes"],
        "response_bytes": execution["response_bytes"],
        "telemetry_sequence": telemetry_receipt["sequence"]
        if telemetry_receipt
        else None,
        "telemetry_event_sha256": telemetry_receipt["event_sha256"]
        if telemetry_receipt
        else None,
        "human_review_required": True,
        "integrity_model": "local_sha256_and_hash_chained_events_not_hardware_attestation",
    }
    report["report_sha256"] = _sha(_canonical(report))
    _write_atomic(run_dir / "report.json", _canonical(report) + b"\n")
    _write_atomic(
        run_dir / "report.md",
        (
            f"# HTB Dynamic Paths — {report['status']}\n\nRun: `{run_id}`\n\nEndpoint: `{host}:{port}`\n\nRounds: 100/100\n\nDuration: {execution['duration_ms']} ms\n\nTranscript SHA-256: `{transcript_sha}`\n\nFlag is preserved separately in `flag.txt`.\n"
        ).encode(),
    )
    _append_event(
        events_path,
        run_id,
        "completion_verified",
        {
            "report_sha256": report["report_sha256"],
            "flag_sha256": report["flag_sha256"],
        },
    )
    verify_dynamic_paths_run(run_id)
    return {**report, "run_directory": str(run_dir), "flag": execution["flag"]}


def verify_dynamic_paths_run(run_id: str) -> dict[str, Any]:
    if not isinstance(run_id, str) or not re.fullmatch(r"dp-[0-9a-f]{32}", run_id):
        raise DynamicPathsError("invalid Dynamic Paths run ID")
    run_dir = _root() / "runs" / run_id
    if _has_link_component(run_dir):
        raise DynamicPathsError("run directory contains a symlink or junction")
    try:
        plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
        report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DynamicPathsError("run plan or report is missing or malformed") from exc
    if plan.get("plan_sha256") != _sha(
        _canonical({key: value for key, value in plan.items() if key != "plan_sha256"})
    ):
        raise DynamicPathsError("run plan digest is invalid")
    if report.get("report_sha256") != _sha(
        _canonical(
            {key: value for key, value in report.items() if key != "report_sha256"}
        )
    ):
        raise DynamicPathsError("run report digest is invalid")
    if (
        plan.get("run_id") != run_id
        or report.get("run_id") != run_id
        or plan.get("challenge_id") != CHALLENGE_ID
        or report.get("challenge_id") != CHALLENGE_ID
        or report.get("orchestration_workflow_id")
        != plan.get("orchestration_workflow_id")
    ):
        raise DynamicPathsError("run identity does not match its plan and report")
    host, port = _validate_endpoint(
        plan.get("endpoint", {}).get("host"), plan.get("endpoint", {}).get("port")
    )
    if report.get("endpoint") != {"host": host, "port": port}:
        raise DynamicPathsError("report endpoint differs from the immutable run plan")
    try:
        preview = load_plan(str(plan.get("planning_preview_id", "")))
        intake = load_intake(str(plan.get("intake_id", "")))
    except (PlanError, OSError, ValueError) as exc:
        raise DynamicPathsError(
            "bound MYTHIC planning preview or intake is no longer valid"
        ) from exc
    if (
        preview.get("intake_id") != plan.get("intake_id")
        or preview.get("integrity_sha256")
        != plan.get("planning_preview_integrity_sha256")
        or preview.get("execution_authorized") is not False
        or report.get("planning_preview_id") != plan.get("planning_preview_id")
    ):
        raise DynamicPathsError(
            "run is not bound to its original non-authorizing planning preview"
        )
    artifact = next(
        (
            item
            for item in intake.get("artifacts", [])
            if item.get("relative_path") == "challenge_statement.md"
        ),
        None,
    )
    if (
        not isinstance(artifact, dict)
        or artifact.get("sha256") != plan.get("challenge_statement_sha256")
        or report.get("challenge_statement_sha256")
        != plan.get("challenge_statement_sha256")
    ):
        raise DynamicPathsError(
            "challenge statement provenance differs from the run plan"
        )
    solver_snapshot = run_dir / "solver.py"
    if (
        not solver_snapshot.is_file()
        or _sha(solver_snapshot.read_bytes()) != plan.get("solver_snapshot_sha256")
        or plan.get("solver_sha256") != plan.get("solver_snapshot_sha256")
    ):
        raise DynamicPathsError("solver snapshot failed its immutable digest")
    transcript_path = run_dir / "transcript.bin"
    if not transcript_path.is_file() or _sha(
        transcript_path.read_bytes()
    ) != report.get("transcript_sha256"):
        raise DynamicPathsError("session transcript is missing or failed its digest")
    events = _read_events(run_dir / "events.jsonl")
    if not events:
        raise DynamicPathsError("run event history is empty")
    telemetry_sequence = report.get("telemetry_sequence")
    if telemetry_sequence is not None:
        telemetry = TelemetryLedger().read_verified()
        matches = [
            item for item in telemetry if item.get("sequence") == telemetry_sequence
        ]
        if len(matches) != 1:
            raise DynamicPathsError("report has no unique matching telemetry event")
        event = matches[0]
        expected_outcome = (
            "success" if report.get("status") == "completed_verified" else "error"
        )
        receipt = next(
            (
                item["payload"].get("event_sha256")
                for item in events
                if item["event_type"] == "execution_telemetry_recorded"
                and item["payload"].get("sequence") == telemetry_sequence
            ),
            None,
        )
        if (
            event.get("boundary") != "ctf_protocol_session"
            or event.get("provider") != TELEMETRY_PROVIDER
            or event.get("outcome") != expected_outcome
            or event.get("event_sha256")
            != (report.get("telemetry_event_sha256") or receipt)
            or event.get("identity", {}).get("workflow_id")
            != (plan.get("orchestration_workflow_id") or run_id)
            or event.get("identity", {}).get("plan_id")
            != plan.get("planning_preview_id")
            or event.get("identity", {}).get("task_class_id") != "ctf_dynamic_paths"
            or type(event.get("duration_ms")) is not int
            or event["duration_ms"] <= 0
        ):
            raise DynamicPathsError(
                "execution telemetry failed provenance verification"
            )
    if report.get("status") == "uncertain":
        if (
            (run_dir / "flag.txt").exists()
            or (run_dir / "execution.json").exists()
            or events[-1]["event_type"] != "run_closed_uncertain"
            or events[-1]["payload"].get("no_replay") is not True
        ):
            raise DynamicPathsError(
                "uncertain run contains success artifacts or lacks no-replay closure"
            )
        return {
            "run_id": run_id,
            "status": "uncertain",
            "event_chain_valid": True,
            "no_replay": True,
            "flag_retrieved": False,
            "telemetry_qualified": telemetry_sequence is not None,
            "artifacts_valid": True,
            "run_directory": str(run_dir),
        }
    try:
        flag_bytes = (run_dir / "flag.txt").read_bytes()
        execution_bytes = (run_dir / "execution.json").read_bytes()
        flag = flag_bytes.decode("utf-8").strip()
        execution = json.loads(execution_bytes)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DynamicPathsError(
            "completed run is missing valid flag or execution artifacts"
        ) from exc
    if (
        report.get("status") not in {"completed_verified", "completed_unverified"}
        or not FLAG_RE.fullmatch(flag)
        or report.get("flag_sha256") != _sha(flag_bytes)
        or report.get("execution_sha256") != _sha(execution_bytes)
        or report.get("completed_rounds") != 100
        or report.get("total_rounds") != 100
        or execution.get("completed_rounds") != 100
        or execution.get("transcript_sha256") != report.get("transcript_sha256")
        or events[-1]["event_type"] != "completion_verified"
        or events[-1]["payload"].get("report_sha256") != report.get("report_sha256")
    ):
        raise DynamicPathsError(
            "completed run failed independent result or event-chain checks"
        )
    transcript_checks = _verify_protocol_transcript(transcript_path.read_bytes(), flag)
    return {
        "run_id": run_id,
        "status": report["status"],
        "event_chain_valid": True,
        "flag_format_valid": True,
        "flag_sha256_valid": True,
        "transcript_sha256_valid": True,
        "solver_snapshot_valid": True,
        "rounds": "100/100",
        **transcript_checks,
        "telemetry_qualified": telemetry_sequence is not None,
        "artifacts_valid": True,
        "run_directory": str(run_dir),
    }
