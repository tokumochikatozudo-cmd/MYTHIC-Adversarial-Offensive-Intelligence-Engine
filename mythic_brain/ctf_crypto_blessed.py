"""Bounded, one-shot MYTHIC workflow for the supplied HTB crypto_blessed instance."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import uuid
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mythic_paths import private_data_root

from .ctf_instance import CTFInstanceError, validate_ctf_endpoint
from .execution_telemetry import (
    TelemetryError,
    TelemetryLedger,
    record_boundary_event,
    telemetry_context,
)
from .intake import load_intake
from .planning import PlanError, load_plan

CHALLENGE_ID = "crypto_blessed"
EXPECTED_ARCHIVE_NAME = "crypto_blessed.zip"
EXPECTED_MEMBER_NAME = "crypto_blessed/server.py"
SOLVER_VERSION = "1.0.0"
TELEMETRY_PROVIDER = "HTB-crypto_blessed-v2"
FLAG_RE = re.compile(r"^HTB\{[^}\r\n]{1,160}\}$")


class CTFWorkflowError(RuntimeError):
    """Raised when the pinned CTF workflow cannot safely proceed or verify."""


def _validate_endpoint(host: str, port: int) -> tuple[str, int]:
    try:
        return validate_ctf_endpoint(host, port)
    except CTFInstanceError as exc:
        raise CTFWorkflowError(str(exc)) from exc


def _root() -> Path:
    base = private_data_root()
    return base / "ctf" / CHALLENGE_ID


def _solver_python(runtime_root: Path) -> Path:
    """Resolve the isolated CTF venv interpreter on Windows and POSIX hosts."""
    interpreter = (
        Path("Scripts") / "python.exe"
        if os.name == "nt"
        else Path("bin") / "python"
    )
    return runtime_root / ".venv" / interpreter


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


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
        raise CTFWorkflowError("CTF artifact path contains a symlink or junction")
    path.parent.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path.parent) or path.is_symlink():
        raise CTFWorkflowError("CTF artifact path changed to a symlink or junction")
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists() and path.read_bytes() != raw:
            raise CTFWorkflowError(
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
        raise CTFWorkflowError("CTF event path contains a symlink or junction")
    existing = _read_events(path) if path.exists() else []
    previous = existing[-1]["event_sha256"] if existing else "0" * 64
    body = {
        "sequence": len(existing) + 1,
        "run_id": run_id,
        "event_type": event_type,
        "captured_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "payload": payload,
        "previous_sha256": previous,
    }
    event = {**body, "event_sha256": _sha(_canonical(body))}
    with path.open("ab") as handle:
        handle.write(_canonical(event) + b"\n")
        handle.flush()
        os.fsync(handle.fileno())
    return event


def _read_events(path: Path) -> list[dict[str, Any]]:
    if _has_link_component(path.parent) or path.is_symlink():
        raise CTFWorkflowError("CTF event history contains a symlink or junction")
    events: list[dict[str, Any]] = []
    previous = "0" * 64
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise CTFWorkflowError("workflow event history is unavailable") from exc
    for expected, line in enumerate(lines, 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CTFWorkflowError(
                "workflow event history contains invalid JSON"
            ) from exc
        if not isinstance(event, dict):
            raise CTFWorkflowError("workflow event is not an object")
        supplied = event.get("event_sha256")
        body = {key: value for key, value in event.items() if key != "event_sha256"}
        if (
            event.get("sequence") != expected
            or event.get("previous_sha256") != previous
            or supplied != _sha(_canonical(body))
        ):
            raise CTFWorkflowError("workflow event hash chain or sequence is invalid")
        previous = supplied
        events.append(event)
    return events


def _intake_artifacts(intake_id: str) -> tuple[dict[str, Any], bytes, bytes]:
    intake = load_intake(intake_id)
    archive_record = next(
        (
            item
            for item in intake["artifacts"]
            if item.get("relative_path") == EXPECTED_ARCHIVE_NAME
        ),
        None,
    )
    if (
        not isinstance(archive_record, dict)
        or archive_record.get("status") != "preserved"
    ):
        raise CTFWorkflowError(
            "verified intake does not contain the preserved challenge archive"
        )
    member = next(
        (
            item
            for item in archive_record.get("archive", {}).get("members", [])
            if item.get("name") == EXPECTED_MEMBER_NAME
        ),
        None,
    )
    if not isinstance(member, dict) or member.get("status") != "preserved":
        raise CTFWorkflowError(
            "verified intake does not contain the preserved server.py member"
        )

    store = private_data_root() / "intake"
    archive_blob = (store / archive_record["blob"]).resolve(strict=True)
    source_blob = (store / member["blob"]).resolve(strict=True)
    try:
        archive_blob.relative_to(store.resolve(strict=True))
        source_blob.relative_to(store.resolve(strict=True))
    except ValueError as exc:
        raise CTFWorkflowError(
            "intake blob resolved outside the MYTHIC content store"
        ) from exc
    archive_bytes = archive_blob.read_bytes()
    source_bytes = source_blob.read_bytes()
    if _sha(archive_bytes) != archive_record.get("sha256") or _sha(
        source_bytes
    ) != member.get("sha256"):
        raise CTFWorkflowError(
            "preserved challenge input failed its SHA-256 integrity check"
        )
    try:
        with zipfile.ZipFile(archive_blob) as archive:
            names = [item.filename for item in archive.infolist()]
            if names != ["crypto_blessed/", EXPECTED_MEMBER_NAME]:
                raise CTFWorkflowError(
                    "challenge archive member inventory differs from the reviewed intake"
                )
            embedded = archive.read(EXPECTED_MEMBER_NAME)
    except (OSError, zipfile.BadZipFile, KeyError) as exc:
        raise CTFWorkflowError(
            "challenge archive could not be re-opened safely"
        ) from exc
    if embedded != source_bytes:
        raise CTFWorkflowError("archive member differs from the preserved intake blob")
    try:
        tree = ast.parse(source_bytes.decode("utf-8"), filename=EXPECTED_MEMBER_NAME)
    except (UnicodeDecodeError, SyntaxError) as exc:
        raise CTFWorkflowError("challenge source failed static Python parsing") from exc
    names_found = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.ClassDef))
    }
    required = {"Robot", "SuperComputer", "verify", "list", "unveil_secrets", "run_cmd"}
    if not required.issubset(names_found):
        raise CTFWorkflowError(
            "challenge source does not match the crypto_blessed reviewed profile"
        )
    return intake, archive_bytes, source_bytes


def run_crypto_blessed(
    intake_id: str,
    *,
    planning_preview_id: str,
    confirm_authorized_instance: bool,
    host: str,
    port: int,
    orchestration_workflow_id: str | None = None,
    on_run_created: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    if confirm_authorized_instance is not True:
        raise CTFWorkflowError(
            "explicit authorization confirmation for the spawned HTB instance is required"
        )
    host, port = _validate_endpoint(host, port)
    try:
        planning_preview = load_plan(planning_preview_id)
    except PlanError as exc:
        raise CTFWorkflowError(
            f"upstream MYTHIC planning preview is invalid: {exc}"
        ) from exc
    if (
        planning_preview.get("intake_id") != intake_id
        or planning_preview.get("status") != "needs_operator_review"
        or planning_preview.get("execution_authorized") is not False
    ):
        raise CTFWorkflowError(
            "planning preview must match the intake and remain explicitly non-authorizing"
        )
    _intake, archive_bytes, source_bytes = _intake_artifacts(intake_id)

    runtime_root = (
        Path(os.environ.get("LOCALAPPDATA") or (Path.home() / ".mythic"))
        / "MYTHIC"
        / "ctf-runtime"
    )
    runtime_python = _solver_python(runtime_root)
    solver = (
        Path(__file__).resolve().parents[1] / "scripts" / "ctf_crypto_blessed_solver.py"
    )
    if (
        not runtime_python.is_file()
        or runtime_python.is_symlink()
        or not solver.is_file()
        or solver.is_symlink()
    ):
        raise CTFWorkflowError(
            "isolated crypto_blessed solver runtime is not installed"
        )

    root = _root()
    if _has_link_component(root):
        raise CTFWorkflowError("CTF result store contains a symlink or junction")
    runs_root = root / "runs"
    runs_root.mkdir(parents=True, exist_ok=True)
    if _has_link_component(runs_root):
        raise CTFWorkflowError("CTF run directory contains a symlink or junction")
    run_id = f"ctf-{uuid.uuid4().hex}"
    workflow_id = orchestration_workflow_id or run_id
    if (
        not isinstance(workflow_id, str)
        or not re.fullmatch(r"wf-[0-9a-f]{32}", workflow_id)
        and workflow_id != run_id
    ):
        raise CTFWorkflowError("outer orchestration workflow identity is malformed")
    plan_id = f"ctfplan-{uuid.uuid4().hex}"
    run_dir = runs_root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    if _has_link_component(run_dir):
        raise CTFWorkflowError("new CTF run directory contains a symlink or junction")
    events_path = run_dir / "events.jsonl"
    archive_sha = _sha(archive_bytes)
    source_sha = _sha(source_bytes)
    solver_bytes = solver.read_bytes()
    solver_sha = _sha(solver_bytes)
    solver_snapshot = run_dir / "solver.py"
    _write_atomic(solver_snapshot, solver_bytes)
    plan = {
        "schema_version": 1,
        "run_id": run_id,
        "workflow_id": workflow_id,
        "plan_id": plan_id,
        "task_class_id": "ctf_crypto_blessed",
        "challenge_id": CHALLENGE_ID,
        "planning_preview_id": planning_preview_id,
        "planning_preview_integrity_sha256": planning_preview["integrity_sha256"],
        "endpoint": {"host": host, "port": port},
        "intake_id": intake_id,
        "archive_sha256": archive_sha,
        "challenge_source_sha256": source_sha,
        "solver_sha256": solver_sha,
        "solver_snapshot_sha256": solver_sha,
        "solver_version": SOLVER_VERSION,
        "network_policy": "one_exact_tcp_endpoint_one_connection_no_scan_no_retry",
        "created_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "operator_authorized": True,
    }
    plan["plan_sha256"] = _sha(_canonical(plan))
    _write_atomic(run_dir / "plan.json", _canonical(plan) + b"\n")
    _append_event(
        events_path,
        run_id,
        "plan_created",
        {
            "plan_sha256": plan["plan_sha256"],
            "archive_sha256": archive_sha,
            "source_sha256": source_sha,
        },
    )

    if on_run_created is not None:
        on_run_created(
            {
                "run_id": run_id,
                "plan_sha256": plan["plan_sha256"],
                "endpoint": {"host": host, "port": port, "protocol": "TCP"},
            }
        )
    _append_event(
        events_path,
        run_id,
        "operator_approved",
        {
            "explicit_confirmation": True,
            "endpoint": f"{host}:{port}",
            "endpoint_pinned": True,
            "single_connection": True,
        },
    )
    _append_event(
        events_path,
        run_id,
        "preflight_passed",
        {
            "intake_integrity_valid": True,
            "source_ast_valid": True,
            "archive_member_inventory_valid": True,
            "solver_runtime_present": True,
        },
    )

    outcome = "error"
    execution: dict[str, Any] | None = None
    failure: dict[str, Any] | None = None
    failure_metrics: dict[str, Any] | None = None
    try:
        _append_event(
            events_path,
            run_id,
            "remote_session_started",
            {
                "endpoint": f"{host}:{port}",
                "attempt": 1,
                "replay_permitted": False,
            },
        )
        completed = subprocess.run(
            [
                str(runtime_python),
                str(solver_snapshot),
                "--host",
                host,
                "--port",
                str(port),
                "--confirm-authorized-htb-instance",
            ],
            cwd=str(run_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=255,
            check=False,
            shell=False,
        )
        if completed.returncode != 0:
            try:
                solver_error = json.loads(completed.stderr)
            except json.JSONDecodeError:
                solver_error = {}
            detail = str(solver_error.get("message") or completed.stderr.strip())[
                -1000:
            ]
            candidate_metrics = solver_error.get("metrics")
            if (
                isinstance(candidate_metrics, dict)
                and type(candidate_metrics.get("duration_ms")) is int
                and candidate_metrics["duration_ms"] > 0
                and type(candidate_metrics.get("request_bytes")) is int
                and candidate_metrics["request_bytes"] >= 0
                and type(candidate_metrics.get("response_bytes")) is int
                and candidate_metrics["response_bytes"] >= 0
                and type(candidate_metrics.get("connection_established")) is bool
                and isinstance(candidate_metrics.get("failed_stage"), str)
            ):
                failure_metrics = candidate_metrics
            failure = {
                "kind": str(solver_error.get("error") or "solver_failed"),
                "detail": detail or "solver returned a non-zero exit code",
                "diagnostics": failure_metrics,
            }
            _append_event(
                events_path,
                run_id,
                "remote_session_uncertain",
                {
                    "returncode": completed.returncode,
                    "no_automatic_retry": True,
                    "failure_kind": failure["kind"],
                    "diagnostics": failure_metrics,
                },
            )
        else:
            try:
                execution = json.loads(completed.stdout)
            except json.JSONDecodeError as exc:
                raise CTFWorkflowError("solver returned malformed result JSON") from exc
            if (
                not isinstance(execution, dict)
                or execution.get("challenge_id") != CHALLENGE_ID
                or execution.get("host") != host
                or execution.get("port") != port
                or not isinstance(execution.get("flag"), str)
                or not FLAG_RE.fullmatch(execution["flag"])
            ):
                raise CTFWorkflowError(
                    "solver result failed challenge identity or flag-format validation"
                )
            outcome = "success"
    except subprocess.TimeoutExpired:
        failure = {
            "kind": "session_timeout",
            "detail": "bounded 255-second solver deadline expired",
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
        CTFWorkflowError,
        subprocess.SubprocessError,
    ) as exc:
        failure = {"kind": type(exc).__name__, "detail": str(exc)[:1000]}
        _append_event(
            events_path,
            run_id,
            "remote_session_uncertain",
            {"no_automatic_retry": True, "failure_kind": type(exc).__name__},
        )
    telemetry_receipt = None
    measured = execution if execution is not None else failure_metrics
    if measured is not None:
        try:
            with telemetry_context(
                plan_id=plan_id,
                workflow_id=workflow_id,
                task_id=CHALLENGE_ID,
                task_class_id="ctf_crypto_blessed",
            ):
                telemetry_receipt = record_boundary_event(
                    boundary="ctf_protocol_session",
                    provider=TELEMETRY_PROVIDER,
                    operation="single_challenge_protocol_session",
                    outcome=outcome,
                    duration_ms=measured["duration_ms"],
                    request_bytes=measured["request_bytes"],
                    response_bytes=measured["response_bytes"],
                )
            _append_event(
                events_path,
                run_id,
                "execution_telemetry_recorded",
                {
                    "sequence": telemetry_receipt["sequence"],
                    "event_sha256": telemetry_receipt["event_sha256"],
                    "outcome": outcome,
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
            outcome = "error"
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
            {"reason": "execution_boundary_metrics_unavailable"},
        )

    if execution is None:
        report = {
            "schema_version": 1,
            "run_id": run_id,
            "workflow_id": workflow_id,
            "plan_id": plan_id,
            "task_class_id": "ctf_crypto_blessed",
            "challenge_id": CHALLENGE_ID,
            "planning_preview_id": planning_preview_id,
            "status": "uncertain",
            "endpoint": {"host": host, "port": port},
            "intake_id": intake_id,
            "summary": "The remote session did not return a verifiable challenge result; this run must not be replayed.",
            "failure": failure,
            "archive_sha256": archive_sha,
            "challenge_source_sha256": source_sha,
            "solver_sha256": solver_sha,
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
                f"# HTB crypto_blessed — {report['status']}\n\n{report['summary']}\n\nRun: `{run_id}`\n\nNo automatic retry is permitted.\n"
            ).encode(),
        )
        _append_event(
            events_path,
            run_id,
            "run_closed_uncertain",
            {"report_sha256": report["report_sha256"], "no_replay": True},
        )
        verify_crypto_blessed_run(run_id)
        return {**report, "run_directory": str(run_dir)}

    flag = execution["flag"]
    flag_bytes = (flag + "\n").encode("utf-8")
    _write_atomic(run_dir / "flag.txt", flag_bytes)
    execution_public = {key: value for key, value in execution.items() if key != "flag"}
    execution_public["flag_sha256"] = _sha(flag_bytes)
    _write_atomic(run_dir / "execution.json", _canonical(execution_public) + b"\n")
    _append_event(
        events_path,
        run_id,
        "result_artifacts_persisted",
        {
            "flag_sha256": _sha(flag_bytes),
            "execution_sha256": _sha(_canonical(execution_public) + b"\n"),
        },
    )

    status = (
        "completed_verified"
        if telemetry_receipt is not None
        else "completed_unverified"
    )
    report = {
        "schema_version": 1,
        "run_id": run_id,
        "workflow_id": workflow_id,
        "plan_id": plan_id,
        "task_class_id": "ctf_crypto_blessed",
        "challenge_id": CHALLENGE_ID,
        "planning_preview_id": planning_preview_id,
        "status": status,
        "summary": "The spawned HTB challenge returned a syntactically valid flag; local artifact integrity and execution provenance were checked.",
        "endpoint": {"host": host, "port": port},
        "intake_id": intake_id,
        "archive_sha256": archive_sha,
        "challenge_source_sha256": source_sha,
        "solver_sha256": solver_sha,
        "flag_sha256": _sha(flag_bytes),
        "execution_sha256": _sha(_canonical(execution_public) + b"\n"),
        "telemetry_sequence": telemetry_receipt["sequence"]
        if telemetry_receipt
        else None,
        "telemetry_event_sha256": telemetry_receipt["event_sha256"]
        if telemetry_receipt
        else None,
        "duration_ms": execution["duration_ms"],
        "verified_rounds": execution["verified_rounds"],
        "protocol_steps": execution["protocol_steps"],
        "verification_checks": [
            "challenge_endpoint_matches_pinned_instance",
            "source_and_archive_hashes_match_verified_intake",
            "challenge_source_ast_and_profile_match",
            "flag_matches_htb_format",
            "flag_artifact_sha256_matches_report",
            "execution_telemetry_bound_to_plan_and_workflow",
            "workflow_event_hash_chain_valid",
        ],
        "human_review_required": True,
        "integrity_model": "local_sha256_and_hash_chained_events_not_hardware_attestation",
    }
    report["report_sha256"] = _sha(_canonical(report))
    _write_atomic(run_dir / "report.json", _canonical(report) + b"\n")
    markdown = (
        f"# HTB crypto_blessed — {status}\n\n"
        f"- Run: `{run_id}`\n- Workflow: `{workflow_id}`\n- Plan: `{plan_id}`\n"
        f"- Endpoint: `{host}:{port}`\n- Runtime: {execution['duration_ms']} ms\n"
        f"- Archive SHA-256: `{archive_sha}`\n- Source SHA-256: `{source_sha}`\n"
        f"- Flag SHA-256: `{report['flag_sha256']}`\n- Telemetry sequence: `{report['telemetry_sequence']}`\n\n"
        "The flag itself is preserved separately in `flag.txt`.\n"
    )
    _write_atomic(run_dir / "report.md", markdown.encode("utf-8"))
    _append_event(
        events_path,
        run_id,
        "completion_verified",
        {
            "status": status,
            "report_sha256": report["report_sha256"],
            "flag_sha256": report["flag_sha256"],
        },
    )
    verify_crypto_blessed_run(run_id)
    return {**report, "run_directory": str(run_dir), "flag": flag}


def verify_crypto_blessed_run(run_id: str) -> dict[str, Any]:
    if not isinstance(run_id, str) or not re.fullmatch(r"ctf-[0-9a-f]{32}", run_id):
        raise CTFWorkflowError("invalid CTF run ID")
    run_dir = _root() / "runs" / run_id
    if _has_link_component(run_dir):
        raise CTFWorkflowError("CTF run path contains a symlink or junction")
    try:
        plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
        report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CTFWorkflowError("CTF run artifacts are missing or unreadable") from exc
    plan_digest = plan.get("plan_sha256")
    if plan_digest != _sha(
        _canonical({key: value for key, value in plan.items() if key != "plan_sha256"})
    ):
        raise CTFWorkflowError("CTF plan digest is invalid")
    report_digest = report.get("report_sha256")
    if report_digest != _sha(
        _canonical(
            {key: value for key, value in report.items() if key != "report_sha256"}
        )
    ):
        raise CTFWorkflowError("CTF report digest is invalid")
    endpoint = plan.get("endpoint")
    if not isinstance(endpoint, dict):
        raise CTFWorkflowError("CTF plan endpoint is missing")
    endpoint_host, endpoint_port = _validate_endpoint(
        endpoint.get("host"), endpoint.get("port")
    )
    if (
        plan.get("challenge_id") != CHALLENGE_ID
        or plan.get("run_id") != run_id
        or report.get("run_id") != run_id
        or report.get("workflow_id") != plan.get("workflow_id")
        or report.get("task_class_id", "ctf_crypto_blessed") != "ctf_crypto_blessed"
        or report.get("endpoint", endpoint) != endpoint
        or report.get("status")
        not in {"completed_verified", "completed_unverified", "uncertain"}
    ):
        raise CTFWorkflowError(
            "CTF run identity, endpoint, or completion state is invalid"
        )
    upstream_preview_bound = False
    if plan.get("planning_preview_id"):
        try:
            planning_preview = load_plan(str(plan["planning_preview_id"]))
        except PlanError as exc:
            raise CTFWorkflowError(
                "bound upstream MYTHIC planning preview is no longer valid"
            ) from exc
        if (
            planning_preview.get("intake_id") != plan.get("intake_id")
            or planning_preview.get("integrity_sha256")
            != plan.get("planning_preview_integrity_sha256")
            or planning_preview.get("status") != "needs_operator_review"
            or planning_preview.get("execution_authorized") is not False
            or report.get("planning_preview_id") != plan.get("planning_preview_id")
        ):
            raise CTFWorkflowError(
                "run is not bound to its original non-authorizing MYTHIC preview"
            )
        upstream_preview_bound = True
    elif report.get("status") != "uncertain":
        raise CTFWorkflowError(
            "completed CTF run lacks its upstream MYTHIC planning preview"
        )
    _intake, archive_bytes, source_bytes = _intake_artifacts(
        str(plan.get("intake_id", ""))
    )
    if (
        _sha(archive_bytes) != plan.get("archive_sha256")
        or _sha(source_bytes) != plan.get("challenge_source_sha256")
        or report.get("archive_sha256") != plan.get("archive_sha256")
        or report.get("challenge_source_sha256") != plan.get("challenge_source_sha256")
    ):
        raise CTFWorkflowError(
            "run report is not bound to the still-valid original intake artifacts"
        )
    if report.get("solver_sha256") != plan.get("solver_sha256"):
        raise CTFWorkflowError("report solver digest differs from its immutable plan")
    solver_snapshot = run_dir / "solver.py"
    if plan.get("solver_snapshot_sha256") is not None and (
        not solver_snapshot.is_file()
        or _sha(solver_snapshot.read_bytes()) != plan.get("solver_snapshot_sha256")
    ):
        raise CTFWorkflowError("executed solver snapshot failed its plan-bound digest")
    events = _read_events(run_dir / "events.jsonl")
    if not events:
        raise CTFWorkflowError("CTF workflow event history is empty")

    telemetry_sequence = report.get("telemetry_sequence")
    legacy_unmeasured_event = False
    if telemetry_sequence is not None:
        telemetry = TelemetryLedger().read_verified()
        matching = [
            item for item in telemetry if item.get("sequence") == telemetry_sequence
        ]
        if len(matching) != 1:
            raise CTFWorkflowError("CTF report has no unique matching telemetry event")
        event = matching[0]
        workflow_telemetry_receipt = next(
            (
                item["payload"].get("event_sha256")
                for item in events
                if item["event_type"] == "execution_telemetry_recorded"
                and item["payload"].get("sequence") == telemetry_sequence
            ),
            None,
        )
        expected_outcome = (
            "success" if report.get("status") == "completed_verified" else "error"
        )
        legacy_unmeasured_event = (
            report.get("status") == "uncertain"
            and event.get("provider") == "HTB-crypto_blessed"
        )
        if (
            event.get("boundary") != "ctf_protocol_session"
            or (
                event.get("provider") != TELEMETRY_PROVIDER
                and not legacy_unmeasured_event
            )
            or event.get("outcome") != expected_outcome
            or event.get("event_sha256")
            != (report.get("telemetry_event_sha256") or workflow_telemetry_receipt)
            or event.get("identity", {}).get("workflow_id") != plan.get("workflow_id")
            or event.get("identity", {}).get("plan_id") != plan.get("plan_id")
            or event.get("identity", {}).get("task_class_id") != "ctf_crypto_blessed"
            or event.get("identity", {}).get("task_id") != CHALLENGE_ID
            or type(event.get("duration_ms")) is not int
            or event["duration_ms"] <= 0
        ):
            raise CTFWorkflowError(
                "CTF completion telemetry failed identity or provenance verification"
            )

    if report.get("status") == "uncertain":
        if (run_dir / "flag.txt").exists() or (run_dir / "execution.json").exists():
            raise CTFWorkflowError(
                "uncertain run must not contain a claimed success artifact"
            )
        if events[-1]["event_type"] != "run_closed_uncertain":
            raise CTFWorkflowError("uncertain run lacks its no-replay closure receipt")
        if (
            events[-1]["payload"].get("report_sha256") != report_digest
            or events[-1]["payload"].get("no_replay") is not True
        ):
            raise CTFWorkflowError(
                "uncertain closure receipt does not bind its report and no-replay state"
            )
        return {
            "run_id": run_id,
            "status": "uncertain",
            "report_sha256": report_digest,
            "event_count": len(events),
            "event_chain_valid": True,
            "no_replay": True,
            "flag_retrieved": False,
            "telemetry_qualified": not legacy_unmeasured_event,
            "upstream_preview_bound": upstream_preview_bound,
            "artifacts_valid": True,
            "run_directory": str(run_dir),
        }

    try:
        flag_bytes = (run_dir / "flag.txt").read_bytes()
        execution_bytes = (run_dir / "execution.json").read_bytes()
    except OSError as exc:
        raise CTFWorkflowError(
            "completed CTF run is missing its result artifacts"
        ) from exc
    flag = flag_bytes.decode("utf-8").strip()
    if not FLAG_RE.fullmatch(flag) or _sha(flag_bytes) != report.get("flag_sha256"):
        raise CTFWorkflowError("preserved flag failed format or SHA-256 validation")
    if _sha(execution_bytes) != report.get("execution_sha256"):
        raise CTFWorkflowError("execution artifact failed SHA-256 validation")
    if report.get("endpoint") != {"host": endpoint_host, "port": endpoint_port}:
        raise CTFWorkflowError(
            "completed report endpoint differs from its approved challenge plan"
        )
    if report.get("status") == "completed_verified":
        if (
            telemetry_sequence is None
            or events[-1]["event_type"] != "completion_verified"
        ):
            raise CTFWorkflowError(
                "verified completion lacks telemetry or final audit receipt"
            )
        if events[-1]["payload"].get("report_sha256") != report_digest:
            raise CTFWorkflowError(
                "completion event does not bind the persisted report"
            )
    return {
        "run_id": run_id,
        "status": report["status"],
        "report_sha256": report_digest,
        "flag_sha256": report["flag_sha256"],
        "event_count": len(events),
        "event_chain_valid": True,
        "flag_format_valid": True,
        "upstream_preview_bound": upstream_preview_bound,
        "artifacts_valid": True,
        "run_directory": str(run_dir),
    }
