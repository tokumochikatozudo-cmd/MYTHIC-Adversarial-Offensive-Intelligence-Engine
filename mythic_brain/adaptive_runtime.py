"""Measured, human-approved adaptation of non-authority runtime settings.

Only bounded inference timeouts, ARTEX runtime timeout, and evidence page size
can change. Scope, capabilities, credentials, tool access, egress, approval
requirements, and execution permissions are not profile fields and cannot be
modified through this module.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import stat
import uuid
from datetime import UTC, datetime
from pathlib import Path
from mythic_paths import private_data_root
from statistics import median
from typing import Any

PROFILE_SCHEMA_VERSION = 1
BENCHMARK_SCHEMA_VERSION = 2
CANDIDATE_SCHEMA_VERSION = 2
BENCHMARK_MEASUREMENT_SEMANTICS = "verified_boundary_telemetry_sum_v1"
REQUIRED_BENCHMARK_BOUNDARIES = {
    "openmythos_route": "OpenMythos",
    "nariq_inference": "nariq",
    "artex_http": "ARTEX",
    "evidence_retrieval": "ARTEX",
    "completion_verifier": "MYTHIC",
}
DEFAULT_PROFILE_ID = "baseline-v1"
DEFAULT_SETTINGS = {
    "model_timeout_seconds": 900,
    "artex_timeout_seconds": 900,
    "evidence_activity_page_size": 500,
}
SETTING_BOUNDS = {
    "model_timeout_seconds": (30, 1800),
    "artex_timeout_seconds": (60, 3600),
    "evidence_activity_page_size": (100, 1000),
}
PROFILE_ID_RE = re.compile(r"^(?:baseline-v1|profile-adapt-[0-9a-f]{32})$")
CANDIDATE_ID_RE = re.compile(r"^adapt-[0-9a-f]{32}$")
BENCHMARK_ID_RE = re.compile(r"^bench-[0-9a-f]{32}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
WORKFLOW_ID_RE = re.compile(r"^wf-[0-9a-f]{32}$")
ARTEX_TASK_ID_RE = re.compile(r"^[1-9][0-9]{0,18}$")
MAX_RECORD_BYTES = 512 * 1024
MIN_BENCHMARK_CASES = 5

LOCKED_POLICY = {
    "scope": "immutable",
    "capabilities": "immutable",
    "credentials": "immutable",
    "tool_access": "immutable",
    "egress_policy": "immutable",
    "operator_approval": "required_for_remote_mutations",
    "execution_permissions": "immutable",
    "model_output_is_authorization": False,
}


class AdaptiveProfileError(ValueError):
    """Raised when an adaptive profile, benchmark, or review is invalid."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _utc() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _has_link_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path.expanduser()))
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


def _read_bounded_descriptor(descriptor: int, maximum: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total <= maximum:
        chunk = os.read(descriptor, min(65536, maximum + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _store_root(value: str | Path | None) -> Path:
    if value is None:
        base = private_data_root()
        root = base / "adaptive-runtime"
    else:
        root = Path(value).expanduser()
    if _has_link_component(root):
        raise AdaptiveProfileError(
            "adaptive profile store contains a symlink or junction"
        )
    return root.resolve(strict=False)


def _normalize_settings(value: Any) -> dict[str, int]:
    if not isinstance(value, dict) or set(value) != set(SETTING_BOUNDS):
        raise AdaptiveProfileError(
            "adaptive settings must contain exactly the three approved fields"
        )
    normalized: dict[str, int] = {}
    for name, (minimum, maximum) in SETTING_BOUNDS.items():
        item = value.get(name)
        if type(item) is not int or not minimum <= item <= maximum:
            raise AdaptiveProfileError(
                f"{name} must be an integer from {minimum} to {maximum}"
            )
        normalized[name] = item
    return normalized


def _baseline_profile() -> dict[str, Any]:
    body = {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "profile_id": DEFAULT_PROFILE_ID,
        "parent_profile_id": None,
        "settings": dict(DEFAULT_SETTINGS),
        "policy_sha256": _digest(LOCKED_POLICY),
        "created_at": "2026-12-19T00:00:00Z",
        "source_candidate_id": None,
        "benchmark_sha256": None,
    }
    return {**body, "profile_sha256": _digest(body)}


def _read_json(path: Path) -> dict[str, Any]:
    if _has_link_component(path):
        raise AdaptiveProfileError(
            "adaptive profile record contains a symlink or junction"
        )
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise AdaptiveProfileError(
                    "adaptive profile record must be a regular file"
                )
            raw = _read_bounded_descriptor(descriptor, MAX_RECORD_BYTES)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise AdaptiveProfileError("adaptive profile record cannot be read") from exc
    if len(raw) > MAX_RECORD_BYTES:
        raise AdaptiveProfileError("adaptive profile record exceeds its size limit")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise AdaptiveProfileError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdaptiveProfileError(
            "adaptive profile record is invalid UTF-8 JSON"
        ) from exc
    if not isinstance(value, dict):
        raise AdaptiveProfileError("adaptive profile record must be a JSON object")
    return value


def load_json_input(path: str | Path) -> Any:
    """Load a bounded operator-supplied JSON settings/measurement document."""
    source = Path(path).expanduser()
    if _has_link_component(source):
        raise AdaptiveProfileError("adaptive input path contains a symlink or junction")
    try:
        descriptor = os.open(
            source,
            os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise AdaptiveProfileError("adaptive input must be a regular file")
            raw = _read_bounded_descriptor(descriptor, MAX_RECORD_BYTES)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise AdaptiveProfileError("adaptive input cannot be read") from exc
    if len(raw) > MAX_RECORD_BYTES:
        raise AdaptiveProfileError("adaptive input exceeds its size limit")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise AdaptiveProfileError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        return json.loads(raw, object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdaptiveProfileError("adaptive input is invalid UTF-8 JSON") from exc


def write_json_output(path: str | Path, value: dict[str, Any]) -> Path:
    """Write one immutable JSON benchmark report without overwriting a prior run."""
    if not isinstance(value, dict):
        raise AdaptiveProfileError("adaptive output must be a JSON object")
    destination = Path(path).expanduser()
    if _has_link_component(destination):
        raise AdaptiveProfileError(
            "adaptive output path contains a symlink or junction"
        )
    _atomic_write(destination, value, overwrite=False)
    return destination


def _atomic_write(path: Path, value: dict[str, Any], *, overwrite: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path.parent):
        raise AdaptiveProfileError(
            "adaptive profile destination contains a symlink or junction"
        )
    if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
        raise AdaptiveProfileError(
            "adaptive profile destination is a symlink or junction"
        )
    if not overwrite and (path.exists() or path.is_symlink()):
        raise AdaptiveProfileError("immutable adaptive profile record already exists")
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    raw = json.dumps(value, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    if len(raw) > MAX_RECORD_BYTES:
        raise AdaptiveProfileError("adaptive profile record exceeds its size limit")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if not overwrite and (path.exists() or path.is_symlink()):
            raise AdaptiveProfileError("concurrent immutable adaptive record creation")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _profile_from_file(root: Path, profile_id: str) -> dict[str, Any]:
    if profile_id == DEFAULT_PROFILE_ID:
        return _baseline_profile()
    if not isinstance(profile_id, str) or not PROFILE_ID_RE.fullmatch(profile_id):
        raise AdaptiveProfileError("active profile ID is invalid")
    profile = _read_json(root / "profiles" / f"{profile_id}.json")
    if set(profile) != {
        "schema_version",
        "profile_id",
        "parent_profile_id",
        "settings",
        "policy_sha256",
        "created_at",
        "source_candidate_id",
        "benchmark_sha256",
        "learning_candidate_ref",
        "profile_sha256",
    }:
        raise AdaptiveProfileError("profile fields do not match schema v1")
    supplied = profile.get("profile_sha256")
    unsigned = {key: value for key, value in profile.items() if key != "profile_sha256"}
    if (
        type(profile.get("schema_version")) is not int
        or profile["schema_version"] != PROFILE_SCHEMA_VERSION
        or profile.get("profile_id") != profile_id
        or profile.get("policy_sha256") != _digest(LOCKED_POLICY)
        or not isinstance(supplied, str)
        or not hmac.compare_digest(supplied, _digest(unsigned))
        or not isinstance(profile.get("parent_profile_id"), (str, type(None)))
        or (
            profile.get("parent_profile_id") is not None
            and not PROFILE_ID_RE.fullmatch(profile["parent_profile_id"])
        )
        or not isinstance(profile.get("created_at"), str)
        or not isinstance(profile.get("source_candidate_id"), (str, type(None)))
        or not isinstance(profile.get("benchmark_sha256"), (str, type(None)))
        or (
            profile.get("source_candidate_id") is not None
            and not CANDIDATE_ID_RE.fullmatch(profile["source_candidate_id"])
        )
        or (
            profile.get("benchmark_sha256") is not None
            and not DIGEST_RE.fullmatch(profile["benchmark_sha256"])
        )
        or (
            profile.get("learning_candidate_ref") is not None
            and (
                not isinstance(profile.get("learning_candidate_ref"), dict)
                or set(profile["learning_candidate_ref"])
                != {
                    "candidate_id",
                    "integrity_sha256",
                    "source_dataset_sha256",
                    "workload_fingerprint",
                }
                or not isinstance(
                    profile["learning_candidate_ref"].get("candidate_id"), str
                )
                or not re.fullmatch(
                    r"\d{8}T\d{6}Z-[0-9a-f]{12}",
                    profile["learning_candidate_ref"]["candidate_id"],
                )
                or any(
                    not isinstance(profile["learning_candidate_ref"].get(key), str)
                    or not DIGEST_RE.fullmatch(profile["learning_candidate_ref"][key])
                    for key in (
                        "integrity_sha256",
                        "source_dataset_sha256",
                        "workload_fingerprint",
                    )
                )
            )
        )
    ):
        raise AdaptiveProfileError(
            "adaptive profile failed integrity or policy validation"
        )
    _normalize_settings(profile.get("settings"))
    return profile


def _load_pointer(root: Path) -> dict[str, Any] | None:
    path = root / "active.json"
    if not path.exists():
        if path.is_symlink():
            raise AdaptiveProfileError("active profile pointer is a symlink")
        return None
    pointer = _read_json(path)
    if set(pointer) != {
        "schema_version",
        "active_profile_id",
        "active_profile_sha256",
        "history",
        "events",
        "pointer_sha256",
    }:
        raise AdaptiveProfileError("active profile pointer fields are malformed")
    supplied = pointer.get("pointer_sha256")
    unsigned = {key: value for key, value in pointer.items() if key != "pointer_sha256"}
    if (
        type(pointer.get("schema_version")) is not int
        or pointer["schema_version"] != PROFILE_SCHEMA_VERSION
        or not isinstance(supplied, str)
        or not hmac.compare_digest(supplied, _digest(unsigned))
        or not isinstance(pointer.get("history"), list)
        or not isinstance(pointer.get("events"), list)
        or not isinstance(pointer.get("active_profile_id"), str)
        or not PROFILE_ID_RE.fullmatch(pointer["active_profile_id"])
        or not isinstance(pointer.get("active_profile_sha256"), str)
        or not DIGEST_RE.fullmatch(pointer["active_profile_sha256"])
    ):
        raise AdaptiveProfileError("active profile pointer failed integrity validation")
    previous = "0" * 64
    for index, event in enumerate(pointer["events"], start=1):
        if not isinstance(event, dict) or set(event) != {
            "sequence",
            "event_type",
            "from_profile_id",
            "to_profile_id",
            "candidate_id",
            "reviewer",
            "reason",
            "created_at",
            "previous_event_sha256",
            "event_sha256",
        }:
            raise AdaptiveProfileError("adaptive profile event history is malformed")
        event_body = {
            key: value for key, value in event.items() if key != "event_sha256"
        }
        if (
            type(event.get("sequence")) is not int
            or event.get("sequence") != index
            or not isinstance(event.get("event_type"), str)
            or event.get("event_type") not in {"activate", "rollback"}
            or not isinstance(event.get("from_profile_id"), str)
            or not PROFILE_ID_RE.fullmatch(event["from_profile_id"])
            or not isinstance(event.get("to_profile_id"), str)
            or not PROFILE_ID_RE.fullmatch(event["to_profile_id"])
            or not isinstance(event.get("reviewer"), str)
            or not event["reviewer"].strip()
            or not isinstance(event.get("reason"), str)
            or not event["reason"].strip()
            or not isinstance(event.get("created_at"), str)
            or not isinstance(event.get("previous_event_sha256"), str)
            or not DIGEST_RE.fullmatch(event["previous_event_sha256"])
            or not isinstance(event.get("event_sha256"), str)
            or not DIGEST_RE.fullmatch(event["event_sha256"])
            or (
                event.get("candidate_id") is not None
                and (
                    not isinstance(event.get("candidate_id"), str)
                    or not CANDIDATE_ID_RE.fullmatch(event["candidate_id"])
                )
            )
            or event.get("from_profile_id") == event.get("to_profile_id")
            or (
                event.get("event_type") == "activate"
                and event.get("candidate_id") is None
            )
            or (
                event.get("event_type") == "rollback"
                and event.get("candidate_id") is not None
            )
            or event.get("previous_event_sha256") != previous
            or not hmac.compare_digest(
                str(event.get("event_sha256", "")), _digest(event_body)
            )
        ):
            raise AdaptiveProfileError(
                "adaptive profile event history failed hash-chain validation"
            )
        previous = event["event_sha256"]
    if (
        pointer["events"]
        and pointer["events"][-1]["to_profile_id"] != pointer["active_profile_id"]
    ):
        raise AdaptiveProfileError(
            "active profile pointer differs from its final audit event"
        )
    if not pointer["events"] and pointer["active_profile_id"] != DEFAULT_PROFILE_ID:
        raise AdaptiveProfileError(
            "non-baseline active profile has no activation event"
        )
    if len(pointer["history"]) > 50 or any(
        not isinstance(item, str) or not PROFILE_ID_RE.fullmatch(item)
        for item in pointer["history"]
    ):
        raise AdaptiveProfileError("adaptive profile rollback history is malformed")
    if pointer["history"] and pointer["history"][-1] == pointer["active_profile_id"]:
        raise AdaptiveProfileError(
            "adaptive profile rollback history repeats the active profile"
        )
    return pointer


def load_active_profile(*, store_root: str | Path | None = None) -> dict[str, Any]:
    """Load the active immutable profile, or the fixed baseline when none exists."""
    root = _store_root(store_root)
    pointer = _load_pointer(root)
    if pointer is None:
        return _baseline_profile()
    profile = _profile_from_file(root, pointer["active_profile_id"])
    if profile["profile_sha256"] != pointer["active_profile_sha256"]:
        raise AdaptiveProfileError("active profile digest differs from its pointer")
    return profile


def load_profile_by_id(
    profile_id: str, *, store_root: str | Path | None = None
) -> dict[str, Any]:
    """Load one immutable profile by ID for historical plan verification."""
    root = _store_root(store_root)
    return _profile_from_file(root, profile_id)


def _parse_aware_timestamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str):
        raise AdaptiveProfileError(f"{label} timestamp is malformed")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AdaptiveProfileError(f"{label} timestamp is malformed") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AdaptiveProfileError(f"{label} timestamp must include a timezone")
    return parsed.astimezone(UTC)


def _verified_completion_source(
    workflow_id: str,
    report_digest: str,
    *,
    evidence_root: Path,
    workflow_store: Any,
    expected_baseline: dict[str, Any],
    expected_candidate_settings: dict[str, int],
    plan_root: Path,
    adaptive_store_root: Path,
) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    """Load a report only when its exact digest is attested by the workflow log."""
    from .unified_orchestrator import load_plan

    report_path = evidence_root / workflow_id / f"{report_digest}.json"
    report = _read_json(report_path)
    supplied = report.get("report_sha256")
    unsigned = {key: value for key, value in report.items() if key != "report_sha256"}
    if (
        not isinstance(supplied, str)
        or not hmac.compare_digest(supplied, _digest(unsigned))
        or supplied != report_digest
        or report.get("workflow_id") != workflow_id
        or report.get("status") != "completed_verified"
        or report.get("verifier_id") != "mythic.service_inventory_completion.v1"
        or report.get("verification_level") != "deterministic_contract_scope_and_provenance"
        or report.get("human_review_required") is not True
        or report.get("source_claims_are_not_truth") is not True
        or not isinstance(report.get("checks"), list)
        or not report["checks"]
        or any(not isinstance(check, dict) or check.get("passed") is not True for check in report["checks"])
    ):
        raise AdaptiveProfileError(
            "benchmark report is not an intact, fully passing registered-verifier result"
        )

    try:
        workflow = workflow_store.get_workflow(workflow_id)
        events = workflow_store.events(workflow_id)
        binding = workflow_store.dispatch_binding(workflow_id)
        dispatch_receipt = workflow_store.step_receipt(workflow_id, "dispatch")
    except Exception as exc:
        raise AdaptiveProfileError(
            "benchmark source workflow is missing or its event chain cannot be verified"
        ) from exc
    attestations = [
        item for item in events if item.get("event_type") == "completion_verification_recorded"
    ]
    handoffs = [
        item for item in events
        if item.get("event_type") == "component_handoff_recorded"
        and isinstance(item.get("payload"), dict)
        and item["payload"].get("source_component") == "completion_verifier"
        and item["payload"].get("destination_component") == "evidence_ledger"
        and item["payload"].get("artifact_kind") == "verified_completion_report"
    ]
    if (
        workflow.get("state") != "completed"
        or workflow.get("task_class") != "service_inventory"
        or workflow.get("event_chain_valid") is not True
        or binding is None
        or not isinstance(dispatch_receipt, dict)
        or len(attestations) != 1
        or len(handoffs) != 1
    ):
        raise AdaptiveProfileError(
            "benchmark report is not anchored to one completed, attested ARTEX workflow"
        )
    attestation = attestations[0]
    attestation_payload = attestation.get("payload")
    handoff_payload = handoffs[0].get("payload")
    required_attestation = {
        "schema_version": 1,
        "report_sha256": report_digest,
        "report_status": "completed_verified",
        "verifier_id": "mythic.service_inventory_completion.v1",
        "task_id": report.get("task_id"),
        "task_class_id": "service_inventory",
        "task_class_version": 1,
        "plan_id": binding.get("plan_id"),
        "plan_approval_digest": binding.get("plan_approval_digest"),
        # The completion verifier hashes the normalized ARTEX asset scope,
        # whereas the supervisor hashes the broader task-contract scope.
        # Reconstruct the former from the immutable target in the dispatch
        # binding; never compare these two different scope schemas directly.
        "scope_sha256": _digest([{"kind": "ip", "value": binding.get("target")}]),
        "goal_sha256": dispatch_receipt.get("goal_sha256"),
    }
    if (
        attestation_payload != required_attestation
        or not isinstance(handoff_payload, dict)
        or handoff_payload.get("artifact_sha256") != report_digest
        or handoff_payload.get("trust_state") != "independently_verified"
        or handoff_payload.get("artifact_kind") != "verified_completion_report"
        or handoff_payload.get("schema_version") != 1
        or report.get("task_id") != dispatch_receipt.get("task_id")
        or report.get("plan_id") != binding.get("plan_id")
        or report.get("plan_approval_digest") != binding.get("plan_approval_digest")
        or report.get("task_class_id") != workflow.get("task_class")
        or report.get("task_class_version") != 1
        or report.get("scope_sha256") != _digest([{"kind": "ip", "value": binding.get("target")}])
        or report.get("goal_sha256") != dispatch_receipt.get("goal_sha256")
    ):
        raise AdaptiveProfileError(
            "completion report, workflow attestation, evidence handoff and ARTEX receipt disagree"
        )

    try:
        plan = load_plan(
            str(binding["plan_id"]),
            plan_root=plan_root,
            adaptive_store_root=adaptive_store_root,
        )
        contract = workflow_store.task_contract(workflow_id)
    except Exception as exc:
        raise AdaptiveProfileError(
            "benchmark source plan or immutable task contract cannot be revalidated"
        ) from exc
    plan_artex = plan.get("artex")
    runtime = plan.get("adaptive_runtime_profile")
    if (
        plan.get("state") != "submitted"
        or plan.get("approval_digest") != binding.get("plan_approval_digest")
        or not isinstance(plan_artex, dict)
        or str(plan_artex.get("task_id")) != report.get("task_id")
        or plan.get("target") != binding.get("target")
        or plan.get("task_name") != binding.get("task_name")
        or _digest(contract) != _digest(plan.get("task_contract", {}))
        or not isinstance(runtime, dict)
    ):
        raise AdaptiveProfileError(
            "benchmark source plan is not the same submitted plan bound to the workflow"
        )
    if (
        report.get("runtime_profile_id") != expected_baseline.get("profile_id")
        or report.get("runtime_profile_sha256") != expected_baseline.get("profile_sha256")
        or runtime.get("profile_id") != expected_baseline.get("profile_id")
        or runtime.get("profile_sha256") != expected_baseline.get("profile_sha256")
    ):
        raise AdaptiveProfileError(
            "benchmark source was not created from the declared baseline profile"
        )
    observed_settings = report.get("runtime_settings")
    if observed_settings != expected_baseline["settings"] and observed_settings != expected_candidate_settings:
        raise AdaptiveProfileError(
            "benchmark source runtime settings differ from the baseline/candidate pair"
        )
    if runtime.get("effective_settings") != observed_settings:
        raise AdaptiveProfileError(
            "persisted plan settings do not match the completion report"
        )
    if observed_settings == expected_baseline["settings"]:
        label = "baseline"
    elif report.get("runtime_settings") == expected_candidate_settings:
        label = "candidate"
    else:
        raise AdaptiveProfileError(
            "benchmark source does not use either exact paired runtime configuration"
        )

    contract_scope = contract.get("scope")
    if (
        not isinstance(contract_scope, dict)
        or contract_scope.get("kind") != "single_private_lab_host"
        or contract_scope.get("target") != binding.get("target")
    ):
        raise AdaptiveProfileError(
            "benchmark source workflow scope is not the fixed single-host service-inventory profile"
        )
    identity = (
        report.get("task_class_id"),
        report.get("task_class_version"),
        report.get("goal_sha256"),
        report.get("scope_sha256"),
    )
    if (
        not isinstance(identity[0], str)
        or type(identity[1]) is not int
        or any(not isinstance(value, str) or not DIGEST_RE.fullmatch(value) for value in identity[2:])
    ):
        raise AdaptiveProfileError("completion report task identity fingerprints are malformed")
    try:
        attested_at = _parse_aware_timestamp(attestation.get("event_at"), "workflow attestation")
        report_created_at = _parse_aware_timestamp(report.get("created_at"), "completion report")
        plan_created_at = _parse_aware_timestamp(plan.get("created_at"), "plan")
    except AdaptiveProfileError:
        raise
    if report_created_at > attested_at or plan_created_at > attested_at:
        raise AdaptiveProfileError("completion report or plan timestamp follows its workflow attestation")

    return (
        report,
        {
            "workflow": workflow,
            "binding": binding,
            "dispatch_receipt": dispatch_receipt,
            "plan": plan,
            "attestation": attestation,
            "handoff": handoffs[0],
            "attested_at": attested_at,
            "report_created_at": report_created_at,
            "plan_created_at": plan_created_at,
            "runtime_label": label,
            "identity": identity,
        },
        str(report.get("task_id")),
        str(binding.get("plan_id")),
    )


def _derive_verified_boundary_metrics(
    workflow_id: str,
    plan_id: str,
    task_id: str,
    *,
    attested_at: datetime,
    report_created_at: datetime,
    plan_created_at: datetime,
    telemetry_events: list[dict[str, Any]],
) -> dict[str, Any]:
    selected: dict[str, list[dict[str, Any]]] = {
        boundary: [] for boundary in REQUIRED_BENCHMARK_BOUNDARIES
    }
    event_ids: set[str] = set()
    for event in telemetry_events:
        if not isinstance(event, dict):
            raise AdaptiveProfileError("verified telemetry ledger contains a malformed event")
        boundary = event.get("boundary")
        if boundary not in REQUIRED_BENCHMARK_BOUNDARIES:
            continue
        if event.get("provider") != REQUIRED_BENCHMARK_BOUNDARIES[boundary]:
            continue
        identity = event.get("identity")
        if not isinstance(identity, dict) or identity.get("plan_id") != plan_id:
            continue
        if boundary in {"openmythos_route", "nariq_inference"}:
            if identity.get("workflow_id") not in {None, workflow_id}:
                continue
            if identity.get("task_id") not in {None, task_id}:
                continue
        elif (
            identity.get("workflow_id") != workflow_id
            or identity.get("task_id") != task_id
            or identity.get("task_class_id") != "service_inventory"
        ):
            continue
        if identity.get("task_class_id") not in {None, "service_inventory"}:
            continue
        if event.get("outcome") not in {"success", "error"}:
            raise AdaptiveProfileError("benchmark telemetry outcome is not recognized")
        duration = event.get("duration_ms")
        if type(duration) is not int or not 1 <= duration <= 86_400_000:
            raise AdaptiveProfileError("benchmark telemetry duration is invalid")
        try:
            captured_at = _parse_aware_timestamp(event.get("captured_at"), "telemetry")
        except AdaptiveProfileError:
            raise
        planning_boundary = boundary in {"openmythos_route", "nariq_inference"}
        # The plan ID is allocated before OpenMythos/NariQ run, and both
        # telemetry emitters inherit that ID through telemetry_context. Those
        # observations therefore legitimately predate the finalized plan
        # record's created_at timestamp. All workflow-stage observations must
        # still fall after plan creation; every selected event must precede
        # the completion attestation, and verifier telemetry must follow the
        # persisted completion report.
        if (
            (not planning_boundary and captured_at < plan_created_at)
            or captured_at > attested_at
            or (boundary == "completion_verifier" and captured_at < report_created_at)
        ):
            continue
        if event.get("event_id") in event_ids:
            raise AdaptiveProfileError("benchmark telemetry contains duplicate selected event IDs")
        event_id = event.get("event_id")
        event_hash = event.get("event_sha256")
        if (
            not isinstance(event_id, str)
            or not re.fullmatch(r"tev-[0-9a-f]{32}", event_id)
            or not isinstance(event_hash, str)
            or not DIGEST_RE.fullmatch(event_hash)
        ):
            raise AdaptiveProfileError("benchmark telemetry event identity or hash is malformed")
        event_ids.add(event_id)
        selected[boundary].append(event)

    missing = [
        boundary for boundary, items in selected.items()
        if not any(item.get("outcome") == "success" for item in items)
    ]
    if missing:
        raise AdaptiveProfileError(
            "benchmark source lacks a successful telemetry observation for: " + ", ".join(missing)
        )
    per_boundary: dict[str, dict[str, int]] = {}
    total_duration = 0
    total_errors = 0
    source_hashes: list[str] = []
    for boundary, items in sorted(selected.items()):
        duration = sum(item["duration_ms"] for item in items)
        errors = sum(item["outcome"] == "error" for item in items)
        successes = sum(item["outcome"] == "success" for item in items)
        if duration > 86_400_000:
            raise AdaptiveProfileError("summed benchmark boundary duration exceeds 24 hours")
        per_boundary[boundary] = {
            "observations": len(items),
            "success_observations": successes,
            "error_observations": errors,
            "duration_ms": duration,
        }
        total_duration += duration
        total_errors += errors
        source_hashes.extend(item["event_sha256"] for item in items)
    if total_duration <= 0 or total_duration > 86_400_000:
        raise AdaptiveProfileError("summed verified benchmark duration is outside its bounds")
    return {
        "workflow_id": workflow_id,
        "plan_id": plan_id,
        "task_id": task_id,
        "boundary_duration_ms": total_duration,
        "error_events": total_errors,
        "telemetry_event_count": len(event_ids),
        "boundaries": per_boundary,
        "telemetry_event_sha256": sorted(source_hashes),
    }


def build_benchmark_report(
    proposed_settings: dict[str, Any],
    measurements: list[dict[str, Any]],
    *,
    baseline_profile: dict[str, Any] | None = None,
    evidence_root: str | Path | None = None,
    workflow_db_path: str | Path | None = None,
    telemetry_path: str | Path | None = None,
    plan_root: str | Path | None = None,
    adaptive_store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Build paired measurements from attested workflows and verified telemetry.

    Input cases contain identities and report digests only. Latency and error
    counts are recomputed from the append-only telemetry ledger and are never
    accepted from the caller.
    """
    from .execution_telemetry import TelemetryError, TelemetryLedger
    from .workflow_supervisor import WorkflowError, WorkflowSupervisor

    settings = _normalize_settings(proposed_settings)
    baseline = baseline_profile or load_active_profile()
    if (
        not isinstance(baseline, dict)
        or not isinstance(baseline.get("profile_id"), str)
        or not PROFILE_ID_RE.fullmatch(baseline["profile_id"])
        or not isinstance(baseline.get("profile_sha256"), str)
        or not DIGEST_RE.fullmatch(baseline["profile_sha256"])
        or baseline.get("policy_sha256") != _digest(LOCKED_POLICY)
        or _normalize_settings(baseline.get("settings")) != baseline.get("settings")
    ):
        raise AdaptiveProfileError("baseline profile is malformed")
    baseline_unsigned = {
        key: value for key, value in baseline.items() if key != "profile_sha256"
    }
    if not hmac.compare_digest(baseline["profile_sha256"], _digest(baseline_unsigned)):
        raise AdaptiveProfileError("baseline profile failed integrity validation")
    if settings == baseline.get("settings"):
        raise AdaptiveProfileError("candidate settings are identical to the active baseline")
    if not isinstance(measurements, list) or not MIN_BENCHMARK_CASES <= len(measurements) <= 100:
        raise AdaptiveProfileError("between five and 100 paired benchmark cases are required")

    evidence_path = (
        Path(evidence_root).expanduser()
        if evidence_root is not None
        else private_data_root() / "completion-verification"
    )
    if _has_link_component(evidence_path):
        raise AdaptiveProfileError("completion evidence root contains a symlink or junction")
    private_root = evidence_path.parent
    selected_workflow_path = (
        Path(workflow_db_path).expanduser()
        if workflow_db_path is not None
        else private_root / "orchestration" / "workflows.sqlite3"
    )
    selected_telemetry_path = (
        Path(telemetry_path).expanduser()
        if telemetry_path is not None
        else private_root / "orchestration" / "execution-telemetry.sqlite3"
    )
    selected_plan_root = (
        Path(plan_root).expanduser()
        if plan_root is not None
        else private_root / "orchestration" / "plans"
    )
    selected_adaptive_store_root = (
        Path(adaptive_store_root).expanduser()
        if adaptive_store_root is not None
        else private_root / "adaptive-runtime"
    )
    if (
        _has_link_component(selected_workflow_path)
        or _has_link_component(selected_telemetry_path)
        or _has_link_component(selected_plan_root)
        or _has_link_component(selected_adaptive_store_root)
    ):
        raise AdaptiveProfileError("benchmark workflow or telemetry database path contains a symlink or junction")
    try:
        workflow_store = WorkflowSupervisor(selected_workflow_path)
        telemetry_events = TelemetryLedger(selected_telemetry_path).read_verified(limit=10000)
    except (WorkflowError, TelemetryError, OSError, ValueError) as exc:
        raise AdaptiveProfileError("benchmark source workflow or telemetry ledger failed verification") from exc

    workflow_ids: set[str] = set()
    source_report_digests: set[str] = set()
    case_ids: set[str] = set()
    observed_cases: list[dict[str, Any]] = []
    source_telemetry_hashes: set[str] = set()
    source_workflow_hashes: set[str] = set()
    cohort_identity: tuple[str, int, str, str] | None = None
    baseline_latencies: list[int] = []
    candidate_latencies: list[int] = []
    baseline_error_events = 0
    candidate_error_events = 0
    regressions: list[str] = []

    for item in measurements:
        if not isinstance(item, dict) or set(item) != {
            "case_id",
            "baseline_workflow_id",
            "baseline_report_sha256",
            "candidate_workflow_id",
            "candidate_report_sha256",
        }:
            raise AdaptiveProfileError(
                "benchmark cases may contain only unique IDs, workflow IDs and completion-report digests"
            )
        case_id = item.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip() or len(case_id) > 64 or case_id in case_ids:
            raise AdaptiveProfileError("benchmark case IDs must be non-empty and unique")
        case_ids.add(case_id)
        pair: dict[str, Any] = {}
        for label in ("baseline", "candidate"):
            workflow_id = item.get(f"{label}_workflow_id")
            digest = item.get(f"{label}_report_sha256")
            if (
                not isinstance(workflow_id, str)
                or not WORKFLOW_ID_RE.fullmatch(workflow_id)
                or workflow_id in workflow_ids
                or not isinstance(digest, str)
                or not DIGEST_RE.fullmatch(digest)
                or digest in source_report_digests
            ):
                raise AdaptiveProfileError("paired benchmark workflow/report identities must be valid and unique")
            workflow_ids.add(workflow_id)
            source_report_digests.add(digest)
            try:
                report, source, task_id, plan_id = _verified_completion_source(
                    workflow_id,
                    digest,
                    evidence_root=evidence_path,
                    workflow_store=workflow_store,
                    expected_baseline=baseline,
                    expected_candidate_settings=settings,
                    plan_root=selected_plan_root,
                    adaptive_store_root=selected_adaptive_store_root,
                )
            except (WorkflowError, OSError, ValueError, KeyError) as exc:
                if isinstance(exc, AdaptiveProfileError):
                    raise
                raise AdaptiveProfileError("benchmark report failed workflow/source revalidation") from exc
            if source["runtime_label"] != label:
                raise AdaptiveProfileError(f"{label} benchmark source uses the wrong runtime settings")
            identity = source["identity"]
            if cohort_identity is None:
                cohort_identity = identity
            elif identity != cohort_identity:
                raise AdaptiveProfileError("benchmark cases must use one task class, objective and exact scope")
            metrics = _derive_verified_boundary_metrics(
                workflow_id,
                plan_id,
                task_id,
                attested_at=source["attested_at"],
                report_created_at=source["report_created_at"],
                plan_created_at=source["plan_created_at"],
                telemetry_events=telemetry_events,
            )
            pair[label] = {
                "workflow_id": workflow_id,
                "plan_id": plan_id,
                "task_id": task_id,
                "report_sha256": digest,
                "attestation_event_sha256": source["attestation"]["event_hash"],
                "handoff_event_sha256": source["handoff"]["event_hash"],
                "boundary_duration_ms": metrics["boundary_duration_ms"],
                "error_events": metrics["error_events"],
                "telemetry_event_count": metrics["telemetry_event_count"],
                "boundaries": metrics["boundaries"],
                "telemetry_event_sha256": metrics["telemetry_event_sha256"],
            }
            source_workflow_hashes.add(source["attestation"]["event_hash"])
            source_workflow_hashes.add(source["handoff"]["event_hash"])
            source_telemetry_hashes.update(metrics["telemetry_event_sha256"])
        if pair["baseline"]["task_id"] == pair["candidate"]["task_id"]:
            raise AdaptiveProfileError("baseline and candidate runs must have distinct ARTEX task IDs")
        if pair["baseline"]["plan_id"] == pair["candidate"]["plan_id"]:
            raise AdaptiveProfileError("baseline and candidate runs must have distinct plan IDs")
        base_latency = pair["baseline"]["boundary_duration_ms"]
        candidate_latency = pair["candidate"]["boundary_duration_ms"]
        base_errors = pair["baseline"]["error_events"]
        candidate_error_count = pair["candidate"]["error_events"]
        if candidate_error_count > base_errors:
            regressions.append(f"{case_id}:error_event_regression")
        if candidate_latency > base_latency * 1.25:
            regressions.append(f"{case_id}:boundary_duration_regression_over_25_percent")
        baseline_latencies.append(base_latency)
        candidate_latencies.append(candidate_latency)
        baseline_error_events += base_errors
        candidate_error_events += candidate_error_count
        observed_cases.append({"case_id": case_id, "baseline": pair["baseline"], "candidate": pair["candidate"]})

    if len(source_report_digests) != len(measurements) * 2 or len(workflow_ids) != len(measurements) * 2:
        raise AdaptiveProfileError("each benchmark case must cite two distinct attested workflow reports")
    baseline_median = median(baseline_latencies)
    candidate_median = median(candidate_latencies)
    improved = candidate_median < baseline_median or candidate_error_events < baseline_error_events
    passed = (
        not regressions
        and candidate_median <= baseline_median
        and candidate_error_events <= baseline_error_events
        and improved
    )
    report = {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "measurement_semantics": BENCHMARK_MEASUREMENT_SEMANTICS,
        "benchmark_id": f"bench-{uuid.uuid4().hex}",
        "created_at": _utc(),
        "baseline_profile_sha256": baseline["profile_sha256"],
        "candidate_settings": settings,
        "candidate_settings_sha256": _digest(settings),
        "case_count": len(measurements),
        "measurement_cases": measurements,
        "observed_cases": observed_cases,
        "task_class_id": cohort_identity[0] if cohort_identity else None,
        "task_class_version": cohort_identity[1] if cohort_identity else None,
        "goal_sha256": cohort_identity[2] if cohort_identity else None,
        "scope_sha256": cohort_identity[3] if cohort_identity else None,
        "source_report_sha256": sorted(source_report_digests),
        "source_telemetry_event_sha256": sorted(source_telemetry_hashes),
        "source_workflow_event_sha256": sorted(source_workflow_hashes),
        "baseline_median_boundary_duration_ms": baseline_median,
        "candidate_median_boundary_duration_ms": candidate_median,
        "baseline_error_events": baseline_error_events,
        "candidate_error_events": candidate_error_events,
        "regressions": regressions,
        "policy_invariants_passed": True,
        "passed": passed,
        "limitations": [
            "Duration is the sum of registered OpenMythos, NariQ, ARTEX HTTP, ARTEX evidence-retrieval and MYTHIC completion-verifier boundary timings; it is not end-to-end wall-clock runtime.",
            "Error counts are instrumented boundary error events, not a task failure rate or proof of objective correctness.",
            "Only completed_verified service-inventory runs are eligible; this benchmark does not measure failures that occur before a completion report can be verified.",
            "A passing benchmark does not authorize scope, capability, credentials, tools, egress, policy or execution changes.",
        ],
    }
    report["benchmark_sha256"] = _digest(report)
    return report


def _recheck_benchmark(
    benchmark: dict[str, Any],
    *,
    baseline_profile: dict[str, Any],
    evidence_root: Path,
    plan_root: Path | None = None,
    adaptive_store_root: Path | None = None,
) -> None:
    measurements = benchmark.get("measurement_cases")
    if not isinstance(measurements, list):
        raise AdaptiveProfileError("benchmark does not retain its source identity cases")
    recomputed = build_benchmark_report(
        benchmark.get("candidate_settings"),
        measurements,
        baseline_profile=baseline_profile,
        evidence_root=evidence_root,
        plan_root=plan_root,
        adaptive_store_root=adaptive_store_root,
    )
    ignored = {"benchmark_id", "created_at", "benchmark_sha256"}
    if any(
        benchmark.get(key) != recomputed.get(key)
        for key in set(benchmark) | set(recomputed)
        if key not in ignored
    ):
        raise AdaptiveProfileError(
            "benchmark metrics do not reproduce from attested workflow and hash-verified telemetry sources"
        )

def _accepted_learning_candidate_ref(
    candidate_id: str | None, *, learning_store_root: Path
) -> dict[str, str] | None:
    if candidate_id is None:
        return None
    if not isinstance(candidate_id, str) or not re.fullmatch(
        r"\d{8}T\d{6}Z-[0-9a-f]{12}", candidate_id
    ):
        raise AdaptiveProfileError("verified-learning candidate ID is malformed")
    try:
        from .verified_learning import LearningError, load_candidate

        learning_candidate = load_candidate(
            candidate_id, store_root=learning_store_root
        )
    except (LearningError, OSError, ValueError) as exc:
        raise AdaptiveProfileError(
            "referenced verified-learning candidate cannot be validated"
        ) from exc
    if (
        learning_candidate.get("candidate_id") != candidate_id
        or learning_candidate.get("state") != "accepted"
        or learning_candidate.get("verification_status") != "reproduced_improvement"
    ):
        raise AdaptiveProfileError(
            "adaptive profile may reference only an accepted reproduced verified-learning candidate"
        )
    reference = {
        "candidate_id": learning_candidate["candidate_id"],
        "integrity_sha256": learning_candidate["integrity_sha256"],
        "source_dataset_sha256": learning_candidate["source_dataset_sha256"],
        "workload_fingerprint": learning_candidate["workload_fingerprint"],
    }
    if any(
        not isinstance(value, str) or not DIGEST_RE.fullmatch(value)
        for key, value in reference.items()
        if key != "candidate_id"
    ):
        raise AdaptiveProfileError("verified-learning candidate reference is malformed")
    return reference


def _load_candidate(root: Path, candidate_id: str) -> dict[str, Any]:
    if not isinstance(candidate_id, str) or not CANDIDATE_ID_RE.fullmatch(candidate_id):
        raise AdaptiveProfileError("adaptive candidate ID is invalid")
    record = _read_json(root / "candidates" / f"{candidate_id}.json")
    if set(record) != {
        "schema_version",
        "candidate_id",
        "created_at",
        "state",
        "base_profile_id",
        "base_profile_sha256",
        "settings",
        "benchmark_id",
        "benchmark_sha256",
        "learning_candidate_ref",
        "source_report_sha256",
        "source_telemetry_event_sha256",
        "source_workflow_event_sha256",
        "rationale",
        "policy_sha256",
        "automatic_activation",
        "candidate_sha256",
    }:
        raise AdaptiveProfileError("adaptive candidate fields are malformed")
    digest = record.get("candidate_sha256")
    unsigned = {
        key: value for key, value in record.items() if key != "candidate_sha256"
    }
    if (
        type(record.get("schema_version")) is not int
        or record["schema_version"] != CANDIDATE_SCHEMA_VERSION
        or record.get("candidate_id") != candidate_id
        or record.get("state") != "proposed"
        or not isinstance(record.get("created_at"), str)
        or not isinstance(record.get("base_profile_id"), str)
        or not PROFILE_ID_RE.fullmatch(record["base_profile_id"])
        or not isinstance(record.get("base_profile_sha256"), str)
        or not DIGEST_RE.fullmatch(record["base_profile_sha256"])
        or not isinstance(record.get("benchmark_sha256"), str)
        or not DIGEST_RE.fullmatch(record["benchmark_sha256"])
        or not isinstance(record.get("benchmark_id"), str)
        or not BENCHMARK_ID_RE.fullmatch(record["benchmark_id"])
        or not isinstance(record.get("source_report_sha256"), list)
        or len(record["source_report_sha256"]) < MIN_BENCHMARK_CASES * 2
        or any(
            not isinstance(item, str) or not DIGEST_RE.fullmatch(item)
            for item in record["source_report_sha256"]
        )
        or len(set(record["source_report_sha256"]))
        != len(record["source_report_sha256"])
        or not isinstance(record.get("source_telemetry_event_sha256"), list)
        or len(record["source_telemetry_event_sha256"]) < MIN_BENCHMARK_CASES * 2 * len(REQUIRED_BENCHMARK_BOUNDARIES)
        or any(not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in record["source_telemetry_event_sha256"])
        or len(set(record["source_telemetry_event_sha256"])) != len(record["source_telemetry_event_sha256"])
        or not isinstance(record.get("source_workflow_event_sha256"), list)
        or len(record["source_workflow_event_sha256"]) < MIN_BENCHMARK_CASES * 4
        or any(not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in record["source_workflow_event_sha256"])
        or len(set(record["source_workflow_event_sha256"])) != len(record["source_workflow_event_sha256"])
        or not isinstance(record.get("rationale"), str)
        or not record["rationale"].strip()
        or record.get("policy_sha256") != _digest(LOCKED_POLICY)
        or record.get("automatic_activation") is not False
        or not isinstance(digest, str)
        or not hmac.compare_digest(digest, _digest(unsigned))
    ):
        raise AdaptiveProfileError("adaptive candidate failed integrity validation")
    _normalize_settings(record.get("settings"))
    base_profile = _profile_from_file(root, record["base_profile_id"])
    if base_profile["profile_sha256"] != record["base_profile_sha256"]:
        raise AdaptiveProfileError(
            "adaptive candidate baseline profile is unavailable or changed"
        )
    benchmark = _read_json(root / "benchmarks" / f"{record['benchmark_id']}.json")
    benchmark_digest = benchmark.get("benchmark_sha256")
    benchmark_unsigned = {
        key: value for key, value in benchmark.items() if key != "benchmark_sha256"
    }
    if (
        not isinstance(benchmark_digest, str)
        or not hmac.compare_digest(benchmark_digest, _digest(benchmark_unsigned))
        or benchmark_digest != record["benchmark_sha256"]
        or benchmark.get("candidate_settings") != record["settings"]
        or benchmark.get("baseline_profile_sha256") != record["base_profile_sha256"]
        or benchmark.get("schema_version") != BENCHMARK_SCHEMA_VERSION
        or benchmark.get("measurement_semantics") != BENCHMARK_MEASUREMENT_SEMANTICS
        or benchmark.get("source_report_sha256") != record["source_report_sha256"]
        or benchmark.get("source_telemetry_event_sha256") != record["source_telemetry_event_sha256"]
        or benchmark.get("source_workflow_event_sha256") != record["source_workflow_event_sha256"]
        or benchmark.get("passed") is not True
        or benchmark.get("policy_invariants_passed") is not True
        or benchmark.get("regressions") != []
    ):
        raise AdaptiveProfileError(
            "adaptive candidate benchmark record is missing or altered"
        )
    _recheck_benchmark(
        benchmark,
        baseline_profile=base_profile,
        evidence_root=root.parent / "completion-verification",
        plan_root=root.parent / "orchestration" / "plans",
        adaptive_store_root=root,
    )
    learning_ref = record.get("learning_candidate_ref")
    if learning_ref is not None:
        if not isinstance(learning_ref, dict) or set(learning_ref) != {
            "candidate_id",
            "integrity_sha256",
            "source_dataset_sha256",
            "workload_fingerprint",
        }:
            raise AdaptiveProfileError(
                "verified-learning candidate reference is malformed"
            )
        current_learning_ref = _accepted_learning_candidate_ref(
            learning_ref.get("candidate_id"),
            learning_store_root=root.parent / "verified-learning",
        )
        if current_learning_ref != learning_ref:
            raise AdaptiveProfileError(
                "referenced verified-learning candidate is no longer accepted or has changed"
            )
    return record


def create_profile_candidate(
    proposed_settings: dict[str, Any],
    benchmark_report: dict[str, Any],
    *,
    rationale: str,
    learning_candidate_id: str | None = None,
    store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Create an unactivated candidate from a passing, baseline-bound benchmark."""
    root = _store_root(store_root)
    baseline = load_active_profile(store_root=root)
    learning_ref = _accepted_learning_candidate_ref(
        learning_candidate_id,
        learning_store_root=root.parent / "verified-learning",
    )
    settings = _normalize_settings(proposed_settings)
    if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 500:
        raise AdaptiveProfileError("candidate rationale must contain 1-500 characters")
    if not isinstance(benchmark_report, dict):
        raise AdaptiveProfileError("benchmark report must be an object")
    benchmark_digest = benchmark_report.get("benchmark_sha256")
    benchmark_unsigned = {
        key: value
        for key, value in benchmark_report.items()
        if key != "benchmark_sha256"
    }
    source_reports = benchmark_report.get("source_report_sha256")
    source_telemetry = benchmark_report.get("source_telemetry_event_sha256")
    source_workflow = benchmark_report.get("source_workflow_event_sha256")
    if (
        not isinstance(source_reports, list)
        or len(source_reports) < MIN_BENCHMARK_CASES * 2
        or any(not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in source_reports)
        or len(set(source_reports)) != len(source_reports)
        or not isinstance(source_telemetry, list)
        or len(source_telemetry) < MIN_BENCHMARK_CASES * 2 * len(REQUIRED_BENCHMARK_BOUNDARIES)
        or any(not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in source_telemetry)
        or len(set(source_telemetry)) != len(source_telemetry)
        or not isinstance(source_workflow, list)
        or len(source_workflow) < MIN_BENCHMARK_CASES * 4
        or any(not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in source_workflow)
        or len(set(source_workflow)) != len(source_workflow)
    ):
        raise AdaptiveProfileError(
            "benchmark must cite five paired attested workflows, reports and complete boundary telemetry"
        )
    if (
        not isinstance(benchmark_digest, str)
        or not hmac.compare_digest(benchmark_digest, _digest(benchmark_unsigned))
        or type(benchmark_report.get("schema_version")) is not int
        or benchmark_report["schema_version"] != BENCHMARK_SCHEMA_VERSION
        or not isinstance(benchmark_report.get("benchmark_id"), str)
        or not benchmark_report["benchmark_id"].startswith("bench-")
        or benchmark_report.get("baseline_profile_sha256") != baseline["profile_sha256"]
        or benchmark_report.get("candidate_settings_sha256") != _digest(settings)
        or benchmark_report.get("candidate_settings") != settings
        or type(benchmark_report.get("case_count")) is not int
        or benchmark_report["case_count"] < MIN_BENCHMARK_CASES
        or benchmark_report["case_count"] * 2 != len(source_reports)
        or type(benchmark_report.get("baseline_median_boundary_duration_ms")) not in {int, float}
        or type(benchmark_report.get("candidate_median_boundary_duration_ms")) not in {int, float}
        or not math.isfinite(benchmark_report["baseline_median_boundary_duration_ms"])
        or not math.isfinite(benchmark_report["candidate_median_boundary_duration_ms"])
        or benchmark_report["baseline_median_boundary_duration_ms"] <= 0
        or benchmark_report["candidate_median_boundary_duration_ms"] <= 0
        or type(benchmark_report.get("baseline_error_events")) is not int
        or type(benchmark_report.get("candidate_error_events")) is not int
        or benchmark_report["baseline_error_events"] < 0
        or benchmark_report["candidate_error_events"] < 0
        or benchmark_report["candidate_median_boundary_duration_ms"]
        > benchmark_report["baseline_median_boundary_duration_ms"]
        or benchmark_report["candidate_error_events"] > benchmark_report["baseline_error_events"]
        or (
            benchmark_report["candidate_median_boundary_duration_ms"]
            == benchmark_report["baseline_median_boundary_duration_ms"]
            and benchmark_report["candidate_error_events"]
            == benchmark_report["baseline_error_events"]
        )
        or benchmark_report.get("measurement_semantics") != BENCHMARK_MEASUREMENT_SEMANTICS
        or benchmark_report.get("source_telemetry_event_sha256") != source_telemetry
        or benchmark_report.get("source_workflow_event_sha256") != source_workflow
        or benchmark_report.get("passed") is not True
        or benchmark_report.get("policy_invariants_passed") is not True
        or benchmark_report.get("regressions") != []
    ):
        raise AdaptiveProfileError(
            "benchmark does not pass the current baseline and policy gates"
        )
    _recheck_benchmark(
        benchmark_report,
        baseline_profile=baseline,
        evidence_root=root.parent / "completion-verification",
        plan_root=root.parent / "orchestration" / "plans",
        adaptive_store_root=root,
    )
    benchmark_id = benchmark_report["benchmark_id"]
    if not BENCHMARK_ID_RE.fullmatch(benchmark_id):
        raise AdaptiveProfileError("benchmark ID is malformed")
    benchmark_path = root / "benchmarks" / f"{benchmark_id}.json"
    if benchmark_path.exists():
        if _read_json(benchmark_path) != benchmark_report:
            raise AdaptiveProfileError(
                "benchmark ID already exists with different content"
            )
    else:
        _atomic_write(benchmark_path, benchmark_report, overwrite=False)
    candidate_id = f"adapt-{uuid.uuid4().hex}"
    record = {
        "schema_version": CANDIDATE_SCHEMA_VERSION,
        "candidate_id": candidate_id,
        "created_at": _utc(),
        "state": "proposed",
        "base_profile_id": baseline["profile_id"],
        "base_profile_sha256": baseline["profile_sha256"],
        "settings": settings,
        "benchmark_id": benchmark_id,
        "benchmark_sha256": benchmark_digest,
        "learning_candidate_ref": learning_ref,
        "source_report_sha256": source_reports,
        "source_telemetry_event_sha256": source_telemetry,
        "source_workflow_event_sha256": source_workflow,
        "rationale": rationale.strip(),
        "policy_sha256": _digest(LOCKED_POLICY),
        "automatic_activation": False,
    }
    record["candidate_sha256"] = _digest(record)
    _atomic_write(root / "candidates" / f"{candidate_id}.json", record, overwrite=False)
    return record


def review_profile_candidate(
    candidate_id: str,
    *,
    decision: str,
    reviewer: str,
    note: str,
    store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Record one explicit human review; reviewer identity is a local attestation."""
    root = _store_root(store_root)
    candidate = _load_candidate(root, candidate_id)
    if not isinstance(decision, str) or decision not in {"approved", "rejected"}:
        raise AdaptiveProfileError("decision must be approved or rejected")
    if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 80:
        raise AdaptiveProfileError("reviewer attestation must contain 1-80 characters")
    if not isinstance(note, str) or not note.strip() or len(note) > 300:
        raise AdaptiveProfileError("review note must contain 1-300 characters")
    record = {
        "schema_version": CANDIDATE_SCHEMA_VERSION,
        "candidate_id": candidate_id,
        "candidate_sha256": candidate["candidate_sha256"],
        "decision": decision,
        "reviewer_attestation": reviewer.strip(),
        "note": note.strip(),
        "created_at": _utc(),
    }
    record["decision_sha256"] = _digest(record)
    _atomic_write(root / "decisions" / f"{candidate_id}.json", record, overwrite=False)
    return record


def _append_pointer_event(
    pointer: dict[str, Any] | None,
    *,
    event_type: str,
    from_profile_id: str,
    to_profile_id: str,
    candidate_id: str | None,
    reviewer: str,
    reason: str,
) -> dict[str, Any]:
    events = list(pointer["events"]) if pointer else []
    history = list(pointer["history"]) if pointer else []
    if from_profile_id != to_profile_id:
        history.append(from_profile_id)
    event = {
        "sequence": len(events) + 1,
        "event_type": event_type,
        "from_profile_id": from_profile_id,
        "to_profile_id": to_profile_id,
        "candidate_id": candidate_id,
        "reviewer": reviewer,
        "reason": reason,
        "created_at": _utc(),
        "previous_event_sha256": events[-1]["event_sha256"] if events else "0" * 64,
    }
    event["event_sha256"] = _digest(event)
    return {"history": history[-50:], "events": [*events, event]}


def activate_profile(
    candidate_id: str, *, store_root: str | Path | None = None
) -> dict[str, Any]:
    """Activate an approved candidate only if its measured baseline is still current."""
    root = _store_root(store_root)
    candidate = _load_candidate(root, candidate_id)
    decision_path = root / "decisions" / f"{candidate_id}.json"
    if not decision_path.is_file() or decision_path.is_symlink():
        raise AdaptiveProfileError("candidate has no valid explicit approval decision")
    decision = _read_json(decision_path)
    decision_digest = decision.get("decision_sha256")
    decision_unsigned = {
        key: value for key, value in decision.items() if key != "decision_sha256"
    }
    if (
        set(decision)
        != {
            "schema_version",
            "candidate_id",
            "candidate_sha256",
            "decision",
            "reviewer_attestation",
            "note",
            "created_at",
            "decision_sha256",
        }
        or type(decision.get("schema_version")) is not int
        or decision["schema_version"] != CANDIDATE_SCHEMA_VERSION
        or decision.get("candidate_id") != candidate_id
        or decision.get("decision") != "approved"
        or decision.get("candidate_sha256") != candidate["candidate_sha256"]
        or not isinstance(decision.get("reviewer_attestation"), str)
        or not decision["reviewer_attestation"].strip()
        or not isinstance(decision.get("note"), str)
        or not decision["note"].strip()
        or not isinstance(decision.get("created_at"), str)
        or not isinstance(decision_digest, str)
        or not hmac.compare_digest(decision_digest, _digest(decision_unsigned))
    ):
        raise AdaptiveProfileError("candidate has no valid explicit approval decision")
    current = load_active_profile(store_root=root)
    if current["profile_sha256"] != candidate["base_profile_sha256"]:
        raise AdaptiveProfileError(
            "candidate baseline is stale; re-benchmark against the current profile"
        )
    profile_id = f"profile-{candidate_id}"
    body = {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "profile_id": profile_id,
        "parent_profile_id": current["profile_id"],
        "settings": candidate["settings"],
        "policy_sha256": _digest(LOCKED_POLICY),
        "created_at": _utc(),
        "source_candidate_id": candidate_id,
        "benchmark_sha256": candidate["benchmark_sha256"],
        "learning_candidate_ref": candidate["learning_candidate_ref"],
    }
    profile = {**body, "profile_sha256": _digest(body)}
    _atomic_write(root / "profiles" / f"{profile_id}.json", profile, overwrite=False)
    pointer = _load_pointer(root)
    event_data = _append_pointer_event(
        pointer,
        event_type="activate",
        from_profile_id=current["profile_id"],
        to_profile_id=profile_id,
        candidate_id=candidate_id,
        reviewer=decision["reviewer_attestation"],
        reason=decision["note"],
    )
    next_pointer = {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "active_profile_id": profile_id,
        "active_profile_sha256": profile["profile_sha256"],
        **event_data,
    }
    next_pointer["pointer_sha256"] = _digest(next_pointer)
    _atomic_write(root / "active.json", next_pointer, overwrite=True)
    return profile


def rollback_active_profile(
    *,
    reviewer: str,
    reason: str,
    store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Explicitly roll back one profile release; never changes locked policy."""
    root = _store_root(store_root)
    pointer = _load_pointer(root)
    if pointer is None or not pointer["history"]:
        raise AdaptiveProfileError("there is no prior adaptive profile to roll back to")
    if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 80:
        raise AdaptiveProfileError("reviewer attestation must contain 1-80 characters")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 300:
        raise AdaptiveProfileError("rollback reason must contain 1-300 characters")
    current = load_active_profile(store_root=root)
    target_id = pointer["history"][-1]
    target = _profile_from_file(root, target_id)
    events = list(pointer["events"])
    event = {
        "sequence": len(events) + 1,
        "event_type": "rollback",
        "from_profile_id": current["profile_id"],
        "to_profile_id": target_id,
        "candidate_id": None,
        "reviewer": reviewer.strip(),
        "reason": reason.strip(),
        "created_at": _utc(),
        "previous_event_sha256": events[-1]["event_sha256"] if events else "0" * 64,
    }
    event["event_sha256"] = _digest(event)
    next_pointer = {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "active_profile_id": target_id,
        "active_profile_sha256": target["profile_sha256"],
        "history": pointer["history"][:-1],
        "events": [*events, event],
    }
    next_pointer["pointer_sha256"] = _digest(next_pointer)
    _atomic_write(root / "active.json", next_pointer, overwrite=True)
    return target
