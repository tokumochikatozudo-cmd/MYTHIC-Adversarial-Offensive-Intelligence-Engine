"""Evidence-backed, human-gated learning records; never an execution policy."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from mythic_paths import private_data_root
from typing import Any

from mythic_brain.learning_provenance import (
    OBSERVATION_EXTRA_FIELDS,
    ProvenanceError,
    validate_and_snapshot,
    verify_snapshots,
)

LEARNING_SCHEMA_VERSION = 1
CANDIDATE_SCHEMA_VERSION = 4
CANDIDATE_VERSION = 4
MAX_DATASET_BYTES = 2 * 1024 * 1024
MAX_OBSERVATIONS = 200
MIN_COHORT_SIZE = 5
MAX_LESSON_CHARS = 500
MAX_EVIDENCE_CHARS = 2000
ZERO_DIGEST = "0" * 64
DATASET_FIELDS = frozenset(
    {
        "schema_version",
        "dataset_id",
        "created_at",
        "source_label",
        "workload_fingerprint",
        "observations",
    }
)
OBSERVATION_FIELDS = frozenset(
    {"observation_id", "cohort", "outcome", "evidence_ref", "evidence_excerpt"}
)
CANDIDATE_FIELDS_V1 = frozenset(
    {
        "schema_version",
        "candidate_version",
        "candidate_id",
        "created_at",
        "lesson",
        "scope",
        "source_label",
        "source_dataset_id",
        "source_dataset_created_at",
        "source_dataset_sha256",
        "workload_fingerprint",
        "observations",
        "evaluation",
        "verification_status",
        "event_count",
        "event_head_sha256",
        "policy",
        "integrity_sha256",
    }
)
CANDIDATE_FIELDS_V2 = (CANDIDATE_FIELDS_V1 - {"event_count", "event_head_sha256"}) | {
    "events"
}
CANDIDATE_FIELDS_V3 = CANDIDATE_FIELDS_V2 | {"evidence_provenance"}
CANDIDATE_FIELDS_V4 = CANDIDATE_FIELDS_V3 | {
    "outcome_evidence_status",
    "evaluation_semantics",
}
OUTCOME_EVIDENCE_STATUS = "not_independently_verified"
EVALUATION_SEMANTICS = "descriptive_reproduction_of_operator_supplied_labels"
EVENT_FIELDS = frozenset(
    {
        "schema_version",
        "candidate_id",
        "sequence",
        "event_type",
        "created_at",
        "note",
        "previous_event_sha256",
        "event_sha256",
    }
)
CANDIDATE_ID_PATTERN = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{12}")
DATASET_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}")
EVENT_TEMP_PATTERN = re.compile(r"\.\d{6}\.json\.[0-9a-f]{32}\.tmp")
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}


class LearningError(ValueError):
    """Raised when a learning dataset or persisted candidate is invalid."""


def _canonical(value: dict[str, Any], *, digest_field: str) -> bytes:
    payload = {key: item for key, item in value.items() if key != digest_field}
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(value: dict[str, Any], *, digest_field: str) -> str:
    return hashlib.sha256(_canonical(value, digest_field=digest_field)).hexdigest()


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant is not permitted: {value}")


def _strict_json_loads(raw: bytes | str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_unique_json_object,
        parse_constant=_reject_json_constant,
    )


def _thread_lock_for(path: Path) -> threading.Lock:
    key = os.path.normcase(str(path))
    with _THREAD_LOCKS_GUARD:
        return _THREAD_LOCKS.setdefault(key, threading.Lock())


@contextmanager
def _candidate_lock(store: Path, candidate_id: str):
    """Serialize candidate transitions across threads and processes."""
    directory = store / "locks"
    if _has_link_component(directory):
        raise LearningError("learning lock directory contains a symlink/junction")
    directory.mkdir(parents=True, exist_ok=True)
    if _has_link_component(directory):
        raise LearningError("learning lock directory contains a symlink/junction")
    lock_path = directory / f"{candidate_id}.lock"
    if _has_link_component(lock_path):
        raise LearningError("learning lock path contains a symlink/junction")
    thread_lock = _thread_lock_for(lock_path)
    with thread_lock, lock_path.open("a+b") as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _utc_timestamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str):
        raise LearningError(f"{label} timestamp is malformed")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise LearningError(f"{label} timestamp is malformed") from exc
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise LearningError(f"{label} timestamp must include a UTC offset")
    return parsed


def _default_store() -> Path:
    base = private_data_root()
    return Path(base) / "verified-learning"


def _is_remote_path(path: Path) -> bool:
    raw = str(path)
    if raw.startswith(("\\\\", "//")):
        return True
    if os.name == "nt" and path.drive:
        try:
            import ctypes

            return ctypes.windll.kernel32.GetDriveTypeW(path.drive + "\\") == 4
        except (AttributeError, OSError):
            return False
    return False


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


def _store_path(value: str | Path | None) -> Path:
    candidate = Path(value).expanduser() if value is not None else _default_store()
    if _is_remote_path(candidate) or _has_link_component(candidate):
        raise LearningError(
            "learning store must be a local path without symlink/junction components"
        )
    resolved = candidate.resolve(strict=False)
    if _is_remote_path(resolved):
        raise LearningError("learning store must be on a local filesystem")
    return resolved


def _policy() -> dict[str, bool | str]:
    return {
        "scope": "analysis_only",
        "automatic_adoption": False,
        "automatic_prompt_injection": False,
        "automatic_routing_changes": False,
        "automatic_policy_changes": False,
        "execution_authorization_changes": False,
        "artex_dispatch": False,
        "network_access": False,
        "source_mutation": False,
        "human_acceptance_required": True,
    }


def _validate_dataset(dataset: Any) -> tuple[list[dict[str, Any]], str, str]:
    if not isinstance(dataset, dict) or set(dataset) != DATASET_FIELDS:
        raise LearningError("evidence dataset fields do not match schema version 1")
    if (
        type(dataset.get("schema_version")) is not int
        or dataset["schema_version"] != LEARNING_SCHEMA_VERSION
    ):
        raise LearningError("evidence dataset schema version is unsupported")
    dataset_id = dataset.get("dataset_id")
    if not isinstance(dataset_id, str) or not DATASET_ID_PATTERN.fullmatch(dataset_id):
        raise LearningError("evidence dataset ID is invalid")
    _utc_timestamp(dataset.get("created_at"), "evidence dataset")
    source_label = dataset.get("source_label")
    if (
        not isinstance(source_label, str)
        or not source_label.strip()
        or len(source_label) > 160
    ):
        raise LearningError("evidence source label must be 1-160 characters")
    fingerprint = dataset.get("workload_fingerprint")
    if not isinstance(fingerprint, str) or not DIGEST_PATTERN.fullmatch(fingerprint):
        raise LearningError("workload fingerprint must be a lowercase SHA-256 digest")
    observations = dataset.get("observations")
    if (
        not isinstance(observations, list)
        or not 2 * MIN_COHORT_SIZE <= len(observations) <= MAX_OBSERVATIONS
    ):
        raise LearningError("evidence dataset must contain 10-200 observations")
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for item in observations:
        if not isinstance(item, dict) or set(item) != OBSERVATION_FIELDS:
            raise LearningError("observation fields do not match the supported schema")
        observation_id = item.get("observation_id")
        if (
            not isinstance(observation_id, str)
            or not DATASET_ID_PATTERN.fullmatch(observation_id)
            or observation_id in seen
        ):
            raise LearningError("observation ID is invalid or duplicated")
        cohort = item.get("cohort")
        if not isinstance(cohort, str) or cohort not in {"baseline", "candidate"}:
            raise LearningError("observation cohort must be baseline or candidate")
        outcome = item.get("outcome")
        if not isinstance(outcome, str) or outcome not in {"success", "failure"}:
            raise LearningError("observation outcome must be success or failure")
        evidence_ref = item.get("evidence_ref")
        excerpt = item.get("evidence_excerpt")
        if (
            not isinstance(evidence_ref, str)
            or not evidence_ref.strip()
            or len(evidence_ref) > 240
        ):
            raise LearningError("observation evidence reference is malformed")
        if (
            not isinstance(excerpt, str)
            or not excerpt.strip()
            or len(excerpt) > MAX_EVIDENCE_CHARS
        ):
            raise LearningError("observation evidence excerpt is malformed")
        seen.add(observation_id)
        normalized.append(
            {
                "observation_id": observation_id,
                "cohort": item["cohort"],
                "outcome": item["outcome"],
                "evidence_ref": evidence_ref,
                "evidence_excerpt": excerpt,
                "evidence_excerpt_sha256": hashlib.sha256(
                    excerpt.encode("utf-8")
                ).hexdigest(),
            }
        )
    counts = {
        cohort: sum(item["cohort"] == cohort for item in normalized)
        for cohort in ("baseline", "candidate")
    }
    if any(counts[cohort] < MIN_COHORT_SIZE for cohort in counts):
        raise LearningError(
            "each matched cohort must contain at least five observations"
        )
    return normalized, fingerprint, source_label


def _wilson(successes: int, total: int) -> dict[str, float] | None:
    if total == 0:
        return None
    z = 1.959963984540054
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = (
        z * ((p * (1 - p) / total + z * z / (4 * total * total)) ** 0.5) / denominator
    )
    return {
        "lower": round(max(0.0, center - margin), 6),
        "upper": round(min(1.0, center + margin), 6),
    }


def _evaluate(observations: list[dict[str, Any]]) -> dict[str, Any]:
    cohorts: dict[str, list[dict[str, Any]]] = {"baseline": [], "candidate": []}
    for item in observations:
        cohorts[item["cohort"]].append(item)
    summary: dict[str, Any] = {}
    for name, items in cohorts.items():
        successes = sum(item["outcome"] == "success" for item in items)
        summary[name] = {
            "observations": len(items),
            "successes": successes,
            "failures": len(items) - successes,
            "success_rate": round(successes / len(items), 6),
            "wilson_95": _wilson(successes, len(items)),
        }
    delta = round(
        summary["candidate"]["success_rate"] - summary["baseline"]["success_rate"], 6
    )
    return {
        "baseline": summary["baseline"],
        "candidate": summary["candidate"],
        "observed_success_rate_delta": delta,
        "result": "observed_improvement" if delta > 0 else "not_supported",
        "interpretation": "descriptive matched-workload comparison only; not causal proof or a general capability claim",
    }


def _atomic_json(path: Path, record: dict[str, Any]) -> None:
    if _has_link_component(path):
        raise LearningError("learning record path contains a symlink/junction")
    if _has_link_component(path.parent):
        raise LearningError("learning record directory contains a symlink/junction")
    path.parent.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path.parent):
        raise LearningError("learning record directory contains a symlink/junction")
    try:
        path.parent.resolve(strict=True).relative_to(
            path.parents[1].resolve(strict=True)
        )
    except (OSError, ValueError, IndexError) as exc:
        raise LearningError(
            "learning record directory resolves outside the learning store"
        ) from exc
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            try:
                directory_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                # Atomic replacement has already committed. Directory fsync is
                # best-effort on filesystems that do not support it.
                pass
    finally:
        temporary.unlink(missing_ok=True)


def create_candidate(
    evidence_file: str | Path,
    lesson: str,
    *,
    store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Create an analysis-only candidate from a provenance-checked v2 dataset."""
    if (
        not isinstance(lesson, str)
        or not lesson.strip()
        or len(lesson) > MAX_LESSON_CHARS
    ):
        raise LearningError(f"lesson must be 1-{MAX_LESSON_CHARS} characters")
    source = Path(evidence_file).expanduser()
    if _is_remote_path(source) or _has_link_component(source):
        raise LearningError(
            "evidence dataset must be a local file without symlink/junction components"
        )
    try:
        with source.open("rb") as handle:
            raw = handle.read(MAX_DATASET_BYTES + 1)
        if len(raw) > MAX_DATASET_BYTES:
            raise LearningError("evidence dataset exceeds the 2 MiB limit")
        dataset = _strict_json_loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise LearningError(
            f"cannot read evidence dataset: {type(exc).__name__}"
        ) from exc
    if not isinstance(dataset, dict):
        raise LearningError("evidence dataset must be a JSON object")
    provenance: dict[str, Any] | None = None
    if dataset.get("schema_version") == 2:
        raw_observations = dataset.get("observations")
        if not isinstance(raw_observations, list):
            raise LearningError("evidence dataset observations are malformed")
        base_observations: list[dict[str, Any]] = []
        for item in raw_observations:
            if (
                not isinstance(item, dict)
                or set(item) != OBSERVATION_FIELDS | OBSERVATION_EXTRA_FIELDS
            ):
                raise LearningError(
                    "v2 observation fields do not match the provenance contract"
                )
            base_observations.append({key: item[key] for key in OBSERVATION_FIELDS})
        base_dataset = {
            "schema_version": LEARNING_SCHEMA_VERSION,
            "dataset_id": dataset.get("dataset_id"),
            "created_at": dataset.get("created_at"),
            "source_label": dataset.get("source_label"),
            "workload_fingerprint": dataset.get("workload_fingerprint"),
            "observations": base_observations,
        }
        observations, fingerprint, source_label = _validate_dataset(base_dataset)
        for normalized, original in zip(observations, raw_observations, strict=True):
            normalized["artifact_id"] = original["artifact_id"]
            normalized["evidence_locator"] = original["evidence_locator"]
            normalized["workload_context_sha256"] = original["workload_context_sha256"]
        try:
            provenance = validate_and_snapshot(
                dataset,
                dataset_path=source,
                store=_store_path(store_root),
                observations=observations,
            )
        except ProvenanceError as exc:
            raise LearningError(f"evidence provenance rejected: {exc}") from exc
    else:
        raise LearningError(
            "new learning proposals require evidence dataset schema_version 2 with source artifacts and extraction provenance"
        )
    source_dataset_digest = hashlib.sha256(
        json.dumps(
            dataset, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    store = _store_path(store_root)
    store.mkdir(parents=True, exist_ok=True)
    candidate_id = (
        datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:12]
    )
    evaluation = _evaluate(observations)
    record: dict[str, Any] = {
        "schema_version": CANDIDATE_SCHEMA_VERSION,
        "candidate_version": CANDIDATE_VERSION,
        "candidate_id": candidate_id,
        "created_at": datetime.now(UTC).isoformat(),
        "lesson": lesson.strip(),
        "scope": "analysis_only",
        "source_label": source_label,
        "source_dataset_id": dataset["dataset_id"],
        "source_dataset_created_at": dataset["created_at"],
        "source_dataset_sha256": source_dataset_digest,
        "workload_fingerprint": fingerprint,
        "observations": observations,
        "evidence_provenance": provenance,
        "evaluation": evaluation,
        # This status only indicates that the arithmetic reproduces from the
        # supplied labels. It does not authenticate those labels or establish
        # that the underlying outcomes are true.
        "verification_status": "reproduced_improvement"
        if evaluation["result"] == "observed_improvement"
        else "not_supported",
        "outcome_evidence_status": OUTCOME_EVIDENCE_STATUS,
        "evaluation_semantics": EVALUATION_SEMANTICS,
        "events": [],
        "policy": _policy(),
    }
    record["integrity_sha256"] = _digest(record, digest_field="integrity_sha256")
    _atomic_json(store / "candidates" / f"{candidate_id}.json", record)
    return {
        **record,
        "state": "proposed",
        "record_path": str(store / "candidates" / f"{candidate_id}.json"),
    }


def _event_digest(event: dict[str, Any]) -> str:
    return _digest(event, digest_field="event_sha256")


def _validate_events(
    events: Any, candidate_id: str, *, verification_status: str
) -> list[dict[str, Any]]:
    if not isinstance(events, list) or len(events) > 2:
        raise LearningError("learning decision history contains too many transitions")
    validated: list[dict[str, Any]] = []
    previous = ZERO_DIGEST
    for index, event in enumerate(events, start=1):
        if not isinstance(event, dict) or set(event) != EVENT_FIELDS:
            raise LearningError(
                "learning event fields do not match the supported schema"
            )
        if (
            type(event.get("schema_version")) is not int
            or event["schema_version"] != LEARNING_SCHEMA_VERSION
            or event.get("candidate_id") != candidate_id
            or type(event.get("sequence")) is not int
            or event["sequence"] != index
            or not isinstance(event.get("event_type"), str)
            or event["event_type"] not in {"accepted", "rejected", "revoked"}
            or not isinstance(event.get("note"), str)
            or len(event["note"]) > 300
            or event.get("previous_event_sha256") != previous
            or not isinstance(event.get("event_sha256"), str)
            or not hmac.compare_digest(event["event_sha256"], _event_digest(event))
        ):
            raise LearningError(
                "learning event failed schema, sequence, or hash-chain validation"
            )
        _utc_timestamp(event.get("created_at"), "learning event")
        if index == 1 and event["event_type"] not in {"accepted", "rejected"}:
            raise LearningError("learning event contains an invalid state transition")
        if (
            index == 1
            and event["event_type"] == "accepted"
            and verification_status != "reproduced_improvement"
        ):
            raise LearningError(
                "candidate without a reproduced improvement has an acceptance event"
            )
        if index == 2 and (
            events[0]["event_type"] != "accepted" or event["event_type"] != "revoked"
        ):
            raise LearningError("learning event contains an invalid state transition")
        previous = event["event_sha256"]
        validated.append(event)
    return validated


def _load_legacy_history(
    store: Path,
    candidate_id: str,
    *,
    verification_status: str,
    event_count: int,
    event_head_sha256: str,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Read committed v1 events and identify one uncommitted trailing write."""
    directory = store / "events" / candidate_id
    if _has_link_component(directory):
        raise LearningError("learning event path contains a symlink/junction")
    if not directory.exists():
        if event_count == 0 and event_head_sha256 == ZERO_DIGEST:
            return [], None
        raise LearningError("legacy learning event history is missing")
    entries = sorted(directory.iterdir(), key=lambda path: path.name)
    if event_count > 2 or len(entries) not in {event_count, event_count + 1}:
        raise LearningError("learning decision history contains too many transitions")
    events: list[dict[str, Any]] = []
    for index in range(1, event_count + 1):
        path = directory / f"{index:06d}.json"
        if not path.exists() or not path.is_file() or _has_link_component(path):
            raise LearningError("committed legacy learning event is missing or unsafe")
        try:
            with path.open("rb") as handle:
                raw = handle.read(16 * 1024 + 1)
            if len(raw) > 16 * 1024:
                raise LearningError("learning event exceeds the record size limit")
            events.append(_strict_json_loads(raw.decode("utf-8")))
        except (OSError, UnicodeError, ValueError) as exc:
            raise LearningError("learning event cannot be decoded") from exc
    events = _validate_events(
        events, candidate_id, verification_status=verification_status
    )
    expected_head = events[-1]["event_sha256"] if events else ZERO_DIGEST
    if not hmac.compare_digest(event_head_sha256, expected_head):
        raise LearningError(
            "learning decision history does not match its persisted head pointer"
        )
    if len(entries) == event_count:
        if {path.name for path in entries} != {
            f"{index:06d}.json" for index in range(1, event_count + 1)
        }:
            raise LearningError(
                "legacy learning event history contains unexpected entries"
            )
        return events, None
    orphan_path = directory / f"{event_count + 1:06d}.json"
    if (
        event_count >= 2
        or len(entries) != event_count + 1
        or {path.name for path in entries}
        != {
            *(f"{index:06d}.json" for index in range(1, event_count + 1)),
            orphan_path.name,
        }
        or not orphan_path.is_file()
        or _has_link_component(orphan_path)
    ):
        raise LearningError("legacy learning event history contains unexpected entries")
    try:
        with orphan_path.open("rb") as handle:
            orphan_raw = handle.read(16 * 1024 + 1)
    except OSError as exc:
        raise LearningError("legacy uncommitted event cannot be inspected") from exc
    if len(orphan_raw) > 16 * 1024:
        raise LearningError("legacy uncommitted event exceeds the record size limit")
    orphan = {
        "sequence": event_count + 1,
        "raw_sha256": hashlib.sha256(orphan_raw).hexdigest(),
    }
    return events, orphan


def _sync_event_mirror(
    store: Path, candidate_id: str, events: list[dict[str, Any]]
) -> None:
    """Maintain redundant sidecar copies; the candidate record is the commit point."""
    directory = store / "events" / candidate_id
    if _has_link_component(directory):
        raise LearningError("learning event mirror contains a symlink/junction")
    directory.mkdir(parents=True, exist_ok=True)
    if _has_link_component(directory):
        raise LearningError("learning event mirror contains a symlink/junction")
    expected_names = {f"{index:06d}.json" for index in range(1, len(events) + 1)}
    for path in directory.iterdir():
        if EVENT_TEMP_PATTERN.fullmatch(path.name):
            if not path.is_file() or _has_link_component(path):
                raise LearningError("learning event temporary file is not regular")
            path.unlink()
            continue
        if path.name not in expected_names:
            raise LearningError("learning event mirror contains an unexpected entry")
    for index, event in enumerate(events, start=1):
        path = directory / f"{index:06d}.json"
        if _has_link_component(path):
            raise LearningError(
                "learning event mirror path contains a symlink/junction"
            )
        if path.exists():
            try:
                with path.open("rb") as handle:
                    raw = handle.read(16 * 1024 + 1)
                if (
                    len(raw) > 16 * 1024
                    or _strict_json_loads(raw.decode("utf-8")) != event
                ):
                    raise LearningError(
                        "learning event mirror conflicts with committed history"
                    )
            except (OSError, UnicodeError, ValueError) as exc:
                raise LearningError("learning event mirror cannot be verified") from exc
        else:
            _atomic_json(path, event)


def _verify_event_mirror(
    store: Path, candidate_id: str, events: list[dict[str, Any]]
) -> str:
    directory = store / "events" / candidate_id
    if _has_link_component(directory):
        raise LearningError("learning event mirror contains a symlink/junction")
    if not directory.exists():
        return "complete" if not events else "incomplete"
    entries = list(directory.iterdir())
    expected = {f"{index:06d}.json" for index in range(1, len(events) + 1)}
    temporary_count = 0
    for path in entries:
        if EVENT_TEMP_PATTERN.fullmatch(path.name):
            if not path.is_file() or _has_link_component(path):
                raise LearningError("learning event temporary file is not regular")
            temporary_count += 1
            continue
        if path.name not in expected or not path.is_file() or _has_link_component(path):
            raise LearningError("learning event mirror contains an unexpected entry")
        try:
            with path.open("rb") as handle:
                raw = handle.read(16 * 1024 + 1)
            position = int(path.stem) - 1
            if (
                len(raw) > 16 * 1024
                or _strict_json_loads(raw.decode("utf-8")) != events[position]
            ):
                raise LearningError(
                    "learning event sidecar does not match committed history"
                )
        except (OSError, UnicodeError, ValueError) as exc:
            raise LearningError("learning event sidecar cannot be verified") from exc
    return (
        "complete"
        if len(entries) - temporary_count == len(events) and temporary_count == 0
        else "incomplete"
    )


def _discard_legacy_orphan_event(
    store: Path, candidate_id: str, orphan: dict[str, Any]
) -> None:
    path = store / "events" / candidate_id / f"{orphan['sequence']:06d}.json"
    if not path.exists():
        return
    if _has_link_component(path):
        raise LearningError("legacy orphan event path contains a symlink/junction")
    try:
        with path.open("rb") as handle:
            raw = handle.read(16 * 1024 + 1)
        if len(raw) > 16 * 1024 or not hmac.compare_digest(
            hashlib.sha256(raw).hexdigest(), orphan["raw_sha256"]
        ):
            raise LearningError("legacy orphan event changed before recovery")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise LearningError("legacy orphan event cannot be safely recovered") from exc
    path.unlink()


def load_candidate(
    candidate_id: str, *, store_root: str | Path | None = None
) -> dict[str, Any]:
    if not isinstance(candidate_id, str) or not CANDIDATE_ID_PATTERN.fullmatch(
        candidate_id
    ):
        raise LearningError("invalid learning candidate ID")
    store = _store_path(store_root)
    path = store / "candidates" / f"{candidate_id}.json"
    if _has_link_component(path):
        raise LearningError("learning candidate path contains a symlink/junction")
    try:
        path.resolve(strict=True).relative_to(
            (store / "candidates").resolve(strict=True)
        )
        with path.open("rb") as handle:
            raw = handle.read(MAX_DATASET_BYTES + 1)
        if len(raw) > MAX_DATASET_BYTES:
            raise LearningError("learning candidate exceeds the record size limit")
        record = _strict_json_loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise LearningError(
            f"cannot load learning candidate: {type(exc).__name__}"
        ) from exc
    if not isinstance(record, dict):
        raise LearningError("learning candidate must be a JSON object")
    schema_version = record.get("schema_version")
    if type(schema_version) is not int:
        raise LearningError("learning candidate schema version is unsupported")
    if schema_version == 1:
        expected_fields = CANDIDATE_FIELDS_V1
        expected_candidate_version = 1
    elif schema_version == 2:
        expected_fields = CANDIDATE_FIELDS_V2
        expected_candidate_version = 2
    elif schema_version == 3:
        expected_fields = CANDIDATE_FIELDS_V3
        expected_candidate_version = 3
    elif schema_version == 4:
        expected_fields = CANDIDATE_FIELDS_V4
        expected_candidate_version = 4
    else:
        raise LearningError("learning candidate schema version is unsupported")
    if set(record) != expected_fields:
        raise LearningError(
            "learning candidate fields do not match the supported schema"
        )
    if (
        type(record.get("candidate_version")) is not int
        or record["candidate_version"] != expected_candidate_version
        or record.get("candidate_id") != candidate_id
        or record.get("scope") != "analysis_only"
        or record.get("policy") != _policy()
        or not isinstance(record.get("source_dataset_sha256"), str)
        or not DIGEST_PATTERN.fullmatch(record["source_dataset_sha256"])
        or not isinstance(record.get("source_dataset_id"), str)
        or not DATASET_ID_PATTERN.fullmatch(record["source_dataset_id"])
        or not isinstance(record.get("workload_fingerprint"), str)
        or not DIGEST_PATTERN.fullmatch(record["workload_fingerprint"])
        or not isinstance(record.get("lesson"), str)
        or not record["lesson"].strip()
        or len(record["lesson"]) > MAX_LESSON_CHARS
    ):
        raise LearningError(
            "learning candidate metadata violates the supported contract"
        )
    if schema_version >= 4 and (
        record.get("outcome_evidence_status") != OUTCOME_EVIDENCE_STATUS
        or record.get("evaluation_semantics") != EVALUATION_SEMANTICS
    ):
        raise LearningError(
            "learning candidate must distinguish reproducible arithmetic from independently verified outcomes"
        )
    _utc_timestamp(record.get("created_at"), "learning candidate")
    if not hmac.compare_digest(
        str(record.get("integrity_sha256", "")),
        _digest(record, digest_field="integrity_sha256"),
    ):
        raise LearningError("learning candidate failed its integrity check")
    if schema_version == 1 and (
        not isinstance(record.get("event_head_sha256"), str)
        or not DIGEST_PATTERN.fullmatch(record["event_head_sha256"])
        or type(record.get("event_count")) is not int
        or record["event_count"] < 0
    ):
        raise LearningError("legacy learning decision head pointer is malformed")
    if schema_version == 1 and record["event_count"] > 2:
        raise LearningError(
            "legacy learning decision history exceeds supported transitions"
        )
    observations = record.get("observations")
    if not isinstance(observations, list):
        raise LearningError("learning candidate observations are invalid")
    source_observations: list[dict[str, Any]] = []
    source_dataset_observations: list[dict[str, Any]] = []
    for item in observations:
        expected_observation_fields = OBSERVATION_FIELDS | {"evidence_excerpt_sha256"}
        if schema_version >= 3:
            expected_observation_fields |= OBSERVATION_EXTRA_FIELDS
        if not isinstance(item, dict) or set(item) != expected_observation_fields:
            raise LearningError("learning candidate contains malformed evidence fields")
        excerpt = item.get("evidence_excerpt")
        excerpt_digest = item.get("evidence_excerpt_sha256")
        if (
            not isinstance(excerpt, str)
            or not isinstance(excerpt_digest, str)
            or not hmac.compare_digest(
                excerpt_digest, hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
            )
        ):
            raise LearningError("learning candidate contains altered evidence excerpts")
        source_observations.append({key: item[key] for key in OBSERVATION_FIELDS})
        source_dataset_item = dict(source_observations[-1])
        if schema_version >= 3:
            artifact_id = item.get("artifact_id")
            locator = item.get("evidence_locator")
            observation_fingerprint = item.get("workload_context_sha256")
            if (
                not isinstance(artifact_id, str)
                or not artifact_id.strip()
                or not isinstance(locator, str)
                or not locator.strip()
                or len(locator) > 240
                or not isinstance(observation_fingerprint, str)
                or not hmac.compare_digest(
                    observation_fingerprint, record["workload_fingerprint"]
                )
            ):
                raise LearningError(
                    "learning candidate provenance locator or workload signature is malformed"
                )
            source_dataset_item["artifact_id"] = artifact_id
            source_dataset_item["evidence_locator"] = locator
            source_dataset_item["workload_context_sha256"] = observation_fingerprint
        source_dataset_observations.append(source_dataset_item)
    normalized, fingerprint, source_label = _validate_dataset(
        {
            "schema_version": LEARNING_SCHEMA_VERSION,
            "dataset_id": "persisted-candidate",
            "created_at": record["created_at"],
            "source_label": record["source_label"],
            "workload_fingerprint": record["workload_fingerprint"],
            "observations": source_observations,
        }
    )
    expected_normalized = [
        {**item, "evidence_excerpt_sha256": original["evidence_excerpt_sha256"]}
        for item, original in zip(source_observations, observations, strict=True)
    ]
    if (
        normalized != expected_normalized
        or fingerprint != record["workload_fingerprint"]
        or source_label != record["source_label"]
    ):
        raise LearningError(
            "learning candidate evidence does not match its normalized source data"
        )
    if schema_version >= 3:
        provenance = record.get("evidence_provenance")
        if not isinstance(provenance, dict) or set(provenance) != {
            "schema_version",
            "workload_context",
            "intervention",
            "artifacts",
            "quality_gate",
        }:
            raise LearningError("learning candidate evidence provenance is malformed")
        source_artifacts: list[dict[str, Any]] = []
        for artifact in provenance.get("artifacts", []):
            if not isinstance(artifact, dict) or set(artifact) != {
                "artifact_id",
                "source_path",
                "media_type",
                "source_system",
                "source_record_id",
                "captured_at",
                "sha256",
                "size_bytes",
                "extracted_text_path",
                "extracted_text_sha256",
                "extracted_text_size_bytes",
                "extractor",
                "extractor_version",
                "extracted_at",
                "extraction_config_sha256",
                "source_content_ref",
                "extracted_text_content_ref",
            }:
                raise LearningError(
                    "learning candidate source artifact metadata is malformed"
                )
            source_artifacts.append(
                {
                    key: value
                    for key, value in artifact.items()
                    if key not in {"source_content_ref", "extracted_text_content_ref"}
                }
            )
        source_dataset = {
            "schema_version": 2,
            "dataset_id": record["source_dataset_id"],
            "created_at": record["source_dataset_created_at"],
            "source_label": record["source_label"],
            "workload_fingerprint": record["workload_fingerprint"],
            "workload_context": provenance.get("workload_context"),
            "intervention": provenance.get("intervention"),
            "artifacts": source_artifacts,
            "observations": source_dataset_observations,
        }
    else:
        source_dataset = {
            "schema_version": LEARNING_SCHEMA_VERSION,
            "dataset_id": record["source_dataset_id"],
            "created_at": record["source_dataset_created_at"],
            "source_label": record["source_label"],
            "workload_fingerprint": record["workload_fingerprint"],
            "observations": source_observations,
        }
    _utc_timestamp(record.get("source_dataset_created_at"), "source dataset")
    expected_source_digest = hashlib.sha256(
        json.dumps(
            source_dataset, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    if not hmac.compare_digest(record["source_dataset_sha256"], expected_source_digest):
        raise LearningError(
            "source dataset digest does not match the persisted evidence snapshot"
        )
    if schema_version >= 3:
        quality_gate = record["evidence_provenance"].get("quality_gate")
        if (
            not isinstance(quality_gate, dict)
            or quality_gate.get("status") != "passed"
            or not isinstance(quality_gate.get("checks"), list)
            or not isinstance(quality_gate.get("limitations"), list)
        ):
            raise LearningError("learning candidate evidence-quality gate is invalid")
        try:
            verify_snapshots(
                store,
                record["evidence_provenance"],
                observations,
                record["workload_fingerprint"],
            )
        except ProvenanceError as exc:
            raise LearningError(
                f"learning evidence provenance failed verification: {exc}"
            ) from exc
    recomputed = _evaluate(observations)
    if record.get("evaluation") != recomputed:
        raise LearningError(
            "learning evaluation does not reproduce from stored observations"
        )
    expected_verification = (
        "reproduced_improvement"
        if recomputed["result"] == "observed_improvement"
        else "not_supported"
    )
    if record.get("verification_status") != expected_verification:
        raise LearningError(
            "learning verification status does not match reproduced evidence"
        )
    if schema_version == 1:
        events, legacy_orphan = _load_legacy_history(
            store,
            candidate_id,
            verification_status=record["verification_status"],
            event_count=record["event_count"],
            event_head_sha256=record["event_head_sha256"],
        )
        if legacy_orphan is None:
            audit_mirror_status = "complete"
        else:
            # Stage 4G wrote the sidecar before the candidate head pointer. If
            # the process stopped between those writes, this final event is an
            # uncommitted write (possibly truncated), not committed state.
            record["legacy_orphan_event"] = legacy_orphan
            audit_mirror_status = "legacy_uncommitted_event"
    else:
        events = _validate_events(
            record.get("events"),
            candidate_id,
            verification_status=record["verification_status"],
        )
        audit_mirror_status = _verify_event_mirror(store, candidate_id, events)
    state = (
        "proposed"
        if not events
        else ("accepted" if events[0]["event_type"] == "accepted" else "rejected")
    )
    if len(events) > 1:
        state = "revoked"
    record["state"] = state
    record["events"] = events
    record["audit_mirror_status"] = audit_mirror_status
    record["record_path"] = str(path)
    return record


def transition_candidate(
    candidate_id: str,
    event_type: str,
    *,
    note: str = "",
    store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Append a human analysis disposition; acceptance never deploys a policy.

    New v4 candidates explicitly retain unverified outcome-label status. Human
    acceptance approves only an analysis-only hypothesis based on reproduced
    descriptive metrics; it is not independent outcome verification, causal
    evidence, model training, prompt injection, or an authorization change.
    Revocation is the only rollback operation.
    """
    if not isinstance(event_type, str) or event_type not in {
        "accepted",
        "rejected",
        "revoked",
    }:
        raise LearningError("unsupported learning decision")
    if not isinstance(note, str) or len(note) > 300:
        raise LearningError("decision note must be text up to 300 characters")
    store = _store_path(store_root)
    if not isinstance(candidate_id, str) or not CANDIDATE_ID_PATTERN.fullmatch(
        candidate_id
    ):
        raise LearningError("invalid learning candidate ID")
    with _candidate_lock(store, candidate_id):
        current = load_candidate(candidate_id, store_root=store)
        if event_type == "accepted" and (
            current["state"] != "proposed"
            or current["verification_status"] != "reproduced_improvement"
        ):
            raise LearningError(
                "only a proposed candidate with a reproduced improvement in descriptive supplied-label metrics may be accepted"
            )
        if event_type == "rejected" and current["state"] != "proposed":
            raise LearningError("only a proposed candidate may be rejected")
        if event_type == "revoked" and current["state"] != "accepted":
            raise LearningError("only an accepted candidate may be revoked")
        events = current["events"]
        event: dict[str, Any] = {
            "schema_version": LEARNING_SCHEMA_VERSION,
            "candidate_id": candidate_id,
            "sequence": len(events) + 1,
            "event_type": event_type,
            "created_at": datetime.now(UTC).isoformat(),
            "note": note.strip(),
            "previous_event_sha256": events[-1]["event_sha256"]
            if events
            else ZERO_DIGEST,
        }
        event["event_sha256"] = _event_digest(event)
        candidate_path = store / "candidates" / f"{candidate_id}.json"
        updated = {
            key: value
            for key, value in current.items()
            if key
            not in {
                "state",
                "events",
                "record_path",
                "audit_mirror_status",
                "legacy_orphan_event",
                "event_count",
                "event_head_sha256",
            }
        }
        target_version = max(2, current["schema_version"])
        updated["schema_version"] = target_version
        updated["candidate_version"] = target_version
        updated["events"] = [*events, event]
        updated["integrity_sha256"] = _digest(updated, digest_field="integrity_sha256")
        if current.get("legacy_orphan_event") is not None:
            _discard_legacy_orphan_event(
                store, candidate_id, current["legacy_orphan_event"]
            )
        _atomic_json(candidate_path, updated)
        try:
            _sync_event_mirror(store, candidate_id, updated["events"])
        except OSError:
            # The candidate record is the atomic commit point. A missing mirror
            # is reported by load_candidate and can be repaired by the next
            # successful transition; it never rolls back a committed decision.
            pass
    return load_candidate(candidate_id, store_root=store)


def repair_candidate(
    candidate_id: str, *, store_root: str | Path | None = None
) -> dict[str, Any]:
    """Repair missing event mirrors and migrate a valid Stage 4G v1 record."""
    if not isinstance(candidate_id, str) or not CANDIDATE_ID_PATTERN.fullmatch(
        candidate_id
    ):
        raise LearningError("invalid learning candidate ID")
    store = _store_path(store_root)
    with _candidate_lock(store, candidate_id):
        current = load_candidate(candidate_id, store_root=store)
        if current["schema_version"] == 1:
            updated = {
                key: value
                for key, value in current.items()
                if key
                not in {
                    "state",
                    "events",
                    "record_path",
                    "audit_mirror_status",
                    "legacy_orphan_event",
                    "event_count",
                    "event_head_sha256",
                }
            }
            updated["schema_version"] = 2
            updated["candidate_version"] = 2
            updated["events"] = current["events"]
            updated["integrity_sha256"] = _digest(
                updated, digest_field="integrity_sha256"
            )
            if current.get("legacy_orphan_event") is not None:
                _discard_legacy_orphan_event(
                    store, candidate_id, current["legacy_orphan_event"]
                )
            _atomic_json(Path(current["record_path"]), updated)
        _sync_event_mirror(store, candidate_id, current["events"])
    return load_candidate(candidate_id, store_root=store)
