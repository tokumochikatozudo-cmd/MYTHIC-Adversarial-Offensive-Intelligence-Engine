"""Content-addressed evidence provenance for verified-learning datasets v2.

This module validates operator-supplied source artifacts and extraction records.
It proves byte identity and reproducibility of the recorded extraction text; it
does not authenticate the source operator or prove that source claims are true.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import uuid
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

PROVENANCE_DATASET_VERSION = 2
MAX_SOURCE_ARTIFACT_BYTES = 5 * 1024 * 1024
MAX_EXTRACTED_TEXT_BYTES = 512 * 1024
MAX_TOTAL_SNAPSHOT_BYTES = 25 * 1024 * 1024
MAX_ARTIFACTS = 200
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
ARTIFACT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
CONTEXT_FIELDS = frozenset(
    {
        "task_family",
        "target_class",
        "target_version",
        "environment_sha256",
        "toolchain_sha256",
        "configuration_sha256",
        "model_id",
        "model_version",
        "model_configuration_sha256",
        "evaluation_protocol_sha256",
        "success_criteria_sha256",
        "scope_sha256",
    }
)
ARTIFACT_FIELDS = frozenset(
    {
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
    }
)
OBSERVATION_EXTRA_FIELDS = frozenset(
    {"artifact_id", "evidence_locator", "workload_context_sha256"}
)
QUALITY_CHECKS = (
    "source_bytes_sha256_and_size_verified",
    "extracted_text_sha256_and_size_verified",
    "extraction_metadata_present",
    "observation_excerpt_found_in_extracted_text",
    "all_artifacts_referenced",
    "at_least_two_artifacts_per_cohort",
    "canonical_workload_context_matches_fingerprint",
)
QUALITY_LIMITATIONS = (
    "operator-supplied source identity and extraction metadata are not cryptographically authenticated",
    "matching declared workload context does not independently prove real-world equivalence",
    "content hashes establish byte identity, not truth or causal attribution",
)


class ProvenanceError(ValueError):
    """Raised when source artifact provenance is incomplete or inconsistent."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _timestamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str):
        raise ProvenanceError(f"{label} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ProvenanceError(f"{label} must be an ISO-8601 UTC timestamp") from exc
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise ProvenanceError(f"{label} must have an explicit UTC offset")
    return parsed


def _regular_file_bytes(root: Path, relative: Any, *, limit: int, label: str) -> bytes:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ProvenanceError(f"{label} path must be a non-empty relative POSIX path")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise ProvenanceError(f"{label} path escapes the evidence bundle")
    if ":" in pure.parts[0]:
        raise ProvenanceError(f"{label} path must not contain a drive or URI scheme")
    path = root.joinpath(*pure.parts)
    current = root
    for part in pure.parts:
        current = current / part
        try:
            if current.is_symlink() or (
                hasattr(current, "is_junction") and current.is_junction()
            ):
                raise ProvenanceError(f"{label} path contains a symlink or junction")
        except OSError as exc:
            raise ProvenanceError(f"{label} path cannot be inspected") from exc
    try:
        resolved_root = root.resolve(strict=True)
        resolved = path.resolve(strict=True)
        resolved.relative_to(resolved_root)
        with path.open("rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ProvenanceError(f"{label} must be a regular file")
            raw = handle.read(limit + 1)
    except (OSError, ValueError) as exc:
        raise ProvenanceError(f"{label} cannot be read safely") from exc
    if len(raw) > limit:
        raise ProvenanceError(f"{label} exceeds its {limit}-byte limit")
    return raw


def _snapshot_blob(store: Path, digest: str, raw: bytes) -> str:
    if not DIGEST_RE.fullmatch(digest) or not hmac.compare_digest(
        hashlib.sha256(raw).hexdigest(), digest
    ):
        raise ProvenanceError("source artifact digest does not match its bytes")
    directory = store / "artifacts" / "sha256"
    for component in (store, store / "artifacts", directory):
        if component.is_symlink() or (
            hasattr(component, "is_junction") and component.is_junction()
        ):
            raise ProvenanceError("content-addressed artifact directory is unsafe")
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink() or (
        hasattr(directory, "is_junction") and directory.is_junction()
    ):
        raise ProvenanceError("content-addressed artifact directory is unsafe")
    target = directory / f"{digest}.blob"
    if target.is_symlink() or (hasattr(target, "is_junction") and target.is_junction()):
        raise ProvenanceError("existing content-addressed artifact is unsafe")
    if target.exists():
        if target.is_symlink() or not target.is_file():
            raise ProvenanceError("existing content-addressed artifact is not regular")
        with target.open("rb") as handle:
            existing = handle.read(len(raw) + 1)
        if len(existing) != len(raw) or not hmac.compare_digest(
            hashlib.sha256(existing).hexdigest(), digest
        ):
            raise ProvenanceError("existing content-addressed artifact is corrupted")
        try:
            target.chmod(0o444)
        except OSError:
            pass
        return f"sha256:{digest}"
    temporary = directory / f".{digest}.{uuid.uuid4().hex}.tmp"
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if target.exists():
            with target.open("rb") as handle:
                existing = handle.read(len(raw) + 1)
            if len(existing) != len(raw) or not hmac.compare_digest(
                hashlib.sha256(existing).hexdigest(), digest
            ):
                raise ProvenanceError("concurrent artifact snapshot conflicts")
        else:
            os.replace(temporary, target)
            if os.name != "nt":
                try:
                    directory_fd = os.open(directory, os.O_RDONLY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                except OSError:
                    pass
        try:
            target.chmod(0o444)
        except OSError:
            pass
    finally:
        temporary.unlink(missing_ok=True)
    return f"sha256:{digest}"


def _validate_context(context: Any, fingerprint: Any) -> dict[str, str]:
    if not isinstance(context, dict) or set(context) != CONTEXT_FIELDS:
        raise ProvenanceError("workload_context fields do not match the v2 contract")
    normalized: dict[str, str] = {}
    for field in sorted(CONTEXT_FIELDS):
        value = context[field]
        if not isinstance(value, str) or not value.strip() or len(value) > 240:
            raise ProvenanceError(f"workload_context.{field} is invalid")
        if field.endswith("_sha256") and not DIGEST_RE.fullmatch(value):
            raise ProvenanceError(f"workload_context.{field} must be a SHA-256 digest")
        normalized[field] = value
    derived = hashlib.sha256(_canonical(normalized)).hexdigest()
    if not isinstance(fingerprint, str) or not hmac.compare_digest(
        fingerprint, derived
    ):
        raise ProvenanceError(
            "workload_fingerprint does not match the canonical workload_context"
        )
    return normalized


def audit_source_artifacts(
    artifacts: Any, *, source_root: Path, store: Path
) -> list[dict[str, Any]]:
    """Verify and content-address source artifacts without asserting cohort outcomes.

    This is useful for an evidence preflight. It intentionally does not create a
    learning candidate or claim that the artifacts form a comparable experiment.
    """
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= MAX_ARTIFACTS:
        raise ProvenanceError("artifact preflight requires 1-200 source artifacts")
    if source_root.is_symlink() or (
        hasattr(source_root, "is_junction") and source_root.is_junction()
    ):
        raise ProvenanceError(
            "artifact preflight source root must not be a symlink or junction"
        )
    root = source_root.resolve(strict=True)
    seen: set[str] = set()
    total_bytes = 0
    audited: list[dict[str, Any]] = []
    for artifact in artifacts:
        if not isinstance(artifact, dict) or set(artifact) != ARTIFACT_FIELDS:
            raise ProvenanceError("source artifact fields do not match the v2 contract")
        artifact_id = artifact.get("artifact_id")
        if (
            not isinstance(artifact_id, str)
            or not ARTIFACT_ID_RE.fullmatch(artifact_id)
            or artifact_id in seen
        ):
            raise ProvenanceError("source artifact ID is invalid or duplicated")
        seen.add(artifact_id)
        for field in (
            "media_type",
            "source_system",
            "source_record_id",
            "extractor",
            "extractor_version",
        ):
            value = artifact.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > 160:
                raise ProvenanceError(f"source artifact {field} is invalid")
        captured_at = _timestamp(artifact.get("captured_at"), "artifact captured_at")
        extracted_at = _timestamp(artifact.get("extracted_at"), "artifact extracted_at")
        if extracted_at < captured_at:
            raise ProvenanceError(
                "artifact extraction timestamp precedes capture timestamp"
            )
        source_size = artifact.get("size_bytes")
        extracted_size = artifact.get("extracted_text_size_bytes")
        if (
            type(source_size) is not int
            or not 1 <= source_size <= MAX_SOURCE_ARTIFACT_BYTES
        ):
            raise ProvenanceError(
                "source artifact size_bytes is outside the supported range"
            )
        if (
            type(extracted_size) is not int
            or not 1 <= extracted_size <= MAX_EXTRACTED_TEXT_BYTES
        ):
            raise ProvenanceError("extracted text size is outside the supported range")
        for field in ("sha256", "extracted_text_sha256", "extraction_config_sha256"):
            if not isinstance(artifact.get(field), str) or not DIGEST_RE.fullmatch(
                artifact[field]
            ):
                raise ProvenanceError(
                    f"source artifact {field} must be a SHA-256 digest"
                )
        source_raw = _regular_file_bytes(
            root,
            artifact.get("source_path"),
            limit=MAX_SOURCE_ARTIFACT_BYTES,
            label="source artifact",
        )
        text_raw = _regular_file_bytes(
            root,
            artifact.get("extracted_text_path"),
            limit=MAX_EXTRACTED_TEXT_BYTES,
            label="extracted text",
        )
        if len(source_raw) != source_size or not hmac.compare_digest(
            hashlib.sha256(source_raw).hexdigest(), artifact["sha256"]
        ):
            raise ProvenanceError("source artifact size or SHA-256 digest mismatch")
        if len(text_raw) != extracted_size or not hmac.compare_digest(
            hashlib.sha256(text_raw).hexdigest(), artifact["extracted_text_sha256"]
        ):
            raise ProvenanceError("extracted text size or SHA-256 digest mismatch")
        try:
            text_raw.decode("utf-8")
        except UnicodeError as exc:
            raise ProvenanceError("extracted evidence text must be UTF-8") from exc
        total_bytes += len(source_raw) + len(text_raw)
        if total_bytes > MAX_TOTAL_SNAPSHOT_BYTES:
            raise ProvenanceError("total evidence snapshot exceeds the 25 MiB limit")
        audited.append(
            {
                **artifact,
                "source_content_ref": _snapshot_blob(
                    store, artifact["sha256"], source_raw
                ),
                "extracted_text_content_ref": _snapshot_blob(
                    store, artifact["extracted_text_sha256"], text_raw
                ),
            }
        )
    return audited


def validate_and_snapshot(
    dataset: dict[str, Any],
    *,
    dataset_path: Path,
    store: Path,
    observations: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate a v2 evidence manifest and persist its source bytes by SHA-256."""
    required = {
        "schema_version",
        "dataset_id",
        "created_at",
        "source_label",
        "workload_fingerprint",
        "workload_context",
        "intervention",
        "artifacts",
        "observations",
    }
    if set(dataset) != required or type(dataset.get("schema_version")) is not int:
        raise ProvenanceError("evidence dataset v2 fields do not match the schema")
    if dataset["schema_version"] != PROVENANCE_DATASET_VERSION:
        raise ProvenanceError("evidence dataset provenance version is unsupported")
    context = _validate_context(
        dataset.get("workload_context"), dataset.get("workload_fingerprint")
    )
    intervention = dataset.get("intervention")
    if (
        not isinstance(intervention, str)
        or not intervention.strip()
        or len(intervention) > 500
    ):
        raise ProvenanceError("intervention description must be 1-500 characters")
    artifacts = dataset.get("artifacts")
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= MAX_ARTIFACTS:
        raise ProvenanceError("evidence dataset must reference 1-200 source artifacts")
    root = dataset_path.parent.resolve(strict=True)
    normalized_artifacts: list[dict[str, Any]] = []
    extracted_texts: dict[str, str] = {}
    seen_ids: set[str] = set()
    total_bytes = 0
    for artifact in artifacts:
        if not isinstance(artifact, dict) or set(artifact) != ARTIFACT_FIELDS:
            raise ProvenanceError("source artifact fields do not match the v2 contract")
        artifact_id = artifact.get("artifact_id")
        if (
            not isinstance(artifact_id, str)
            or not ARTIFACT_ID_RE.fullmatch(artifact_id)
            or artifact_id in seen_ids
        ):
            raise ProvenanceError("source artifact ID is invalid or duplicated")
        seen_ids.add(artifact_id)
        for field in (
            "media_type",
            "source_system",
            "source_record_id",
            "extractor",
            "extractor_version",
        ):
            value = artifact.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > 160:
                raise ProvenanceError(f"source artifact {field} is invalid")
        captured_at = _timestamp(artifact.get("captured_at"), "artifact captured_at")
        extracted_at = _timestamp(artifact.get("extracted_at"), "artifact extracted_at")
        if extracted_at < captured_at:
            raise ProvenanceError(
                "artifact extraction timestamp precedes capture timestamp"
            )
        source_size = artifact.get("size_bytes")
        extracted_size = artifact.get("extracted_text_size_bytes")
        if (
            type(source_size) is not int
            or not 1 <= source_size <= MAX_SOURCE_ARTIFACT_BYTES
        ):
            raise ProvenanceError(
                "source artifact size_bytes is outside the supported range"
            )
        if (
            type(extracted_size) is not int
            or not 1 <= extracted_size <= MAX_EXTRACTED_TEXT_BYTES
        ):
            raise ProvenanceError("extracted text size is outside the supported range")
        for field in ("sha256", "extracted_text_sha256", "extraction_config_sha256"):
            if not isinstance(artifact.get(field), str) or not DIGEST_RE.fullmatch(
                artifact[field]
            ):
                raise ProvenanceError(
                    f"source artifact {field} must be a SHA-256 digest"
                )
        source_raw = _regular_file_bytes(
            root,
            artifact.get("source_path"),
            limit=MAX_SOURCE_ARTIFACT_BYTES,
            label="source artifact",
        )
        text_raw = _regular_file_bytes(
            root,
            artifact.get("extracted_text_path"),
            limit=MAX_EXTRACTED_TEXT_BYTES,
            label="extracted text",
        )
        if len(source_raw) != source_size or not hmac.compare_digest(
            hashlib.sha256(source_raw).hexdigest(), artifact["sha256"]
        ):
            raise ProvenanceError("source artifact size or SHA-256 digest mismatch")
        if len(text_raw) != extracted_size or not hmac.compare_digest(
            hashlib.sha256(text_raw).hexdigest(), artifact["extracted_text_sha256"]
        ):
            raise ProvenanceError("extracted text size or SHA-256 digest mismatch")
        try:
            extracted_text = text_raw.decode("utf-8")
        except UnicodeError as exc:
            raise ProvenanceError("extracted evidence text must be UTF-8") from exc
        total_bytes += len(source_raw) + len(text_raw)
        if total_bytes > MAX_TOTAL_SNAPSHOT_BYTES:
            raise ProvenanceError("total evidence snapshot exceeds the 25 MiB limit")
        source_ref = _snapshot_blob(store, artifact["sha256"], source_raw)
        text_ref = _snapshot_blob(store, artifact["extracted_text_sha256"], text_raw)
        normalized_artifacts.append(
            {
                **artifact,
                "source_content_ref": source_ref,
                "extracted_text_content_ref": text_ref,
            }
        )
        extracted_texts[artifact_id] = extracted_text
    used_artifacts: set[str] = set()
    for item in observations:
        artifact_id = item.get("artifact_id")
        locator = item.get("evidence_locator")
        if not isinstance(artifact_id, str) or artifact_id not in extracted_texts:
            raise ProvenanceError("observation references an unknown source artifact")
        if not isinstance(locator, str) or not locator.strip() or len(locator) > 240:
            raise ProvenanceError("observation evidence_locator is invalid")
        if item.get("workload_context_sha256") != dataset["workload_fingerprint"]:
            raise ProvenanceError(
                "observation workload context does not match the shared workload fingerprint"
            )
        if item["evidence_excerpt"] not in extracted_texts[artifact_id]:
            raise ProvenanceError(
                "observation excerpt is not present in its extracted source text"
            )
        used_artifacts.add(artifact_id)
    if used_artifacts != seen_ids:
        raise ProvenanceError(
            "every source artifact must support at least one observation"
        )
    for cohort in ("baseline", "candidate"):
        cohort_artifacts = {
            item["artifact_id"] for item in observations if item["cohort"] == cohort
        }
        if len(cohort_artifacts) < 2:
            raise ProvenanceError(
                f"{cohort} cohort must cite at least two distinct source artifacts"
            )
    return {
        "schema_version": PROVENANCE_DATASET_VERSION,
        "workload_context": context,
        "intervention": intervention.strip(),
        "artifacts": normalized_artifacts,
        "quality_gate": {
            "status": "passed",
            "checks": list(QUALITY_CHECKS),
            "limitations": list(QUALITY_LIMITATIONS),
        },
    }


def verify_snapshots(
    store: Path,
    provenance: dict[str, Any],
    observations: list[dict[str, Any]],
    workload_fingerprint: str,
) -> None:
    """Re-hash stored source and extraction bytes and re-check every excerpt."""
    if (
        not isinstance(provenance, dict)
        or set(provenance)
        != {
            "schema_version",
            "workload_context",
            "intervention",
            "artifacts",
            "quality_gate",
        }
        or type(provenance.get("schema_version")) is not int
        or provenance["schema_version"] != 2
    ):
        raise ProvenanceError("candidate evidence provenance schema is invalid")
    context = provenance.get("workload_context")
    if not isinstance(context, dict) or set(context) != CONTEXT_FIELDS:
        raise ProvenanceError("candidate workload context is malformed")
    normalized_context: dict[str, str] = {}
    for field in sorted(CONTEXT_FIELDS):
        value = context.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > 240:
            raise ProvenanceError(f"candidate workload context {field} is invalid")
        if field.endswith("_sha256") and not DIGEST_RE.fullmatch(value):
            raise ProvenanceError(
                f"candidate workload context {field} digest is invalid"
            )
        normalized_context[field] = value
    fingerprint = hashlib.sha256(_canonical(normalized_context)).hexdigest()
    if not isinstance(workload_fingerprint, str) or not hmac.compare_digest(
        fingerprint, workload_fingerprint
    ):
        raise ProvenanceError(
            "candidate workload context does not match its fingerprint"
        )
    if (
        not observations
        or not isinstance(provenance.get("intervention"), str)
        or not provenance["intervention"].strip()
        or len(provenance["intervention"]) > 500
    ):
        raise ProvenanceError("candidate intervention or observation set is invalid")
    quality_gate = provenance.get("quality_gate")
    if (
        not isinstance(quality_gate, dict)
        or set(quality_gate) != {"status", "checks", "limitations"}
        or quality_gate.get("status") != "passed"
        or not isinstance(quality_gate.get("checks"), list)
        or any(not isinstance(item, str) for item in quality_gate["checks"])
        or quality_gate["checks"] != list(QUALITY_CHECKS)
        or not isinstance(quality_gate.get("limitations"), list)
        or quality_gate["limitations"] != list(QUALITY_LIMITATIONS)
        or any(
            not isinstance(item, str) or not item.strip()
            for item in quality_gate["limitations"]
        )
    ):
        raise ProvenanceError("candidate evidence-quality gate record is malformed")
    artifacts = provenance.get("artifacts")
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= MAX_ARTIFACTS:
        raise ProvenanceError(
            "candidate evidence provenance has an invalid source artifact count"
        )
    texts: dict[str, str] = {}
    total = 0
    seen_ids: set[str] = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise ProvenanceError("candidate source artifact metadata is malformed")
        artifact_id = artifact.get("artifact_id")
        if (
            not isinstance(artifact_id, str)
            or not ARTIFACT_ID_RE.fullmatch(artifact_id)
            or artifact_id in seen_ids
            or set(artifact)
            != ARTIFACT_FIELDS | {"source_content_ref", "extracted_text_content_ref"}
        ):
            raise ProvenanceError(
                "candidate source artifact metadata is malformed or duplicated"
            )
        seen_ids.add(artifact_id)
        for field in (
            "source_path",
            "extracted_text_path",
            "media_type",
            "source_system",
            "source_record_id",
            "extractor",
            "extractor_version",
        ):
            value = artifact.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > 240:
                raise ProvenanceError(f"candidate source artifact {field} is invalid")
        for field in ("source_path", "extracted_text_path"):
            relative = PurePosixPath(artifact[field])
            if (
                "\\" in artifact[field]
                or relative.is_absolute()
                or any(part in {"", ".", ".."} for part in relative.parts)
                or ":" in relative.parts[0]
            ):
                raise ProvenanceError(
                    "candidate source artifact path is not a safe relative path"
                )
        captured_at = _timestamp(
            artifact.get("captured_at"), "candidate artifact captured_at"
        )
        extracted_at = _timestamp(
            artifact.get("extracted_at"), "candidate artifact extracted_at"
        )
        if extracted_at < captured_at:
            raise ProvenanceError("candidate extraction timestamp precedes capture")
        for field in ("sha256", "extracted_text_sha256", "extraction_config_sha256"):
            if not isinstance(artifact.get(field), str) or not DIGEST_RE.fullmatch(
                artifact[field]
            ):
                raise ProvenanceError(f"candidate source artifact {field} is invalid")
        if (
            type(artifact.get("size_bytes")) is not int
            or not 1 <= artifact["size_bytes"] <= MAX_SOURCE_ARTIFACT_BYTES
            or type(artifact.get("extracted_text_size_bytes")) is not int
            or not 1
            <= artifact["extracted_text_size_bytes"]
            <= MAX_EXTRACTED_TEXT_BYTES
        ):
            raise ProvenanceError("candidate source artifact size metadata is invalid")
        for ref_field, digest_field, size_field, limit in (
            ("source_content_ref", "sha256", "size_bytes", MAX_SOURCE_ARTIFACT_BYTES),
            (
                "extracted_text_content_ref",
                "extracted_text_sha256",
                "extracted_text_size_bytes",
                MAX_EXTRACTED_TEXT_BYTES,
            ),
        ):
            reference = artifact.get(ref_field)
            digest = artifact.get(digest_field)
            if (
                not isinstance(reference, str)
                or reference != f"sha256:{digest}"
                or not isinstance(digest, str)
                or not DIGEST_RE.fullmatch(digest)
            ):
                raise ProvenanceError(
                    "candidate content-addressed reference is malformed"
                )
            path = store / "artifacts" / "sha256" / f"{digest}.blob"
            if any(
                component.is_symlink()
                or (hasattr(component, "is_junction") and component.is_junction())
                for component in (
                    store,
                    store / "artifacts",
                    store / "artifacts" / "sha256",
                )
            ):
                raise ProvenanceError(
                    "candidate artifact store contains a symlink or junction"
                )
            if (
                path.is_symlink()
                or (hasattr(path, "is_junction") and path.is_junction())
                or not path.is_file()
            ):
                raise ProvenanceError(
                    "candidate content-addressed evidence artifact is missing or unsafe"
                )
            with path.open("rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise ProvenanceError(
                        "candidate evidence artifact is not a regular file"
                    )
                raw = handle.read(limit + 1)
            size = artifact.get(size_field)
            if (
                len(raw) > limit
                or type(size) is not int
                or len(raw) != size
                or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), digest)
            ):
                raise ProvenanceError(
                    "candidate evidence artifact failed size or digest verification"
                )
            total += len(raw)
            if ref_field == "extracted_text_content_ref":
                try:
                    texts[artifact_id] = raw.decode("utf-8")
                except UnicodeError as exc:
                    raise ProvenanceError(
                        "stored extracted evidence text is not UTF-8"
                    ) from exc
    if total > MAX_TOTAL_SNAPSHOT_BYTES:
        raise ProvenanceError(
            "candidate evidence snapshot exceeds the total size limit"
        )
    for item in observations:
        artifact_id = item.get("artifact_id")
        if (
            artifact_id not in texts
            or item.get("evidence_excerpt") not in texts[artifact_id]
        ):
            raise ProvenanceError(
                "candidate evidence excerpt no longer matches its source snapshot"
            )
        if item.get("workload_context_sha256") != workload_fingerprint:
            raise ProvenanceError(
                "candidate observation workload context does not match its fingerprint"
            )
    if {item.get("artifact_id") for item in observations} != seen_ids:
        raise ProvenanceError(
            "candidate observations do not reference the complete artifact set"
        )
    for cohort in ("baseline", "candidate"):
        cohort_artifacts = {
            item.get("artifact_id")
            for item in observations
            if item.get("cohort") == cohort
        }
        if len(cohort_artifacts) < 2:
            raise ProvenanceError(
                f"candidate {cohort} cohort has insufficient independent artifacts"
            )
