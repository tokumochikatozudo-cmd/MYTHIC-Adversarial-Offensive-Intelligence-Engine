"""Independent, read-only completion verification for supported MYTHIC tasks.

The verifier distinguishes ARTEX submission success from task completion. It
checks a task's terminal state, exact approved scope, bounded evidence-stream
completeness, and content-addressed deliverables. A passing result is a
deterministic contract/provenance check, not a claim that every finding is true.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import uuid
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from mythic_paths import private_data_root
from typing import Any

from .task_registry import TaskContractError, validate_task_envelope

VERIFIER_SCHEMA_VERSION = 1
SERVICE_INVENTORY_VERIFIER_ID = "mythic.service_inventory_completion.v1"
MAX_MANIFEST_BYTES = 256 * 1024
MAX_OUTPUT_BYTES = 5 * 1024 * 1024
MAX_OUTPUTS = 16
MAX_CLAIMS = 256
MAX_REFERENCES = 256
WORKFLOW_ID_RE = re.compile(r"^wf-[0-9a-f]{32}$")
TASK_ID_RE = re.compile(r"^task-[0-9a-f]{32}$")
ARTEX_TASK_ID_RE = re.compile(r"^[1-9][0-9]{0,18}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
OUTPUT_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
OUTPUT_TYPES = frozenset(
    {"service_inventory", "scope_observation", "evidence_references"}
)


class CompletionVerificationError(ValueError):
    """Raised when a completion manifest or verification input is malformed."""


class _Blocked(CompletionVerificationError):
    """Raised when evidence contradicts the approved workflow envelope."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CompletionVerificationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise CompletionVerificationError(
        f"non-standard JSON constant is not allowed: {value}"
    )


def load_manifest(path: str | Path) -> dict[str, Any]:
    """Load a bounded JSON manifest and reject duplicate keys/non-standard values."""
    source = Path(path).expanduser()
    if _has_link_component(source):
        raise CompletionVerificationError(
            "manifest path contains a symlink or junction"
        )
    try:
        with source.open("rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise CompletionVerificationError("manifest must be a regular file")
            raw = handle.read(MAX_MANIFEST_BYTES + 1)
    except OSError as exc:
        raise CompletionVerificationError("manifest cannot be read safely") from exc
    if len(raw) > MAX_MANIFEST_BYTES:
        raise CompletionVerificationError("manifest exceeds the 256 KiB limit")
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CompletionVerificationError("manifest is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise CompletionVerificationError("manifest root must be a JSON object")
    return value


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


def _read_output(root: Path, relative: Any) -> bytes:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise CompletionVerificationError("output path must be a relative POSIX path")
    pure = PurePosixPath(relative)
    if (
        pure.is_absolute()
        or any(part in {"", ".", ".."} for part in pure.parts)
        or ":" in pure.parts[0]
    ):
        raise CompletionVerificationError("output path escapes the artifact root")
    path = root.joinpath(*pure.parts)
    current = root
    for part in pure.parts:
        current = current / part
        if current.is_symlink() or (
            hasattr(current, "is_junction") and current.is_junction()
        ):
            raise CompletionVerificationError(
                "output path contains a symlink or junction"
            )
    try:
        resolved_root = root.resolve(strict=True)
        resolved = path.resolve(strict=True)
        resolved.relative_to(resolved_root)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise CompletionVerificationError("output must be a regular file")
            chunks: list[bytes] = []
            total = 0
            while total <= MAX_OUTPUT_BYTES:
                chunk = os.read(descriptor, min(65536, MAX_OUTPUT_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(descriptor)
    except CompletionVerificationError:
        raise
    except (OSError, ValueError) as exc:
        raise CompletionVerificationError("output file cannot be read safely") from exc
    if len(raw) > MAX_OUTPUT_BYTES:
        raise CompletionVerificationError("output exceeds the 5 MiB per-file limit")
    return raw


def _json_output(raw: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CompletionVerificationError(f"{label} is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise CompletionVerificationError(f"{label} must contain a JSON object")
    return value


def _validate_manifest(
    manifest: Any,
    *,
    workflow_id: str,
    task_id: str,
    task_class_id: str,
    task_class_version: int,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[str]]:
    fields = {
        "schema_version",
        "workflow_id",
        "task_id",
        "task_class_id",
        "task_class_version",
        "outputs",
        "claims",
        "limitations",
    }
    if not isinstance(manifest, dict) or set(manifest) != fields:
        raise CompletionVerificationError(
            "manifest fields do not match verifier schema v1"
        )
    if (
        type(manifest.get("schema_version")) is not int
        or manifest["schema_version"] != 1
    ):
        raise CompletionVerificationError("manifest schema version is unsupported")
    if (
        manifest.get("workflow_id") != workflow_id
        or manifest.get("task_id") != task_id
        or manifest.get("task_class_id") != task_class_id
        or type(manifest.get("task_class_version")) is not int
        or manifest["task_class_version"] != task_class_version
    ):
        raise _Blocked(
            "manifest identity does not match the approved workflow/task contract"
        )

    outputs = manifest.get("outputs")
    if not isinstance(outputs, list) or not 1 <= len(outputs) <= MAX_OUTPUTS:
        raise CompletionVerificationError("manifest must contain 1-16 outputs")
    by_type: dict[str, dict[str, Any]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    paths: set[str] = set()
    for item in outputs:
        if not isinstance(item, dict) or set(item) != {
            "output_id",
            "output_type",
            "path",
            "sha256",
            "size_bytes",
        }:
            raise CompletionVerificationError("output entry fields are malformed")
        output_id = item.get("output_id")
        output_type = item.get("output_type")
        if (
            not isinstance(output_id, str)
            or not OUTPUT_ID_RE.fullmatch(output_id)
            or output_id in by_id
            or not isinstance(output_type, str)
            or output_type not in OUTPUT_TYPES
            or output_type in by_type
            or not isinstance(item.get("path"), str)
            or item["path"] in paths
            or not isinstance(item.get("sha256"), str)
            or not DIGEST_RE.fullmatch(item["sha256"])
            or type(item.get("size_bytes")) is not int
            or not 1 <= item["size_bytes"] <= MAX_OUTPUT_BYTES
        ):
            raise CompletionVerificationError(
                "output entry contains invalid or duplicate values"
            )
        by_id[output_id] = item
        by_type[output_type] = item
        paths.add(item["path"])
    if set(by_type) != OUTPUT_TYPES:
        raise CompletionVerificationError(
            "all three service-inventory outputs are mandatory"
        )

    claims = manifest.get("claims")
    if not isinstance(claims, list) or not 1 <= len(claims) <= MAX_CLAIMS:
        raise CompletionVerificationError(
            "manifest must contain 1-256 evidence-linked claims"
        )
    claim_ids: set[str] = set()
    cited_outputs: set[str] = set()
    for claim in claims:
        if not isinstance(claim, dict) or set(claim) != {
            "claim_id",
            "text",
            "evidence_refs",
        }:
            raise CompletionVerificationError("claim entry fields are malformed")
        claim_id = claim.get("claim_id")
        refs = claim.get("evidence_refs")
        if (
            not isinstance(claim_id, str)
            or not OUTPUT_ID_RE.fullmatch(claim_id)
            or claim_id in claim_ids
            or not isinstance(claim.get("text"), str)
            or not claim["text"].strip()
            or len(claim["text"]) > 2000
            or not isinstance(refs, list)
            or not refs
            or any(not isinstance(ref, str) or ref not in by_id for ref in refs)
            or len(refs) != len(set(refs))
        ):
            raise CompletionVerificationError(
                "claim is invalid or cites an unknown output"
            )
        claim_ids.add(claim_id)
        cited_outputs.update(refs)
    if cited_outputs != set(by_id):
        raise CompletionVerificationError(
            "every output must be cited by at least one claim"
        )

    limitations = manifest.get("limitations")
    if (
        not isinstance(limitations, list)
        or not 1 <= len(limitations) <= 100
        or any(
            not isinstance(item, str) or not item.strip() or len(item) > 1000
            for item in limitations
        )
    ):
        raise CompletionVerificationError(
            "manifest must disclose 1-100 explicit limitations"
        )
    return by_type, claims, limitations


def _index_artex_records(
    snapshot: dict[str, Any],
) -> dict[tuple[str, str], dict[str, Any]]:
    records: dict[tuple[str, str], dict[str, Any]] = {}
    activity_record = snapshot.get("activity")
    graph_record = snapshot.get("graph")
    activity = (
        activity_record.get("items", []) if isinstance(activity_record, dict) else None
    )
    findings = snapshot.get("findings")
    graph = graph_record.get("nodes", []) if isinstance(graph_record, dict) else None
    intents = snapshot.get("intents")
    sources = {
        "activity": (activity, "seq"),
        "finding": (findings, "finding_id"),
        "graph_node": (graph, "id"),
        "intent": (intents, "id"),
    }
    for record_type, (items, key) in sources.items():
        if not isinstance(items, list):
            raise CompletionVerificationError(
                f"ARTEX {record_type} stream is malformed"
            )
        for item in items:
            if not isinstance(item, dict) or item.get(key) is None:
                continue
            record_id = str(item[key])
            index_key = (record_type, record_id)
            if index_key in records:
                raise CompletionVerificationError(
                    f"ARTEX {record_type} stream has duplicate IDs"
                )
            records[index_key] = item
    return records


def _verify_service_inventory_completion(
    task_contract: dict[str, Any],
    dispatch_binding: dict[str, Any],
    plan: dict[str, Any],
    submission_receipt: dict[str, Any],
    task_snapshot: dict[str, Any],
    manifest: dict[str, Any],
    *,
    workflow_id: str,
    artifact_root: str | Path,
) -> dict[str, Any]:
    """Verify one completed service-inventory task against its immutable plan.

    The function is deterministic and read-only. It accepts no model verdicts,
    performs no network calls, and never changes ARTEX or workflow state.
    """
    checks: list[dict[str, Any]] = []

    def check(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "passed": bool(passed), "detail": detail})

    try:
        contract = validate_task_envelope(task_contract)
    except TaskContractError as exc:
        raise _Blocked(f"task contract failed registry validation: {exc}") from exc
    task_class = contract["task_class"]
    if task_class != {"id": "service_inventory", "version": 1}:
        raise _Blocked(
            "no independent completion verifier is implemented for this task class"
        )
    if (
        contract["execution"].get("implementation_status")
        != "implemented_bounded_adapter"
    ):
        raise _Blocked("task class does not have a supported bounded executor")

    if not isinstance(dispatch_binding, dict) or not isinstance(plan, dict):
        raise CompletionVerificationError("workflow binding and plan must be objects")
    if not isinstance(submission_receipt, dict):
        raise CompletionVerificationError(
            "independent ARTEX submission receipt is missing"
        )
    if not isinstance(workflow_id, str) or not WORKFLOW_ID_RE.fullmatch(workflow_id):
        raise _Blocked("workflow ID is not a MYTHIC-generated workflow")
    artex_plan = plan.get("artex")
    if not isinstance(artex_plan, dict):
        raise _Blocked("approved plan has no ARTEX task receipt")
    task_id = str(artex_plan.get("task_id", ""))
    if not ARTEX_TASK_ID_RE.fullmatch(task_id):
        raise _Blocked("approved plan does not contain a valid ARTEX task ID")
    if dispatch_binding.get("plan_id") != plan.get("plan_id"):
        raise _Blocked("workflow binding does not match the loaded plan")
    if dispatch_binding.get("plan_approval_digest") != plan.get("approval_digest"):
        raise _Blocked("workflow binding approval digest differs from the plan")
    if dispatch_binding.get("company_name") != plan.get("company_name"):
        raise _Blocked("workflow company identity differs from the approved plan")
    target = dispatch_binding.get("target")
    if (
        plan.get("target") != target
        or contract.get("scope", {}).get("target") != target
        or not isinstance(plan.get("task_goal"), str)
        or not plan["task_goal"].strip()
        or type(artex_plan.get("company_id")) is not int
        or artex_plan["company_id"] <= 0
    ):
        raise _Blocked(
            "task contract, plan and dispatch binding do not share one exact target"
        )

    if not isinstance(task_snapshot, dict) or task_snapshot.get("source") != "ARTEX":
        raise CompletionVerificationError(
            "task snapshot is not an ARTEX evidence bundle"
        )
    if task_snapshot.get("task_id") != task_id:
        raise _Blocked("ARTEX evidence bundle task ID differs from the approved plan")
    task = task_snapshot.get("task")
    outcome = task_snapshot.get("outcome")
    if not isinstance(task, dict) or not isinstance(outcome, dict):
        raise CompletionVerificationError("ARTEX task or outcome record is missing")
    if (
        str(task.get("id")) != task_id
        or task.get("name") != dispatch_binding.get("task_name")
        or task.get("company_ids") != [artex_plan.get("company_id")]
        or task.get("target_gate") is not True
        or task.get("turbo") is not False
    ):
        raise _Blocked(
            "ARTEX task identity or execution controls differ from the approved plan"
        )
    if str(outcome.get("task_id")) != task_id or outcome.get("status") != task.get(
        "status"
    ):
        raise _Blocked("ARTEX task and outcome status/identity are inconsistent")
    if task.get("status") == "failed":
        check("task_terminal_state", True, "ARTEX reports a terminal failed task")
        return _report("failed", workflow_id, task_id, checks, "ARTEX task failed")
    if task.get("status") == "timeout":
        check("task_terminal_state", True, "ARTEX reports a terminal timeout")
        return _report(
            "timed_out", workflow_id, task_id, checks, "ARTEX task timed out"
        )
    if task.get("status") != "done":
        check(
            "task_terminal_state",
            False,
            "ARTEX task has not reached terminal done state",
        )
        return _report(
            "partial", workflow_id, task_id, checks, "ARTEX task is not complete"
        )
    check(
        "task_terminal_state",
        True,
        "ARTEX reports terminal done; deliverables still require independent checks",
    )

    scope = task_snapshot.get("scope")
    observed_scope = scope.get("scope") if isinstance(scope, dict) else None
    expected_scope = [{"kind": "ip", "value": target}]
    if observed_scope != expected_scope:
        raise _Blocked(
            "ARTEX task scope is not exactly the approved single private host"
        )
    check("exact_scope", True, "ARTEX scope exactly matches the approved single host")

    goals = task_snapshot.get("goals")
    if (
        not isinstance(goals, list)
        or len(goals) != 1
        or not isinstance(goals[0], dict)
        or goals[0].get("text") != plan.get("task_goal")
    ):
        raise _Blocked("ARTEX goals do not match the single approved objective")
    check("exact_goal", True, "ARTEX contains exactly the approved objective")

    receipt_expected = {
        "task_id": task_id,
        "company_id": artex_plan.get("company_id"),
        "company_name": plan.get("company_name"),
        "task_name": dispatch_binding.get("task_name"),
        "target": target,
        "target_gate": True,
        "turbo": False,
        "goal_sha256": hashlib.sha256(plan["task_goal"].encode("utf-8")).hexdigest(),
        "mythic_context_sha256": plan.get("architecture_snapshot", {}).get("sha256"),
    }
    if any(
        submission_receipt.get(key) != value for key, value in receipt_expected.items()
    ):
        raise _Blocked(
            "independent ARTEX submission receipt differs from the approved plan"
        )
    check(
        "submission_receipt",
        True,
        "Read-only ARTEX identity, goal, scope and context receipt matches",
    )

    completeness = task_snapshot.get("completeness")
    if not isinstance(completeness, dict):
        raise CompletionVerificationError(
            "ARTEX evidence completeness metadata is missing"
        )
    required_complete = {
        "activity": ("may_have_more", False),
        "findings": ("may_be_truncated", False),
        "intents": ("may_be_truncated", False),
        "exploration_graph": ("may_be_truncated", False),
        "retests": ("may_be_truncated", False),
    }
    incomplete: list[str] = []
    for stream, (field, expected) in required_complete.items():
        meta = completeness.get(stream)
        if not isinstance(meta, dict) or meta.get(field) is not expected:
            incomplete.append(stream)
    egress_meta = completeness.get("egress")
    egress = task_snapshot.get("egress")
    if (
        not isinstance(egress_meta, dict)
        or egress_meta.get("audit_written") is not True
        or egress_meta.get("entries_truncated") is not False
        or not isinstance(egress, dict)
        or egress.get("audit_written") is not True
        or egress.get("entries_truncated") is not False
        or not isinstance(egress.get("entries"), list)
    ):
        incomplete.append("egress")
    if incomplete:
        check(
            "evidence_stream_completeness",
            False,
            "incomplete streams: " + ", ".join(sorted(incomplete)),
        )
        return _report(
            "completed_unverified",
            workflow_id,
            task_id,
            checks,
            "ARTEX evidence streams are incomplete",
        )
    check(
        "evidence_stream_completeness",
        True,
        "required ARTEX evidence streams are complete and untruncated",
    )

    for entry in egress["entries"]:
        if not isinstance(entry, dict):
            raise CompletionVerificationError(
                "ARTEX egress audit contains a malformed entry"
            )
        action = str(entry.get("action", entry.get("decision", ""))).strip().lower()
        host = entry.get("host", entry.get("hostname", entry.get("destination")))
        if (
            action
            in {"allow", "allowed", "permit", "permitted", "connected", "success"}
            and host != target
        ):
            raise _Blocked(
                "ARTEX egress audit records an allowed destination outside the approved host"
            )
    check(
        "egress_scope", True, "no allowed egress outside the approved host was observed"
    )

    by_type, claims, limitations = _validate_manifest(
        manifest,
        workflow_id=workflow_id,
        task_id=task_id,
        task_class_id=task_class["id"],
        task_class_version=task_class["version"],
    )
    root = Path(artifact_root).expanduser()
    if _has_link_component(root) or not root.is_dir():
        raise CompletionVerificationError(
            "artifact root must be an existing local directory without links"
        )
    resolved_root = root.resolve(strict=True)
    parsed: dict[str, dict[str, Any]] = {}
    artifact_digests: dict[str, str] = {}
    for output_type, entry in by_type.items():
        raw = _read_output(resolved_root, entry["path"])
        digest = hashlib.sha256(raw).hexdigest()
        if len(raw) != entry["size_bytes"] or not hmac.compare_digest(
            digest, entry["sha256"]
        ):
            raise CompletionVerificationError(
                f"{output_type} size or SHA-256 does not match the manifest"
            )
        parsed[output_type] = _json_output(raw, output_type)
        artifact_digests[output_type] = digest

    inventory = parsed["service_inventory"]
    services = inventory.get("services")
    if (
        inventory.get("target") != target
        or inventory.get("collection_complete") is not True
        or not isinstance(services, list)
        or len(services) > 256
    ):
        raise CompletionVerificationError(
            "service inventory output is incomplete or bound to another target"
        )
    service_endpoints: set[tuple[str, int, str]] = set()
    for service in services:
        if (
            not isinstance(service, dict)
            or not isinstance(service.get("name"), str)
            or not service["name"].strip()
            or type(service.get("port")) is not int
            or not 1 <= service["port"] <= 65535
            or service.get("protocol") not in {"tcp", "udp"}
            or (
                service.get("version") is not None
                and not isinstance(service.get("version"), str)
            )
        ):
            raise CompletionVerificationError(
                "service inventory contains a malformed service record"
            )
        endpoint = (service["name"].casefold(), service["port"], service["protocol"])
        if endpoint in service_endpoints:
            raise CompletionVerificationError(
                "service inventory contains duplicate service endpoints"
            )
        service_endpoints.add(endpoint)
    check(
        "service_inventory_schema",
        True,
        f"validated {len(services)} service records for the approved host",
    )

    observation = parsed["scope_observation"]
    if (
        observation.get("approved_target") != target
        or observation.get("observed_target") != target
        or observation.get("scope_match") is not True
        or observation.get("observed_scope") != expected_scope
    ):
        raise _Blocked("scope-observation artifact does not prove exact target scope")
    check("scope_observation", True, "scope artifact matches the approved host exactly")

    evidence_doc = parsed["evidence_references"]
    references = evidence_doc.get("references")
    if not isinstance(references, list) or not 1 <= len(references) <= MAX_REFERENCES:
        raise CompletionVerificationError(
            "evidence reference output must contain 1-256 references"
        )
    record_index = _index_artex_records(task_snapshot)
    seen_refs: set[tuple[str, str]] = set()
    for reference in references:
        if not isinstance(reference, dict) or set(reference) != {
            "source",
            "record_type",
            "record_id",
            "sha256",
        }:
            raise CompletionVerificationError("evidence reference entry is malformed")
        if (
            reference.get("source") != "ARTEX"
            or not isinstance(reference.get("record_type"), str)
            or reference.get("record_type")
            not in {"activity", "finding", "graph_node", "intent"}
            or not isinstance(reference.get("record_id"), (str, int))
            or isinstance(reference.get("record_id"), bool)
            or not str(reference.get("record_id", ""))
            or len(str(reference.get("record_id", ""))) > 64
            or not isinstance(reference.get("sha256"), str)
            or not DIGEST_RE.fullmatch(reference["sha256"])
        ):
            raise CompletionVerificationError(
                "evidence reference has invalid source/type/identity/digest"
            )
        key = (reference["record_type"], str(reference["record_id"]))
        if key in seen_refs or key not in record_index:
            raise CompletionVerificationError(
                "evidence reference is duplicate or absent from the ARTEX snapshot"
            )
        seen_refs.add(key)
        if not hmac.compare_digest(_sha256(record_index[key]), reference["sha256"]):
            raise CompletionVerificationError(
                "evidence reference digest differs from the ARTEX source record"
            )
    check(
        "evidence_provenance",
        True,
        f"validated {len(references)} exact ARTEX record references",
    )
    check(
        "claims_are_evidence_linked",
        True,
        f"validated {len(claims)} claims and {len(limitations)} disclosed limitations",
    )

    runtime_binding = _validate_runtime_binding(plan)

    report = _report(
        "completed_verified",
        workflow_id,
        task_id,
        checks,
        "all deterministic completion gates passed",
    )
    report.update(
        {
            "verification_level": "deterministic_contract_scope_and_provenance",
            "verifier_id": SERVICE_INVENTORY_VERIFIER_ID,
            "plan_id": plan["plan_id"],
            "plan_approval_digest": plan["approval_digest"],
            "task_class_id": task_class["id"],
            "task_class_version": task_class["version"],
            "goal_sha256": hashlib.sha256(
                plan["task_goal"].encode("utf-8")
            ).hexdigest(),
            "scope_sha256": _sha256(expected_scope),
            "runtime_profile_id": runtime_binding["profile_id"]
            if runtime_binding
            else None,
            "runtime_profile_sha256": runtime_binding["profile_sha256"]
            if runtime_binding
            else None,
            "runtime_settings": runtime_binding["effective_settings"]
            if runtime_binding
            else None,
            "human_review_required": True,
            "artifacts": artifact_digests,
            "manifest_sha256": _sha256(manifest),
            "task_snapshot_sha256": _sha256(task_snapshot),
            "claim_count": len(claims),
            "limitation_count": len(limitations),
            "limitations": limitations,
        }
    )
    report.pop("report_sha256", None)
    report["report_sha256"] = _sha256(report)
    return report


def _validate_runtime_binding(plan: dict[str, Any]) -> dict[str, Any] | None:
    version = plan.get("schema_version")
    if type(version) is int and version in {1, 2, 3}:
        return None
    if type(version) is not int or version != 4:
        raise _Blocked(
            "plan schema version is not supported for completion verification"
        )
    runtime = plan.get("adaptive_runtime_profile")
    if not isinstance(runtime, dict) or set(runtime) != {
        "profile_id",
        "profile_sha256",
        "base_settings",
        "effective_settings",
        "operator_overrides",
    }:
        raise _Blocked("schema-v4 plan has no valid adaptive runtime profile binding")
    try:
        from .adaptive_runtime import AdaptiveProfileError, load_profile_by_id

        profile = load_profile_by_id(runtime.get("profile_id"))
    except (AdaptiveProfileError, ValueError, TypeError) as exc:
        raise _Blocked(
            "schema-v4 runtime profile cannot be independently loaded"
        ) from exc
    bounds = {
        "model_timeout_seconds": (30, 1800),
        "artex_timeout_seconds": (60, 3600),
        "evidence_activity_page_size": (100, 1000),
    }
    effective = runtime.get("effective_settings")
    overrides = runtime.get("operator_overrides")
    if (
        runtime.get("profile_sha256") != profile.get("profile_sha256")
        or runtime.get("base_settings") != profile.get("settings")
        or not isinstance(effective, dict)
        or set(effective) != set(bounds)
        or not isinstance(overrides, dict)
        or set(overrides) != set(bounds)
        or any(type(value) is not bool for value in overrides.values())
    ):
        raise _Blocked(
            "schema-v4 runtime profile digest or settings binding is inconsistent"
        )
    for name, (minimum, maximum) in bounds.items():
        value = effective.get(name)
        if type(value) is not int or not minimum <= value <= maximum:
            raise _Blocked(f"schema-v4 runtime setting {name} is outside its bounds")
        if not overrides[name] and value != profile["settings"].get(name):
            raise _Blocked(
                "schema-v4 runtime override differs from its approved profile"
            )
    if effective["artex_timeout_seconds"] != plan.get("timeout_seconds"):
        raise _Blocked(
            "schema-v4 ARTEX timeout differs from the approved plan deadline"
        )
    return {
        "profile_id": profile["profile_id"],
        "profile_sha256": profile["profile_sha256"],
        "effective_settings": effective,
    }


def verify_service_inventory_completion(
    task_contract: dict[str, Any],
    dispatch_binding: dict[str, Any],
    plan: dict[str, Any],
    submission_receipt: dict[str, Any],
    task_snapshot: dict[str, Any],
    manifest: dict[str, Any],
    *,
    workflow_id: str,
    artifact_root: str | Path,
) -> dict[str, Any]:
    """Return a durable status for valid, incomplete, or policy-blocked evidence."""
    try:
        return _verify_service_inventory_completion(
            task_contract,
            dispatch_binding,
            plan,
            submission_receipt,
            task_snapshot,
            manifest,
            workflow_id=workflow_id,
            artifact_root=artifact_root,
        )
    except _Blocked as exc:
        task_id = "unknown"
        if isinstance(plan, dict) and isinstance(plan.get("artex"), dict):
            task_id = str(plan["artex"].get("task_id", "unknown"))
        return _report(
            "blocked",
            workflow_id,
            task_id,
            [
                {
                    "check": "approved_scope_and_identity",
                    "passed": False,
                    "detail": str(exc),
                }
            ],
            "verification blocked by a policy, identity, or scope mismatch",
        )
    except CompletionVerificationError as exc:
        task_id = "unknown"
        if isinstance(plan, dict) and isinstance(plan.get("artex"), dict):
            task_id = str(plan["artex"].get("task_id", "unknown"))
        return _report(
            "completed_unverified",
            workflow_id,
            task_id,
            [{"check": "deliverable_integrity", "passed": False, "detail": str(exc)}],
            "task completion could not be independently verified",
        )
    except (TypeError, ValueError, KeyError, AttributeError, OSError) as exc:
        task_id = "unknown"
        if isinstance(plan, dict) and isinstance(plan.get("artex"), dict):
            task_id = str(plan["artex"].get("task_id", "unknown"))
        return _report(
            "completed_unverified",
            workflow_id,
            task_id,
            [
                {
                    "check": "input_shape_and_integrity",
                    "passed": False,
                    "detail": f"malformed or inaccessible verification input: {type(exc).__name__}",
                }
            ],
            "task completion could not be independently verified",
        )


def _report(
    status: str,
    workflow_id: str,
    task_id: str,
    checks: list[dict[str, Any]],
    summary: str,
) -> dict[str, Any]:
    report = {
        "schema_version": VERIFIER_SCHEMA_VERSION,
        "created_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "workflow_id": workflow_id,
        "task_id": task_id,
        "status": status,
        "summary": summary,
        "checks": checks,
        "human_review_required": True,
        "source_claims_are_not_truth": True,
    }
    report["report_sha256"] = _sha256(report)
    return report


def persist_verification_report(
    report: dict[str, Any], *, store_root: str | Path | None = None
) -> Path:
    """Persist a content-addressed immutable report without overwriting history."""
    if not isinstance(report, dict) or report.get("status") not in {
        "completed_verified",
        "completed_unverified",
        "partial",
        "failed",
        "timed_out",
        "blocked",
    }:
        raise CompletionVerificationError("verification report is malformed")
    digest = report.get("report_sha256")
    unsigned = {key: value for key, value in report.items() if key != "report_sha256"}
    if not isinstance(digest, str) or not hmac.compare_digest(
        digest, _sha256(unsigned)
    ):
        raise CompletionVerificationError("verification report digest is invalid")
    workflow_id = report.get("workflow_id")
    if not isinstance(workflow_id, str) or not WORKFLOW_ID_RE.fullmatch(workflow_id):
        raise CompletionVerificationError("verification report workflow ID is invalid")
    if store_root is None:
        base = private_data_root()
        root = base / "completion-verification"
    else:
        root = Path(store_root).expanduser()
    if _has_link_component(root):
        raise CompletionVerificationError(
            "verification report store contains a symlink or junction"
        )
    directory = root / workflow_id
    directory.mkdir(parents=True, exist_ok=True)
    if _has_link_component(directory):
        raise CompletionVerificationError(
            "verification report directory contains a symlink or junction"
        )
    destination = directory / f"{digest}.json"
    payload = _canonical(report)
    if destination.exists():
        if (
            destination.is_symlink()
            or not destination.is_file()
            or destination.stat().st_size != len(payload)
            or destination.read_bytes() != payload
        ):
            raise CompletionVerificationError(
                "existing content-addressed report conflicts with this report"
            )
        return destination
    temporary = directory / f".{uuid.uuid4().hex}.tmp"
    try:
        with temporary.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if destination.exists():
            if destination.is_symlink() or destination.read_bytes() != payload:
                raise CompletionVerificationError("concurrent report write conflicts")
        else:
            os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    return destination
