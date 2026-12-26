"""Deterministic goal-to-capability resolution for MYTHIC (Stage 7B).

Only code-owned task contracts and statically validated adapter bindings may
produce an executable candidate. Natural-language models and goal-record
hypotheses are advisory and are never consulted as authority here.

Resolution creates a persisted, non-authorizing preview. It does not dispatch,
approve, execute, contact a target, or claim that the requested objective is
complete.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mythic_paths import private_data_root

RESOLUTION_SCHEMA_VERSION = 1
MAX_RESOLUTION_BYTES = 2 * 1024 * 1024
_IP_PORT_RE = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})\s*:\s*([0-9]{1,5})(?![0-9])")
_IPV4_RE = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9]|\.[0-9])")


class CapabilityResolutionError(ValueError):
    """Raised when a resolution receipt is malformed, stale or unverifiable."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_digest(record: dict[str, Any]) -> str:
    payload = {key: value for key, value in record.items() if key != "integrity_sha256"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _resolution_store_default() -> Path:
    return Path(private_data_root()) / "goals" / "resolutions"


def _registry_snapshot() -> dict[str, Any]:
    """Return a reproducible snapshot of the current policy-owned registry."""
    from .adapter_dispatch import ADAPTER_BINDINGS, validate_adapter_bindings
    from .task_registry import CAPABILITIES, TASK_CLASSES

    validate_adapter_bindings()
    task_classes: list[dict[str, Any]] = []
    for task_id, task in sorted(TASK_CLASSES.items()):
        task_classes.append(
            {
                "task_class": asdict(task),
                "capabilities": [
                    asdict(CAPABILITIES[capability_id])
                    for capability_id in task.capabilities
                ],
                "adapter_binding": asdict(ADAPTER_BINDINGS[task_id])
                if task_id in ADAPTER_BINDINGS
                else None,
            }
        )
    snapshot = {
        "task_contract_schema_version": 1,
        "dispatch_policy": "static_allowlist_only",
        "task_classes": task_classes,
        "model_output_can_select_or_authorize_adapters": False,
    }
    return snapshot


def _registry_fingerprint(snapshot: dict[str, Any]) -> str:
    encoded = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _goal_text(goal: dict[str, Any]) -> str:
    parts = [goal.get("objective", "")]
    resolution = goal.get("input_resolution", {})
    parts.extend(resolution.get("references", []))
    for source in resolution.get("source_fingerprints", []):
        parts.append(str(source.get("path", "")))
    for artifact in goal.get("artifact_inputs", []):
        parts.append(str(artifact.get("relative_path", "")))
        parts.append(str(artifact.get("source", "")))
    domains = goal.get("domain_signals", {}).get("domains", [])
    parts.extend(
        str(item.get("domain", "")) for item in domains if isinstance(item, dict)
    )
    return "\n".join(str(item) for item in parts if item).casefold()


def _has_any(text: str, terms: tuple[str, ...]) -> bool:
    return any(term in text for term in terms)


def _detect_profile(
    goal: dict[str, Any],
) -> tuple[str | None, list[str], str | None, list[str]]:
    """Return one exact supported profile, evidence terms, and any outcome caveat."""
    text = _goal_text(goal)
    objective = str(goal.get("objective", "")).casefold()
    evidence: list[str] = []

    # Specific registered challenge profiles take precedence over generic CTF,
    # but two distinct exact profiles in one goal are an ambiguity, not a tie.
    specific: list[tuple[str, str]] = []
    if _has_any(text, ("tunnelmadness", "rev_tunnelmadness")):
        specific.append(("ctf_tunnelmadness_execution", "tunnelmadness"))
    if _has_any(text, ("dynamic paths", "dynamic_paths")):
        specific.append(("ctf_dynamic_paths_execution", "dynamic_paths"))
    if _has_any(text, ("crypto_blessed", "crypto blessed")):
        specific.append(("ctf_crypto_blessed_execution", "crypto_blessed"))
    if _has_any(text, ("router web", "router_web", "router-web")) and _has_any(
        text, ("firmware", "router", "ext2", "squashfs")
    ):
        specific.append(("ctf_router_web_firmware_analysis", "router_web_firmware"))
    if len(specific) > 1:
        candidates = [item[0] for item in specific]
        evidence.extend(f"registered_profile:{item[1]}" for item in specific)
        return (
            None,
            evidence,
            "The goal names more than one registered challenge profile; separate the objectives before MYTHIC can resolve a task.",
            candidates,
        )
    if specific:
        task_id, label = specific[0]
        evidence.append(f"registered_profile:{label}")
        return task_id, evidence, None, []

    if _has_any(text, ("bug bounty", "bug-bounty", "bugbounty")):
        evidence.append("task_domain:bug_bounty_scope_review")
        return "bug_bounty_scope_review", evidence, None, []

    has_python_source = any(
        str(item.get("relative_path", "")).casefold().endswith(".py")
        or str(item.get("name", "")).casefold().endswith(".py")
        for item in goal.get("artifact_inputs", [])
        if isinstance(item, dict)
    )
    python_project_context = _has_any(
        objective,
        (
            "python project",
            "python repository",
            "python source",
            "python code",
            "python application",
            "review python",
            "analyze python",
            "analyse python",
        ),
    )
    defensive_review_intent = _has_any(
        objective,
        ("review", "analyze", "analyse", "inspect", "examine", "audit", "triage"),
    )
    if goal.get("intake_id") and has_python_source and defensive_review_intent and (
        python_project_context or _has_any(objective, ("project", "repository", "repo", "source code"))
    ):
        evidence.append("task_domain:offline_python_project_defensive_review")
        return "python_project_static_review", evidence, None, []

    ctf_context = _has_any(
        text,
        ("ctf", "capture the flag", "hack the box", "htb", "challenge archive", "challenge file"),
    )
    if ctf_context:
        evidence.append("task_domain:ctf")
        asks_solution = _has_any(
            objective,
            ("solve", "get the flag", "retrieve the flag", "complete the challenge", "exploit"),
        )
        if asks_solution:
            return (
                "ctf_static_artifact_review",
                evidence,
                "The registered generic CTF adapter only inventories and statically analyzes supported artifacts. It cannot solve arbitrary challenges, execute supplied binaries, or retrieve a flag; this is a limited first-stage analysis option, not a match for the requested solve outcome.",
                [],
            )
        return "ctf_static_artifact_review", evidence, None, []

    if _has_any(text, ("service inventory", "inventory services", "identify services")):
        evidence.append("task_domain:single_host_service_inventory")
        return "service_inventory", evidence, None, []

    review_intent = _has_any(
        objective,
        ("review", "analyze", "analyse", "inspect", "examine", "summarize", "triage"),
    )
    has_local_inputs = bool(goal.get("intake_id"))
    local_artifact_context = _has_any(
        text,
        ("file", "files", "folder", "directory", "attachment", "attached", "project", "repository", "repo", "source code", "document"),
    )
    if review_intent and (has_local_inputs or local_artifact_context):
        evidence.append("task_domain:local_artifact_review")
        return "local_artifact_review", evidence, None, []

    return None, evidence, "No registered task class currently matches this goal and its evidence. The goal must not be forced into a superficially similar adapter.", []


def _endpoint_from_objective(objective: str) -> tuple[dict[str, Any] | None, str | None]:
    matches = set(_IP_PORT_RE.findall(objective))
    if not matches:
        return None, None
    if len(matches) != 1:
        return None, "Provide exactly one explicit IPv4:port pair from the authorized challenge instance."
    host, port_text = next(iter(matches))
    try:
        address = ipaddress.ip_address(host)
        port = int(port_text)
    except ValueError:
        return None, "The supplied endpoint is not a valid IPv4 address and port."
    if not isinstance(address, ipaddress.IPv4Address) or not 1 <= port <= 65535:
        return None, "The supplied endpoint is outside the supported IPv4/TCP format."
    return {"host": str(address), "port": str(port)}, None


def _task_class(task_class_id: str) -> Any:
    from .task_registry import TASK_CLASSES

    return TASK_CLASSES.get(task_class_id)


def _make_decision(goal: dict[str, Any], registry: dict[str, Any]) -> dict[str, Any]:
    from .adapter_dispatch import ADAPTER_BINDINGS
    from .task_registry import create_task_envelope, validate_task_envelope

    task_id, match_evidence, limitation, ambiguous_candidates = _detect_profile(goal)
    goal_issues = goal.get("issues", [])
    issue_codes = {
        str(item.get("code"))
        for item in goal_issues
        if isinstance(item, dict)
    }
    python_dependency_advisory_only = (
        task_id == "python_project_static_review"
        and goal.get("status") == "intake_needs_review"
        and bool(goal_issues)
        and len(issue_codes) == len(goal_issues)
        and issue_codes.issubset(
            {
                "python_import_dependencies_not_declared",
                "dependency_manifest_not_detected",
            }
        )
        and bool(issue_codes)
    )
    if goal.get("status") in {"input_resolution_failed", "intake_failed"} or (
        goal.get("status") == "intake_needs_review"
        and not python_dependency_advisory_only
    ):
        return {
            "status": "blocked_input_review",
            "matched_task_class_id": None,
            "candidate_task_class_ids": [],
            "match_evidence": match_evidence,
            "required_inputs": [],
            "provided_inputs": {},
            "missing_inputs": [],
            "limitations": [
                "The source intake is incomplete or unresolved. Capability resolution cannot proceed until the input issue is reviewed.",
                *[str(issue.get("message", issue.get("code", "input issue"))) for issue in goal.get("issues", [])],
            ],
            "task_contract_preview": None,
            "adapter": None,
        }

    if task_id is None:
        return {
            "status": "ambiguous" if ambiguous_candidates else "unsupported",
            "matched_task_class_id": None,
            "candidate_task_class_ids": ambiguous_candidates,
            "match_evidence": [],
            "required_inputs": [],
            "provided_inputs": {},
            "missing_inputs": [],
            "limitations": [limitation or "No deterministic task profile matched."],
            "task_contract_preview": None,
            "adapter": None,
        }

    task = _task_class(task_id)
    if task is None:
        raise CapabilityResolutionError("detected task profile is absent from the task registry")
    binding = ADAPTER_BINDINGS.get(task_id)
    adapter_available = binding is not None
    candidate_snapshot = next(
        (
            item
            for item in registry["task_classes"]
            if item["task_class"]["task_class_id"] == task_id
        ),
        None,
    )
    if candidate_snapshot is None:
        raise CapabilityResolutionError("detected task profile is absent from the registry snapshot")

    # Existing intake and preview must both be present and verified for local
    # artifact workflows. Their identifiers are copied only from the verified goal.
    inputs: dict[str, Any] = {}
    if task_id == "ctf_static_artifact_review":
        inputs["challenge_id"] = _challenge_label(goal)
    if task_id in {
        "ctf_static_artifact_review",
        "ctf_router_web_firmware_analysis",
        "python_project_static_review",
        "ctf_dynamic_paths_execution",
        "ctf_crypto_blessed_execution",
        "ctf_tunnelmadness_execution",
    }:
        if goal.get("intake_id"):
            inputs["intake_id"] = goal["intake_id"]
        if goal.get("planning_preview_id"):
            inputs["planning_preview_id"] = goal["planning_preview_id"]
    if task_id in {
        "ctf_dynamic_paths_execution",
        "ctf_crypto_blessed_execution",
        "ctf_tunnelmadness_execution",
    }:
        challenge_ids = {
            "ctf_dynamic_paths_execution": "dynamic_paths",
            "ctf_crypto_blessed_execution": "crypto_blessed",
            "ctf_tunnelmadness_execution": "tunnelmadness",
        }
        inputs["challenge_id"] = challenge_ids[task_id]
        endpoint, endpoint_issue = _endpoint_from_objective(goal["objective"])
        if endpoint:
            inputs.update(endpoint)
        if endpoint_issue:
            limitation = endpoint_issue
    if task_id == "service_inventory":
        host_matches = set(_IPV4_RE.findall(goal["objective"]))
        if len(host_matches) == 1:
            host = next(iter(host_matches))
            try:
                address = ipaddress.ip_address(host)
                if isinstance(address, ipaddress.IPv4Address) and address.is_private and not (
                    address.is_loopback or address.is_link_local or address.is_multicast
                    or address.is_unspecified or address.is_reserved
                ):
                    inputs["target"] = str(address)
            except ValueError:
                pass
        # Natural language can describe intent but cannot turn itself into the
        # explicit authorization attestation required by the task contract.

    required = [
        {
            "name": field.name,
            "value_type": field.value_type,
            "required": field.required,
            "max_length": field.max_length,
            "max_items": field.max_items,
            "present": field.name in inputs,
        }
        for field in task.inputs
    ]
    missing = [item["name"] for item in required if item["required"] and item["name"] not in inputs]
    contract_preview: dict[str, Any] | None = None
    contract_error: str | None = None

    if task_id == "service_inventory":
        if "target" not in inputs:
            missing.append("target")
        missing.append("explicit_operator_authorization_attestation")
    elif task_id == "bug_bounty_scope_review":
        missing.extend([field.name for field in task.inputs if field.name not in inputs])
    elif task_id == "local_artifact_review":
        if goal.get("intake_id"):
            inputs["intake_id"] = goal["intake_id"]
        else:
            missing.append("intake_id")

    missing = list(dict.fromkeys(missing))
    if not missing and adapter_available:
        try:
            contract_preview = create_task_envelope(task_id, inputs=inputs)
            validate_task_envelope(contract_preview)
        except (ValueError, TypeError, KeyError) as exc:
            contract_error = f"Task contract validation failed: {type(exc).__name__}: {exc}"
            contract_preview = None

    adapter_record = (
        {
            "adapter_id": binding.adapter_id,
            "adapter_version": binding.adapter_version,
            "execution_kind": binding.execution_kind,
            "validation_status": binding.validation_status,
            "approval_required": binding.approval_required,
        }
        if binding
        else None
    )
    limitations: list[str] = []
    if limitation:
        limitations.append(limitation)
    if python_dependency_advisory_only:
        limitations.append(
            "Intake reported a missing dependency manifest or Python imports not declared in a manifest. This profile does not install or import dependencies; it performs source-only AST review, so runtime behavior and dependency availability remain unassessed."
        )
    if not adapter_available:
        limitations.append(
            "The task class exists in the registry but has no statically registered executable adapter."
        )
        if task.implementation_status == "planner_available_no_autonomous_executor":
            status = "planner_only"
        elif task.execution_mode == "contract_only":
            status = "contract_only_unimplemented"
        else:
            status = "no_executable_adapter"
    elif contract_error:
        status = "contract_validation_failed"
        limitations.append(contract_error)
    elif missing:
        status = "missing_required_inputs"
        limitations.append("The matched task cannot be instantiated until every required input is supplied and validated.")
    elif limitation:
        status = "limited_support"
    else:
        status = "supported_pending_approval"
    if binding and "no_live_" in binding.validation_status:
        limitations.append(
            "The registered adapter has regression evidence but no live-target validation claim in its registry status."
        )
    if binding and binding.approval_required:
        limitations.append("Any later execution remains gated by the task's own explicit operator approval.")

    return {
        "status": status,
        "matched_task_class_id": task_id,
        "candidate_task_class_ids": [task_id],
        "match_evidence": match_evidence,
        "required_inputs": required,
        "provided_inputs": inputs,
        "missing_inputs": missing,
        "limitations": limitations,
        "task_contract_preview": contract_preview,
        "adapter": adapter_record,
    }


def _challenge_label(goal: dict[str, Any]) -> str:
    """Derive a safe identifier only from the explicit registered challenge label or artifact stem."""
    text = _goal_text(goal)
    if "tunnelmadness" in text:
        return "tunnelmadness"
    if "dynamic paths" in text or "dynamic_paths" in text:
        return "dynamic-paths"
    if "crypto_blessed" in text or "crypto blessed" in text:
        return "crypto-blessed"
    refs = goal.get("input_resolution", {}).get("references", [])
    if refs:
        name = Path(str(refs[0]).replace("\\", "/")).stem
        normalized = re.sub(r"[^A-Za-z0-9.-]", "-", name).strip("-.")[:56]
        if normalized:
            return normalized
    return "ctf-review"


def _record_path(store: Path, resolution_id: str) -> Path:
    if not re.fullmatch(r"resolution-[0-9a-f]{32}", resolution_id):
        raise CapabilityResolutionError("invalid resolution ID")
    return store / f"{resolution_id}.json"


def _validate_resolution_record(
    record: Any,
    *,
    goal: dict[str, Any],
    registry: dict[str, Any],
    registry_digest: str,
) -> dict[str, Any]:
    expected_fields = {
        "schema_version", "resolution_id", "created_at", "goal_id",
        "goal_integrity_sha256", "registry_sha256", "status",
        "matched_task_class_id", "candidate_task_class_ids", "match_evidence", "required_inputs",
        "provided_inputs", "missing_inputs", "limitations",
        "task_contract_preview", "task_contract_sha256", "adapter",
        "authority", "execution", "integrity_sha256",
    }
    if not isinstance(record, dict) or set(record) != expected_fields:
        raise CapabilityResolutionError("resolution record fields do not match the supported schema")
    if type(record.get("schema_version")) is not int or record["schema_version"] != RESOLUTION_SCHEMA_VERSION:
        raise CapabilityResolutionError("resolution schema version is unsupported")
    if record.get("goal_id") != goal.get("goal_id") or record.get("goal_integrity_sha256") != goal.get("integrity_sha256"):
        raise CapabilityResolutionError("resolution is not bound to the supplied verified goal")
    if record.get("registry_sha256") != registry_digest:
        raise CapabilityResolutionError("task/adapter registry changed; recompute this capability resolution")
    if record.get("resolution_id") != f"resolution-{hashlib.sha256((goal['goal_id'] + registry_digest).encode()).hexdigest()[:32]}":
        raise CapabilityResolutionError("resolution ID does not match its goal and registry snapshot")
    if not isinstance(record.get("integrity_sha256"), str) or record["integrity_sha256"] != _canonical_digest(record):
        raise CapabilityResolutionError("resolution record failed its integrity check")
    if record.get("authority") != {
        "model_output_can_select_or_authorize": False,
        "goal_is_authorization": False,
        "approval_state": "not_approved",
    }:
        raise CapabilityResolutionError("resolution record contains an invalid authority state")
    if record.get("execution") != {
        "adapter_invoked": False,
        "execution_started": False,
        "network_access": False,
        "source_mutation": False,
        "completion_verified": False,
    }:
        raise CapabilityResolutionError("resolution record contains an invalid execution state")
    status_values = {
        "blocked_input_review", "unsupported", "ambiguous", "planner_only",
        "contract_only_unimplemented", "no_executable_adapter",
        "contract_validation_failed", "missing_required_inputs",
        "limited_support", "supported_pending_approval",
    }
    if record.get("status") not in status_values:
        raise CapabilityResolutionError("resolution record has an unsupported status")
    expected = _make_decision(goal, registry)
    for field in (
        "status",
        "matched_task_class_id",
        "candidate_task_class_ids",
        "match_evidence",
        "required_inputs",
        "provided_inputs",
        "missing_inputs",
        "limitations",
        "adapter",
    ):
        if record.get(field) != expected.get(field):
            raise CapabilityResolutionError(
                f"resolution field {field!r} differs from the deterministic registry decision"
            )
    if record.get("task_contract_preview") is None:
        if expected.get("task_contract_preview") is not None or record.get("task_contract_sha256") is not None:
            raise CapabilityResolutionError("resolution contract digest has no corresponding contract")
    else:
        if expected.get("task_contract_preview") is None:
            raise CapabilityResolutionError("resolution contains a task contract when deterministic policy did not produce one")
        encoded = json.dumps(record["task_contract_preview"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        if digest != record.get("task_contract_sha256"):
            raise CapabilityResolutionError("resolution task contract digest is invalid")
        from .task_registry import validate_task_envelope

        validate_task_envelope(record["task_contract_preview"])
        if (
            record["task_contract_preview"].get("task_class", {}).get("id")
            != record.get("matched_task_class_id")
            or record["task_contract_preview"].get("inputs") != record.get("provided_inputs")
            or record["task_contract_preview"].get("state") != "proposed"
        ):
            raise CapabilityResolutionError("resolution task contract does not bind to the matched goal inputs")
    return record


def resolve_goal(
    goal_id: str,
    *,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
    resolution_store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Resolve one verified goal against the current deterministic registry."""
    from .goal_interface import load_goal

    goal = load_goal(
        goal_id,
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
    )
    registry = _registry_snapshot()
    registry_digest = _registry_fingerprint(registry)
    resolution_id = f"resolution-{hashlib.sha256((goal_id + registry_digest).encode()).hexdigest()[:32]}"
    store = (
        Path(resolution_store_root).expanduser().resolve(strict=False)
        if resolution_store_root
        else _resolution_store_default().resolve(strict=False)
    )
    destination = _record_path(store, resolution_id)
    if destination.exists():
        try:
            if destination.is_symlink() or (hasattr(destination, "is_junction") and destination.is_junction()):
                raise CapabilityResolutionError("resolution record path is a symlink/junction")
            destination.resolve(strict=True).relative_to(store.resolve(strict=True))
            if destination.stat().st_size > MAX_RESOLUTION_BYTES:
                raise CapabilityResolutionError("resolution record exceeds the supported size limit")
            existing = json.loads(destination.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise CapabilityResolutionError(f"cannot read existing resolution: {type(exc).__name__}") from exc
        _validate_resolution_record(existing, goal=goal, registry=registry, registry_digest=registry_digest)
        existing["record_path"] = str(destination)
        existing["idempotent_reuse"] = True
        return existing

    decision = _make_decision(goal, registry)
    contract = decision["task_contract_preview"]
    contract_digest = None
    if contract is not None:
        encoded = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        contract_digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    record: dict[str, Any] = {
        "schema_version": RESOLUTION_SCHEMA_VERSION,
        "resolution_id": resolution_id,
        "created_at": _utc_now(),
        "goal_id": goal_id,
        "goal_integrity_sha256": goal["integrity_sha256"],
        "registry_sha256": registry_digest,
        **decision,
        "task_contract_sha256": contract_digest,
        "authority": {
            "model_output_can_select_or_authorize": False,
            "goal_is_authorization": False,
            "approval_state": "not_approved",
        },
        "execution": {
            "adapter_invoked": False,
            "execution_started": False,
            "network_access": False,
            "source_mutation": False,
            "completion_verified": False,
        },
    }
    record["integrity_sha256"] = _canonical_digest(record)
    store.mkdir(parents=True, exist_ok=True)
    if store.is_symlink() or (hasattr(store, "is_junction") and store.is_junction()):
        raise CapabilityResolutionError("resolution store cannot be a symlink/junction")
    destination = _record_path(store, resolution_id)
    temporary = destination.with_name(f".{resolution_id}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
    _validate_resolution_record(record, goal=goal, registry=registry, registry_digest=registry_digest)
    record["record_path"] = str(destination)
    record["idempotent_reuse"] = False
    return record


def load_resolution(
    resolution_id: str,
    *,
    goal_store_root: str | Path | None = None,
    intake_store_root: str | Path | None = None,
    plan_store_root: str | Path | None = None,
    resolution_store_root: str | Path | None = None,
) -> dict[str, Any]:
    """Reload and revalidate a resolution against its goal and current registry."""
    from .goal_interface import load_goal

    store = (
        Path(resolution_store_root).expanduser().resolve(strict=False)
        if resolution_store_root
        else _resolution_store_default().resolve(strict=False)
    )
    path = _record_path(store, resolution_id)
    try:
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise CapabilityResolutionError("resolution record path is a symlink/junction")
        path.resolve(strict=True).relative_to(store.resolve(strict=True))
        if path.stat().st_size > MAX_RESOLUTION_BYTES:
            raise CapabilityResolutionError("resolution record exceeds the supported size limit")
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise CapabilityResolutionError(f"cannot load resolution record: {type(exc).__name__}") from exc
    goal = load_goal(
        record.get("goal_id", ""),
        goal_store_root=goal_store_root,
        intake_store_root=intake_store_root,
        plan_store_root=plan_store_root,
    )
    registry = _registry_snapshot()
    registry_digest = _registry_fingerprint(registry)
    _validate_resolution_record(record, goal=goal, registry=registry, registry_digest=registry_digest)
    record["record_path"] = str(path)
    return record
