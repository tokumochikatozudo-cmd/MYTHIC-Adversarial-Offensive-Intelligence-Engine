"""Durable, fail-closed supervision records for registered MYTHIC workflows.

This module owns workflow state, not task execution. It never calls ARTEX or
starts a worker. External mutations are at-most-once from MYTHIC's perspective:
an interrupted mutation becomes uncertain and requires external reconciliation.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import sqlite3
import uuid
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any

from mythic_defense.normalize import redact_text
from mythic_paths import private_data_root

from .ctf_instance import (
    CTFInstanceError,
    endpoint_from_contract,
    validate_ctf_endpoint,
)
from .task_registry import (
    CAPABILITIES,
    TASK_CLASSES,
    TaskContractError,
    validate_task_envelope,
)

WORKFLOW_SCHEMA_VERSION = 1
MAX_STEPS = 64
MAX_STEP_ATTEMPTS = 5
MAX_CONCURRENT_STEPS = 4
MAX_EVENTS_PER_WORKFLOW = 10_000
RETRY_BACKOFF_BASE_SECONDS = 5
RETRY_BACKOFF_MAX_SECONDS = 60
MAX_EVENT_BYTES = 16 * 1024
STEP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
WORKFLOW_ID_RE = re.compile(r"^wf-[0-9a-f]{32}$")
PLAN_ID_RE = re.compile(r"^plan-[0-9a-f]{32}$")
STEP_STATES = {
    "pending",
    "running",
    "succeeded",
    "failed",
    "cancelled",
    "interrupted_unknown",
}
WORKFLOW_STATES = {
    "awaiting_approval",
    "ready",
    "running",
    "cancellation_requested",
    "completed",
    "failed",
    "cancelled",
    "needs_reconciliation",
    "deadline_exceeded",
}
COMPONENT_IDS = frozenset(
    {
        "openmythos",
        "nariq",
        "mythic_orchestrator",
        "intake",
        "artex_adapter",
        "dynamic_paths_adapter",
        "crypto_blessed_adapter",
        "router_web_firmware_adapter",
        "tunnelmadness_adapter",
        "ctf_static_artifact_adapter",
        "python_source_review_adapter",
        "evidence_ledger",
        "execution_telemetry",
        "completion_verifier",
        "verified_learning",
    }
)
HANDOFF_ARTIFACT_KINDS = frozenset(
    {
        "planning_preview",
        "intake_manifest",
        "preflight_manifest",
        "execution_report",
        "static_analysis_report",
        "verified_completion_report",
        "telemetry_summary",
        "artex_evidence_bundle",
        "artex_submission_receipt",
    }
)
HANDOFF_TRUST_STATES = frozenset(
    {
        "advisory_unverified",
        "source_provenance_preserved",
        "adapter_report_unverified",
        "measurement_source_bound",
        "independently_verified",
    }
)
HANDOFF_ROUTES = MappingProxyType(
    {
        ("openmythos", "mythic_orchestrator"): "advisory_unverified",
        ("nariq", "mythic_orchestrator"): "advisory_unverified",
        ("intake", "dynamic_paths_adapter"): "source_provenance_preserved",
        ("intake", "crypto_blessed_adapter"): "source_provenance_preserved",
        ("dynamic_paths_adapter", "completion_verifier"): "adapter_report_unverified",
        ("crypto_blessed_adapter", "completion_verifier"): "adapter_report_unverified",
        ("intake", "router_web_firmware_adapter"): "source_provenance_preserved",
        ("router_web_firmware_adapter", "completion_verifier"): "adapter_report_unverified",
        ("intake", "tunnelmadness_adapter"): "source_provenance_preserved",
        ("tunnelmadness_adapter", "completion_verifier"): "adapter_report_unverified",
        ("intake", "ctf_static_artifact_adapter"): "source_provenance_preserved",
        ("ctf_static_artifact_adapter", "completion_verifier"): "adapter_report_unverified",
        ("intake", "python_source_review_adapter"): "source_provenance_preserved",
        ("python_source_review_adapter", "completion_verifier"): "adapter_report_unverified",
        ("completion_verifier", "evidence_ledger"): "independently_verified",
        ("mythic_orchestrator", "artex_adapter"): "source_provenance_preserved",
        ("artex_adapter", "evidence_ledger"): "source_provenance_preserved",
        ("execution_telemetry", "evidence_ledger"): "measurement_source_bound",
    }
)
CAPABILITY_EFFECTS = {
    # dispatch_plan creates an ARTEX company/task, so this is a remote mutation
    # even though the target-side inventory itself is non-destructive.
    "non_destructive_lab_inventory": frozenset({"remote_mutation"}),
    "evidence_provenance_validation": frozenset({"none", "read_only"}),
    "ctf_dynamic_paths_preflight": frozenset({"read_only"}),
    "ctf_dynamic_paths_session": frozenset({"remote_mutation"}),
    "ctf_dynamic_paths_verification": frozenset({"read_only"}),
    "ctf_crypto_blessed_preflight": frozenset({"read_only"}),
    "ctf_crypto_blessed_session": frozenset({"remote_mutation"}),
    "ctf_crypto_blessed_verification": frozenset({"read_only"}),
    "ctf_router_web_firmware_preflight": frozenset({"read_only"}),
    "ctf_router_web_firmware_analysis": frozenset({"read_only"}),
    "ctf_router_web_firmware_verification": frozenset({"read_only"}),
    "ctf_tunnelmadness_preflight": frozenset({"read_only"}),
    "ctf_tunnelmadness_analysis": frozenset({"read_only"}),
    "ctf_tunnelmadness_session": frozenset({"remote_mutation"}),
    "ctf_tunnelmadness_verification": frozenset({"read_only"}),
    "ctf_static_artifact_preflight": frozenset({"read_only"}),
    "ctf_static_artifact_analysis": frozenset({"read_only"}),
    "ctf_static_artifact_verification": frozenset({"read_only"}),
    "python_project_static_review_preflight": frozenset({"read_only"}),
    "python_project_static_review_analysis": frozenset({"read_only"}),
    "python_project_static_review_verification": frozenset({"read_only"}),
}


class WorkflowError(RuntimeError):
    """A workflow contract, persistence, or state-transition error."""


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha(value: Any) -> str:
    return hashlib.sha256(_json(value).encode("utf-8")).hexdigest()


def default_workflow_path() -> Path:

    base = private_data_root()
    return base / "orchestration" / "workflows.sqlite3"


def _normalize_steps(
    steps: Any, allowed_capabilities: set[str], known_step_ids: set[str] | None = None
) -> list[dict[str, Any]]:
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise WorkflowError(f"workflow must contain 1-{MAX_STEPS} steps")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in steps:
        if not isinstance(raw, dict) or set(raw) != {
            "step_id",
            "capability",
            "depends_on",
            "effect",
            "idempotent",
            "max_attempts",
        }:
            raise WorkflowError(
                "each step must contain exactly the registered step fields"
            )
        step_id = raw["step_id"]
        capability_id = raw["capability"]
        dependencies = raw["depends_on"]
        effect = raw["effect"]
        idempotent = raw["idempotent"]
        attempts = raw["max_attempts"]
        if (
            not isinstance(step_id, str)
            or not STEP_ID_RE.fullmatch(step_id)
            or step_id in seen
        ):
            raise WorkflowError("step IDs must be unique lowercase identifiers")
        if (
            not isinstance(capability_id, str)
            or capability_id not in allowed_capabilities
        ):
            raise WorkflowError(
                "step capability is not present in the immutable task contract"
            )
        capability = CAPABILITIES[capability_id]
        if capability.implementation_status not in {
            "implemented",
            "implemented_bounded_adapter",
        }:
            raise WorkflowError(
                "contract-only capabilities cannot enter an executable workflow"
            )
        if (
            not isinstance(dependencies, list)
            or any(
                not isinstance(item, str) or not STEP_ID_RE.fullmatch(item)
                for item in dependencies
            )
            or len(set(dependencies)) != len(dependencies)
            or step_id in dependencies
        ):
            raise WorkflowError("step dependencies must be unique valid step IDs")
        if not isinstance(effect, str) or effect not in {
            "none",
            "read_only",
            "remote_mutation",
        }:
            raise WorkflowError(
                "step effect must be none, read_only, or remote_mutation"
            )
        allowed_effects = CAPABILITY_EFFECTS.get(capability_id)
        if allowed_effects is None or effect not in allowed_effects:
            raise WorkflowError(
                f"capability {capability_id} requires effect classification "
                f"in {sorted(allowed_effects or ())}"
            )
        if type(idempotent) is not bool:
            raise WorkflowError("step idempotent flag must be a boolean")
        if type(attempts) is not int or not 1 <= attempts <= MAX_STEP_ATTEMPTS:
            raise WorkflowError(
                f"max_attempts must be an integer from 1-{MAX_STEP_ATTEMPTS}"
            )
        if effect == "remote_mutation" and (idempotent or attempts != 1):
            raise WorkflowError(
                "remote mutations must be non-idempotent and at-most-once"
            )
        if effect == "remote_mutation" and not capability.operator_approval_required:
            raise WorkflowError(
                "remote mutation requires an operator-approved capability"
            )
        if capability.network_access and effect == "none":
            raise WorkflowError(
                "network capability cannot be classified as effect-free"
            )
        normalized.append(
            {
                "step_id": step_id,
                "capability": capability_id,
                "depends_on": list(dependencies),
                "effect": effect,
                "idempotent": idempotent,
                "max_attempts": attempts,
            }
        )
        seen.add(step_id)

    for step in normalized:
        missing = set(step["depends_on"]) - seen - (known_step_ids or set())
        if missing:
            raise WorkflowError(f"step {step['step_id']} has unknown dependencies")
    graph = {item["step_id"]: item["depends_on"] for item in normalized}
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(node: str) -> None:
        if node in visiting:
            raise WorkflowError("workflow dependency graph contains a cycle")
        if node in visited:
            return
        visiting.add(node)
        for dependency in graph[node]:
            if dependency in graph:
                visit(dependency)
        visiting.remove(node)
        visited.add(node)

    for node in graph:
        visit(node)
    return normalized


class WorkflowSupervisor:
    """SQLite-backed workflow state machine with an append-only hash-chained log."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else default_workflow_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=15000")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    @contextmanager
    def _transaction(self):
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, WORKFLOW_SCHEMA_VERSION}:
                raise WorkflowError("workflow database schema version is unsupported")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS workflows (
                    workflow_id TEXT PRIMARY KEY,
                    schema_version INTEGER NOT NULL,
                    task_id TEXT NOT NULL,
                    task_class TEXT NOT NULL,
                    contract_json TEXT NOT NULL,
                    contract_sha256 TEXT NOT NULL,
                    scope_sha256 TEXT NOT NULL,
                    approval_digest TEXT NOT NULL,
                    approval_code TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    deadline_at TEXT NOT NULL,
                    cancel_reason TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS workflow_steps (
                    workflow_id TEXT NOT NULL REFERENCES workflows(workflow_id) ON DELETE RESTRICT,
                    step_id TEXT NOT NULL,
                    capability TEXT NOT NULL,
                    depends_on_json TEXT NOT NULL,
                    effect TEXT NOT NULL,
                    idempotent INTEGER NOT NULL CHECK(idempotent IN (0,1)),
                    max_attempts INTEGER NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL,
                    lease_token TEXT,
                    idempotency_key TEXT,
                    heartbeat_at TEXT,
                    not_before_at TEXT,
                    output_sha256 TEXT,
                    error_code TEXT,
                    PRIMARY KEY(workflow_id, step_id),
                    UNIQUE(idempotency_key)
                );
                CREATE TABLE IF NOT EXISTS workflow_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    workflow_id TEXT NOT NULL REFERENCES workflows(workflow_id) ON DELETE RESTRICT,
                    step_id TEXT,
                    event_type TEXT NOT NULL,
                    event_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS workflow_plan_bindings (
                    plan_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL UNIQUE REFERENCES workflows(workflow_id) ON DELETE RESTRICT,
                    step_id TEXT NOT NULL,
                    binding_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_workflow_events_stream
                    ON workflow_events(workflow_id,event_id);
                CREATE TRIGGER IF NOT EXISTS trg_workflow_events_no_update
                    BEFORE UPDATE ON workflow_events BEGIN
                    SELECT RAISE(ABORT,'workflow events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS trg_workflow_events_no_delete
                    BEFORE DELETE ON workflow_events BEGIN
                    SELECT RAISE(ABORT,'workflow events are append-only'); END;
            """)
            connection.execute(f"PRAGMA user_version={WORKFLOW_SCHEMA_VERSION}")
        finally:
            connection.close()

    def _event(
        self,
        connection: sqlite3.Connection,
        workflow_id: str,
        event_type: str,
        payload: dict[str, Any],
        step_id: str | None = None,
    ) -> None:
        event_count = connection.execute(
            "SELECT COUNT(*) FROM workflow_events WHERE workflow_id=?", (workflow_id,)
        ).fetchone()[0]
        if event_count >= MAX_EVENTS_PER_WORKFLOW:
            raise WorkflowError(
                "workflow event history reached its configured size ceiling"
            )
        encoded = _json(payload)
        if len(encoded.encode("utf-8")) > MAX_EVENT_BYTES:
            raise WorkflowError("workflow event exceeds the bounded payload limit")
        previous = connection.execute(
            "SELECT event_hash FROM workflow_events WHERE workflow_id=? ORDER BY event_id DESC LIMIT 1",
            (workflow_id,),
        ).fetchone()
        previous_hash = previous[0] if previous else "0" * 64
        event_at = _iso(_now())
        body = {
            "workflow_id": workflow_id,
            "step_id": step_id,
            "event_type": event_type,
            "event_at": event_at,
            "payload_json": encoded,
            "previous_hash": previous_hash,
        }
        event_hash = hashlib.sha256(_json(body).encode("utf-8")).hexdigest()
        connection.execute(
            "INSERT INTO workflow_events(workflow_id,step_id,event_type,event_at,payload_json,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?)",
            (
                workflow_id,
                step_id,
                event_type,
                event_at,
                encoded,
                previous_hash,
                event_hash,
            ),
        )

    def create_workflow(
        self,
        contract: dict[str, Any],
        steps: list[dict[str, Any]],
        *,
        deadline_seconds: int | None = None,
    ) -> dict[str, Any]:
        try:
            validated = validate_task_envelope(contract)
        except TaskContractError as exc:
            raise WorkflowError(f"task contract rejected: {exc}") from exc
        task_class = validated["task_class"]["id"]
        execution = validated["execution"]
        supported_executor = (
            task_class == "service_inventory"
            and execution.get("mode") == "existing_artex_adapter"
        ) or (
            task_class
            in {
                "ctf_dynamic_paths_execution",
                "ctf_crypto_blessed_execution",
                "ctf_router_web_firmware_analysis",
                "ctf_tunnelmadness_execution",
                "ctf_static_artifact_review",
            }
            and execution.get("mode") == "existing_ctf_adapter"
        ) or (
            task_class == "python_project_static_review"
            and execution.get("mode") == "existing_local_read_only_adapter"
        )
        if (
            not supported_executor
            or execution.get("implementation_status") != "implemented_bounded_adapter"
            or not execution.get("executor_ref")
        ):
            raise WorkflowError(
                "this task class has no validated workflow execution adapter"
            )
        if (
            validated["approval"].get("contract_alone_authorizes_execution")
            is not False
        ):
            raise WorkflowError("task contract cannot grant execution authority")
        task_definition = TASK_CLASSES[task_class]
        maximum = task_definition.max_runtime_seconds
        if deadline_seconds is None:
            deadline_seconds = maximum
        if type(deadline_seconds) is not int or not 30 <= deadline_seconds <= maximum:
            raise WorkflowError(f"deadline must be 30-{maximum} seconds")
        normalized_steps = _normalize_steps(steps, set(validated["capabilities"]))
        if task_class in {
            "ctf_dynamic_paths_execution",
            "ctf_crypto_blessed_execution",
        }:
            if task_class == "ctf_dynamic_paths_execution":
                capabilities = (
                    "ctf_dynamic_paths_preflight",
                    "ctf_dynamic_paths_session",
                    "ctf_dynamic_paths_verification",
                )
            else:
                capabilities = (
                    "ctf_crypto_blessed_preflight",
                    "ctf_crypto_blessed_session",
                    "ctf_crypto_blessed_verification",
                )
            expected = {
                "preflight": (capabilities[0], [], "read_only", True, 2),
                "execute": (
                    capabilities[1],
                    ["preflight"],
                    "remote_mutation",
                    False,
                    1,
                ),
                "verify": (
                    capabilities[2],
                    ["execute"],
                    "read_only",
                    True,
                    2,
                ),
            }
            actual = {
                item["step_id"]: (
                    item["capability"],
                    item["depends_on"],
                    item["effect"],
                    item["idempotent"],
                    item["max_attempts"],
                )
                for item in normalized_steps
            }
            if actual != expected:
                raise WorkflowError(
                    f"{task_class} requires its exact preflight -> single-session execute -> independent verify DAG"
                )
        elif task_class == "ctf_static_artifact_review":
            expected = {
                "preflight": (
                    "ctf_static_artifact_preflight",
                    [],
                    "read_only",
                    True,
                    2,
                ),
                "analyze": (
                    "ctf_static_artifact_analysis",
                    ["preflight"],
                    "read_only",
                    True,
                    2,
                ),
                "verify": (
                    "ctf_static_artifact_verification",
                    ["analyze"],
                    "read_only",
                    True,
                    2,
                ),
            }
            actual = {
                item["step_id"]: (
                    item["capability"],
                    item["depends_on"],
                    item["effect"],
                    item["idempotent"],
                    item["max_attempts"],
                )
                for item in normalized_steps
            }
            if actual != expected:
                raise WorkflowError(
                    "Offline CTF review requires the exact preflight -> static analyze -> independent verify DAG"
                )
        elif task_class == "ctf_tunnelmadness_execution":
            expected = {
                "preflight": (
                    "ctf_tunnelmadness_preflight",
                    [],
                    "read_only",
                    True,
                    2,
                ),
                "analyze": (
                    "ctf_tunnelmadness_analysis",
                    ["preflight"],
                    "read_only",
                    True,
                    2,
                ),
                "execute": (
                    "ctf_tunnelmadness_session",
                    ["analyze"],
                    "remote_mutation",
                    False,
                    1,
                ),
                "verify": (
                    "ctf_tunnelmadness_verification",
                    ["execute"],
                    "read_only",
                    True,
                    2,
                ),
            }
            actual = {
                item["step_id"]: (
                    item["capability"],
                    item["depends_on"],
                    item["effect"],
                    item["idempotent"],
                    item["max_attempts"],
                )
                for item in normalized_steps
            }
            if actual != expected:
                raise WorkflowError(
                    "TunnelMadness requires its exact preflight -> static analyze -> single-session execute -> independent verify DAG"
                )
        elif task_class == "ctf_router_web_firmware_analysis":
            expected = {
                "preflight": (
                    "ctf_router_web_firmware_preflight",
                    [],
                    "read_only",
                    True,
                    2,
                ),
                "analyze": (
                    "ctf_router_web_firmware_analysis",
                    ["preflight"],
                    "read_only",
                    True,
                    2,
                ),
                "verify": (
                    "ctf_router_web_firmware_verification",
                    ["analyze"],
                    "read_only",
                    True,
                    2,
                ),
            }
            actual = {
                item["step_id"]: (
                    item["capability"],
                    item["depends_on"],
                    item["effect"],
                    item["idempotent"],
                    item["max_attempts"],
                )
                for item in normalized_steps
            }
            if actual != expected:
                raise WorkflowError(
                    "Router Web firmware analysis requires its exact preflight -> analyze -> independent verify DAG"
                )
        contract_digest = _sha(validated)
        scope_digest = _sha(validated["scope"])
        workflow_id = f"wf-{uuid.uuid4().hex}"
        now = _now()
        deadline = _iso(now + timedelta(seconds=deadline_seconds))
        approval_digest = _sha(
            {
                "workflow_id": workflow_id,
                "contract_sha256": contract_digest,
                "scope_sha256": scope_digest,
                "steps": normalized_steps,
                "deadline_at": deadline,
            }
        )
        approval_code = f"MYTHIC-WF-APPROVE-{approval_digest[:12].upper()}"
        with self._transaction() as connection:
            connection.execute(
                "INSERT INTO workflows(workflow_id,schema_version,task_id,task_class,contract_json,contract_sha256,scope_sha256,approval_digest,approval_code,state,created_at,updated_at,deadline_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    workflow_id,
                    WORKFLOW_SCHEMA_VERSION,
                    validated["task_id"],
                    task_class,
                    _json(validated),
                    contract_digest,
                    scope_digest,
                    approval_digest,
                    approval_code,
                    "awaiting_approval",
                    _iso(now),
                    _iso(now),
                    deadline,
                ),
            )
            for step in normalized_steps:
                connection.execute(
                    "INSERT INTO workflow_steps(workflow_id,step_id,capability,depends_on_json,effect,idempotent,max_attempts,state) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        workflow_id,
                        step["step_id"],
                        step["capability"],
                        _json(step["depends_on"]),
                        step["effect"],
                        int(step["idempotent"]),
                        step["max_attempts"],
                        "pending",
                    ),
                )
            self._event(
                connection,
                workflow_id,
                "workflow_created",
                {
                    "task_class": task_class,
                    "task_id": validated["task_id"],
                    "contract_sha256": contract_digest,
                    "scope_sha256": scope_digest,
                    "step_ids": [item["step_id"] for item in normalized_steps],
                    "deadline_at": deadline,
                },
            )
        return self.get_workflow(workflow_id)

    def approve_workflow(
        self, workflow_id: str, approval_code: str, *, confirm_authorized_lab: bool
    ) -> dict[str, Any]:
        with self._transaction() as connection:
            row = self._workflow_row(connection, workflow_id)
            if row["state"] != "awaiting_approval":
                raise WorkflowError(
                    "only an awaiting-approval workflow can be approved"
                )
            if not isinstance(approval_code, str) or not secrets.compare_digest(
                approval_code, row["approval_code"]
            ):
                raise WorkflowError("workflow approval code does not match")
            if type(confirm_authorized_lab) is not bool:
                raise WorkflowError("operator authorization attestation must be boolean")
            dispatch_binding = self._dispatch_binding(connection, workflow_id)
            remote_steps = connection.execute(
                "SELECT step_id,capability FROM workflow_steps WHERE workflow_id=? AND state='pending' AND effect='remote_mutation'",
                (workflow_id,),
            ).fetchall()
            if remote_steps and confirm_authorized_lab is not True:
                raise WorkflowError(
                    "explicit operator authorization confirmation is required for remote execution"
                )
            is_artex = [
                item
                for item in remote_steps
                if item["capability"] == "non_destructive_lab_inventory"
            ]
            is_ctf = [
                item
                for item in remote_steps
                if item["capability"]
                in {
                    "ctf_dynamic_paths_session",
                    "ctf_crypto_blessed_session",
                }
            ]
            if len(remote_steps) > 1 or (is_artex and is_ctf):
                raise WorkflowError(
                    "workflow cannot mix or duplicate external execution adapters"
                )
            if is_artex and (
                dispatch_binding is None
                or dispatch_binding.get("plan_id") is None
                or dispatch_binding.get("step_id") != is_artex[0]["step_id"]
            ):
                raise WorkflowError(
                    "ARTEX submission workflow must be bound to its exact approved plan before approval"
                )
            if is_ctf:
                contract = json.loads(row["contract_json"])
                scope = contract.get("scope", {})
                expected_profile = {
                    "ctf_dynamic_paths_session": (
                        "ctf_dynamic_paths_execution",
                        "dynamic_paths",
                    ),
                    "ctf_crypto_blessed_session": (
                        "ctf_crypto_blessed_execution",
                        "crypto_blessed",
                    ),
                }[is_ctf[0]["capability"]]
                try:
                    contract_endpoint = endpoint_from_contract(
                        contract.get("inputs", {})
                    )
                except (CTFInstanceError, TypeError) as exc:
                    raise WorkflowError(
                        "CTF workflow has an invalid operator-pinned endpoint"
                    ) from exc
                if (
                    row["task_class"] != expected_profile[0]
                    or scope.get("kind") != "operator_spawned_ctf_instance"
                    or scope.get("automatic_retry") is not False
                    or scope.get("connections") != 1
                    or scope.get("endpoint") != contract_endpoint
                    or scope.get("challenge_id") != expected_profile[1]
                    or is_ctf[0]["step_id"] != "execute"
                ):
                    raise WorkflowError(
                        "CTF execution is not bound to its exact immutable challenge profile and scope"
                    )
            self._set_workflow_state(connection, workflow_id, "ready")
            self._event(
                connection,
                workflow_id,
                "operator_approved",
                {
                    "approval_digest": row["approval_digest"],
                    "authorization_attested": True,
                    "dispatch_binding": dispatch_binding,
                },
            )
        return self.get_workflow(workflow_id)

    def bind_dispatch_plan(
        self,
        workflow_id: str,
        step_id: str,
        *,
        plan_id: str,
        plan_approval_digest: str,
        company_name: str,
        target: str,
        task_name: str,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        """Bind the workflow to one exact preview before operator approval."""
        if not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id):
            raise WorkflowError("dispatch plan ID must be MYTHIC-generated")
        if not isinstance(plan_approval_digest, str) or not re.fullmatch(
            r"[0-9a-f]{64}", plan_approval_digest
        ):
            raise WorkflowError("dispatch plan approval digest is malformed")
        try:
            address = ipaddress.ip_address(target)
        except ValueError as exc:
            raise WorkflowError(
                "dispatch target is not a single private IPv4 address"
            ) from exc
        if (
            not isinstance(address, ipaddress.IPv4Address)
            or not address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or str(address) != target
            or not any(
                address in ipaddress.ip_network(network)
                for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            )
        ):
            raise WorkflowError("dispatch target is not a single private IPv4 address")
        if (
            not isinstance(task_name, str)
            or not task_name.strip()
            or len(task_name) > 80
            or any(ord(char) < 32 or ord(char) == 127 for char in task_name)
        ):
            raise WorkflowError("dispatch task name is malformed")
        if company_name != f"MYTHIC-LAB-{plan_id[5:]}" or not isinstance(
            company_name, str
        ):
            raise WorkflowError(
                "dispatch company identity must be derived from the exact plan ID"
            )
        if type(timeout_seconds) is not int or not 60 <= timeout_seconds <= 3600:
            raise WorkflowError("dispatch timeout must be 60-3600 seconds")
        binding = {
            "step_id": step_id,
            "plan_id": plan_id,
            "plan_approval_digest": plan_approval_digest,
            "company_name": company_name,
            "target": target,
            "task_name": task_name,
            "timeout_seconds": timeout_seconds,
        }
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            if workflow["state"] != "awaiting_approval":
                raise WorkflowError(
                    "a dispatch plan can only be bound before workflow approval"
                )
            step = self._step_row(connection, workflow_id, step_id)
            if (
                step["state"] != "pending"
                or step["effect"] != "remote_mutation"
                or step["capability"] != "non_destructive_lab_inventory"
            ):
                raise WorkflowError(
                    "dispatch binding requires the pending ARTEX submission step"
                )
            contract = json.loads(workflow["contract_json"])
            if contract.get("scope", {}).get("target") != target:
                raise WorkflowError(
                    "dispatch target differs from the immutable workflow scope"
                )
            existing = self._dispatch_binding(connection, workflow_id)
            if existing is not None:
                if existing != binding:
                    raise WorkflowError(
                        "workflow is already bound to a different ARTEX plan"
                    )
            else:
                try:
                    connection.execute(
                        "INSERT INTO workflow_plan_bindings(plan_id,workflow_id,step_id,binding_json,created_at) VALUES(?,?,?,?,?)",
                        (plan_id, workflow_id, step_id, _json(binding), _iso(_now())),
                    )
                except sqlite3.IntegrityError as exc:
                    raise WorkflowError(
                        "ARTEX plan is already reserved by another workflow"
                    ) from exc
                self._event(
                    connection,
                    workflow_id,
                    "dispatch_plan_bound",
                    binding,
                    step_id,
                )
        return self.get_workflow(workflow_id)

    def dispatch_binding(self, workflow_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as connection:
            self._workflow_row(connection, workflow_id)
            return self._dispatch_binding(connection, workflow_id)

    def find_workflow_for_plan(self, plan_id: str) -> str | None:
        if not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id):
            raise WorkflowError("dispatch plan ID must be MYTHIC-generated")
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT workflow_id FROM workflow_plan_bindings WHERE plan_id=?",
                (plan_id,),
            ).fetchone()
            if row is None:
                return None
            workflow_id = row["workflow_id"]
            self._workflow_row(connection, workflow_id)
            binding = self._dispatch_binding(connection, workflow_id)
            if binding is None or binding["plan_id"] != plan_id:
                raise WorkflowError(
                    "ARTEX plan reservation differs from its audit receipt"
                )
            return workflow_id

    def task_contract(self, workflow_id: str) -> dict[str, Any]:
        """Return the validated immutable task contract for integration checks."""
        with closing(self._connect()) as connection:
            workflow = self._workflow_row(connection, workflow_id)
            return validate_task_envelope(json.loads(workflow["contract_json"]))

    def record_component_handoff(
        self,
        workflow_id: str,
        source_component: str,
        destination_component: str,
        *,
        artifact_sha256: str,
        artifact_kind: str,
        trust_state: str,
        step_id: str | None = None,
    ) -> dict[str, Any]:
        """Persist a typed, content-addressed handoff between registered components."""
        if (
            not isinstance(source_component, str)
            or not isinstance(destination_component, str)
            or source_component not in COMPONENT_IDS
            or destination_component not in COMPONENT_IDS
            or source_component == destination_component
        ):
            raise WorkflowError(
                "component handoff source/destination is not a registered cross-component route"
            )
        if not isinstance(artifact_sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", artifact_sha256
        ):
            raise WorkflowError(
                "component handoff requires a SHA-256 artifact reference"
            )
        if (
            not isinstance(artifact_kind, str)
            or not isinstance(trust_state, str)
            or artifact_kind not in HANDOFF_ARTIFACT_KINDS
            or trust_state not in HANDOFF_TRUST_STATES
        ):
            raise WorkflowError(
                "component handoff artifact kind or trust state is not registered"
            )
        if (
            trust_state == "independently_verified"
            and source_component != "completion_verifier"
        ):
            raise WorkflowError(
                "only the independent completion verifier may emit verified handoffs"
            )
        expected_trust = HANDOFF_ROUTES.get((source_component, destination_component))
        if expected_trust != trust_state:
            raise WorkflowError(
                "component handoff route or trust transition is not registered"
            )
        payload = {
            "schema_version": 1,
            "source_component": source_component,
            "destination_component": destination_component,
            "artifact_kind": artifact_kind,
            "artifact_sha256": artifact_sha256,
            "trust_state": trust_state,
        }
        if step_id is not None:
            payload["step_id"] = step_id
        with self._transaction() as connection:
            self._workflow_row(connection, workflow_id)
            if step_id is not None:
                step = self._step_row(connection, workflow_id, step_id)
                if step["state"] != "succeeded":
                    raise WorkflowError(
                        "component handoff requires a successfully completed workflow step"
                    )
                rows = connection.execute(
                    "SELECT event_type,payload_json FROM workflow_events WHERE workflow_id=? AND step_id=? AND event_type IN ('step_succeeded','step_reconciled') ORDER BY event_id DESC LIMIT 1",
                    (workflow_id, step_id),
                ).fetchall()
                if len(rows) != 1:
                    raise WorkflowError(
                        "component handoff has no successful step receipt"
                    )
                step_payload = json.loads(rows[0]["payload_json"])
                if rows[0]["event_type"] == "step_reconciled" and step_payload.get("outcome") != "succeeded":
                    raise WorkflowError(
                        "component handoff reconciliation event does not record a successful outcome"
                    )
                receipt = step_payload.get("receipt")
                if not isinstance(receipt, dict):
                    raise WorkflowError("component handoff step receipt is malformed")
                if source_component == "intake":
                    valid_source = (
                        step_id == "preflight"
                        and receipt.get("output_sha256") == artifact_sha256
                    )
                elif source_component in {
                    "dynamic_paths_adapter",
                    "crypto_blessed_adapter",
                    "router_web_firmware_adapter",
                    "tunnelmadness_adapter",
                    "ctf_static_artifact_adapter",
                    "python_source_review_adapter",
                }:
                    expected_adapter = {
                        "dynamic_paths_adapter": "ctf_dynamic_paths_session",
                        "crypto_blessed_adapter": "ctf_crypto_blessed_session",
                        "router_web_firmware_adapter": "ctf_router_web_firmware_analysis",
                        "tunnelmadness_adapter": "ctf_tunnelmadness_session",
                        "ctf_static_artifact_adapter": "ctf_static_artifact_analysis",
                        "python_source_review_adapter": "python_project_static_review_analysis",
                    }[source_component]
                    valid_source = (
                        step_id
                        == (
                            "analyze"
                            if source_component in {
                                "router_web_firmware_adapter",
                                "ctf_static_artifact_adapter",
                                "python_source_review_adapter",
                            }
                            else "execute"
                        )
                        and receipt.get("adapter_id") == expected_adapter
                        and receipt.get("report_sha256", receipt.get("output_sha256"))
                        == artifact_sha256
                    )
                elif source_component == "completion_verifier":
                    valid_source = (
                        step_id == "verify"
                        and receipt.get("adapter_id")
                        in {
                            "ctf_dynamic_paths_verification",
                            "ctf_crypto_blessed_verification",
                            "ctf_router_web_firmware_verification",
                            "ctf_tunnelmadness_verification",
                            "ctf_static_artifact_verification",
                            "python_project_static_review_verification",
                        }
                        and receipt.get("source_artifact_sha256") == artifact_sha256
                    )
                elif source_component == "mythic_orchestrator":
                    valid_source = (
                        step_id == "dispatch"
                        and receipt.get("verification_sha256") == artifact_sha256
                    )
                elif source_component == "artex_adapter":
                    valid_source = (
                        step_id == "dispatch"
                        and receipt.get("verification_sha256") == artifact_sha256
                        and receipt.get("target_gate") is True
                        and receipt.get("turbo") is False
                    )
                else:
                    valid_source = False
                if not valid_source:
                    raise WorkflowError(
                        "component handoff digest or source identity does not match its completed step receipt"
                    )
            elif source_component == "completion_verifier":
                rows = connection.execute(
                    "SELECT payload_json FROM workflow_events WHERE workflow_id=? AND event_type='completion_verification_recorded' ORDER BY event_id",
                    (workflow_id,),
                ).fetchall()
                valid_source = (
                    step_id is None
                    and artifact_kind == "verified_completion_report"
                    and len(rows) == 1
                    and json.loads(rows[0]["payload_json"]).get("report_sha256") == artifact_sha256
                )
                if not valid_source:
                    raise WorkflowError(
                        "verified completion handoff is not backed by the exact workflow verifier attestation"
                    )
            elif source_component in {"openmythos", "nariq"}:
                binding = self._dispatch_binding(connection, workflow_id)
                if binding is None:
                    raise WorkflowError(
                        "model advisory handoff must bind to the workflow's persisted ARTEX plan"
                    )
                from .unified_orchestrator import load_plan

                plan = load_plan(binding["plan_id"])
                advisory = plan.get(source_component)
                if not isinstance(advisory, dict) or _sha(advisory) != artifact_sha256:
                    raise WorkflowError(
                        "model advisory handoff digest does not match the persisted plan assessment"
                    )
            elif source_component == "execution_telemetry":
                from .execution_telemetry import (
                    _has_link_component,
                    default_telemetry_path,
                )

                artifact_path = (
                    default_telemetry_path().parent
                    / "artifacts"
                    / "sha256"
                    / f"{artifact_sha256}.json"
                )
                if _has_link_component(artifact_path) or not artifact_path.is_file():
                    raise WorkflowError(
                        "telemetry handoff must reference a preserved content-addressed summary"
                    )
                raw_artifact = artifact_path.read_bytes()
                if hashlib.sha256(raw_artifact).hexdigest() != artifact_sha256:
                    raise WorkflowError(
                        "telemetry summary artifact hash does not match its reference"
                    )
                try:
                    summary = json.loads(raw_artifact)
                except json.JSONDecodeError as exc:
                    raise WorkflowError(
                        "telemetry summary artifact is not valid JSON"
                    ) from exc
                summary_body = (
                    {
                        key: value
                        for key, value in summary.items()
                        if key != "summary_sha256"
                    }
                    if isinstance(summary, dict)
                    else None
                )
                if (
                    not isinstance(summary, dict)
                    or summary.get("workflow_id") != workflow_id
                    or type(summary.get("selected_event_count")) is not int
                    or summary["selected_event_count"] < 1
                    or summary["selected_event_count"] > summary.get("event_count", 0)
                    or summary.get("adaptive_decision_eligible") is not False
                    or not isinstance(summary.get("summary_sha256"), str)
                    or _sha(summary_body) != summary.get("summary_sha256")
                ):
                    raise WorkflowError(
                        "telemetry summary does not prove workflow-bound observations"
                    )
            else:
                raise WorkflowError(
                    "this component handoff requires a completed workflow step receipt or a validated persisted source artifact"
                )
            self._event(
                connection,
                workflow_id,
                "component_handoff_recorded",
                payload,
                step_id,
            )
        return payload

    def claim_step(self, workflow_id: str, step_id: str) -> dict[str, Any]:
        expired = False
        claim: dict[str, Any] | None = None
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            expired = self._check_deadline(connection, workflow)
            if not expired:
                workflow = self._workflow_row(connection, workflow_id)
                if workflow["state"] not in {"ready", "running"}:
                    raise WorkflowError(
                        f"workflow state {workflow['state']} does not permit claims"
                    )
                if not self._has_current_approval(connection, workflow):
                    raise WorkflowError(
                        "workflow has no approval receipt for its current graph"
                    )
                if self._has_cancellation_request(connection, workflow_id):
                    raise WorkflowError("workflow has a durable cancellation request")
                blocked = connection.execute(
                    "SELECT 1 FROM workflow_steps WHERE workflow_id=? AND state IN ('failed','cancelled','interrupted_unknown') LIMIT 1",
                    (workflow_id,),
                ).fetchone()
                if blocked:
                    raise WorkflowError(
                        "workflow contains a failed, cancelled, or uncertain step"
                    )
                running_count = connection.execute(
                    "SELECT COUNT(*) FROM workflow_steps WHERE workflow_id=? AND state='running'",
                    (workflow_id,),
                ).fetchone()[0]
                if running_count >= MAX_CONCURRENT_STEPS:
                    raise WorkflowError("workflow reached its concurrent-step ceiling")
                step = self._step_row(connection, workflow_id, step_id)
                if step["state"] != "pending":
                    raise WorkflowError(f"step state {step['state']} is not claimable")
                if step["not_before_at"]:
                    retry_at = datetime.fromisoformat(step["not_before_at"])
                    if _now() < retry_at:
                        raise WorkflowError(
                            f"step retry is delayed until {step['not_before_at']}"
                        )
                dependencies = json.loads(step["depends_on_json"])
                for dependency in dependencies:
                    dep = self._step_row(connection, workflow_id, dependency)
                    if dep["state"] != "succeeded":
                        raise WorkflowError("step dependencies have not all succeeded")
                attempt = step["attempt_count"] + 1
                if attempt > step["max_attempts"]:
                    raise WorkflowError("step attempt ceiling has been reached")
                token = secrets.token_urlsafe(32)
                idem = f"{workflow_id}:{step_id}:{attempt}"
                now = _iso(_now())
                connection.execute(
                    "UPDATE workflow_steps SET state='running',attempt_count=?,lease_token=?,idempotency_key=?,heartbeat_at=?,not_before_at=NULL,error_code=NULL WHERE workflow_id=? AND step_id=? AND state='pending'",
                    (attempt, token, idem, now, workflow_id, step_id),
                )
                self._set_workflow_state(connection, workflow_id, "running")
                self._event(
                    connection,
                    workflow_id,
                    "step_claimed",
                    {
                        "attempt": attempt,
                        "idempotency_key": idem,
                        "effect": step["effect"],
                        "capability": step["capability"],
                    },
                    step_id,
                )
                claim = {
                    "workflow_id": workflow_id,
                    "step_id": step_id,
                    "attempt": attempt,
                    "lease_token": token,
                    "idempotency_key": idem,
                }
        if expired:
            raise WorkflowError("workflow deadline has passed; no new step may start")
        assert claim is not None
        return claim

    def assert_dispatch_claim(
        self,
        workflow_id: str,
        step_id: str,
        lease_token: str,
        expected_binding: dict[str, Any],
    ) -> bool:
        """Revalidate the live, approved workflow lease immediately before ARTEX POSTs."""
        expired = False
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            expired = self._check_deadline(connection, workflow)
            if not expired:
                workflow = self._workflow_row(connection, workflow_id)
                step = self._step_row(connection, workflow_id, step_id)
                self._check_lease(step, lease_token)
                binding = self._dispatch_binding(connection, workflow_id)
                if (
                    workflow["state"] not in {"ready", "running"}
                    or self._has_cancellation_request(connection, workflow_id)
                    or not self._has_current_approval(connection, workflow)
                    or step["effect"] != "remote_mutation"
                    or step["capability"] != "non_destructive_lab_inventory"
                    or binding is None
                    or binding != expected_binding
                ):
                    raise WorkflowError(
                        "ARTEX dispatch is not backed by the current approved workflow lease and exact plan binding"
                    )
        if expired:
            raise WorkflowError("workflow deadline expired before ARTEX dispatch")
        return True

    def record_dispatch_intent(
        self,
        workflow_id: str,
        step_id: str,
        lease_token: str,
        expected_binding: dict[str, Any],
    ) -> bool:
        """Commit a write-ahead no-replay intent before the ARTEX marker or POST.

        Once this receipt exists, recovery must never release this claim for
        another submission, even if the filesystem marker or mutable plan file
        later disappears. A crash immediately after this commit may leave a
        false-positive uncertain submission; that is preferable to duplicate
        remote mutation.
        """
        expired = False
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            expired = self._check_deadline(connection, workflow)
            if not expired:
                workflow = self._workflow_row(connection, workflow_id)
                step = self._step_row(connection, workflow_id, step_id)
                self._check_lease(step, lease_token)
                binding = self._dispatch_binding(connection, workflow_id)
                if (
                    workflow["state"] not in {"ready", "running"}
                    or self._has_cancellation_request(connection, workflow_id)
                    or not self._has_current_approval(connection, workflow)
                    or step["effect"] != "remote_mutation"
                    or step["capability"] != "non_destructive_lab_inventory"
                    or step["attempt_count"] != 1
                    or binding is None
                    or binding != expected_binding
                ):
                    raise WorkflowError(
                        "ARTEX dispatch intent is not backed by the current approved workflow lease and exact plan binding"
                    )
                existing = connection.execute(
                    "SELECT payload_json FROM workflow_events WHERE workflow_id=? AND event_type='artex_dispatch_intent_committed'",
                    (workflow_id,),
                ).fetchall()
                if existing:
                    raise WorkflowError(
                        "ARTEX dispatch intent already exists; this plan must never be submitted again"
                    )
                self._event(
                    connection,
                    workflow_id,
                    "artex_dispatch_intent_committed",
                    {
                        "step_id": step_id,
                        "plan_id": binding["plan_id"],
                        "plan_approval_digest": binding["plan_approval_digest"],
                        "binding_sha256": _sha(binding),
                        "attempt": step["attempt_count"],
                        "idempotency_key": step["idempotency_key"],
                        "no_replay": True,
                    },
                    step_id,
                )
        if expired:
            raise WorkflowError(
                "workflow deadline expired before ARTEX dispatch intent"
            )
        return True

    def record_ctf_run_binding(
        self,
        workflow_id: str,
        step_id: str,
        lease_token: str,
        *,
        run_id: str,
        plan_sha256: str,
        endpoint: dict[str, Any],
    ) -> dict[str, Any]:
        """Persist the CTF run identity before the first network connection."""
        if (
            step_id != "execute"
            or not isinstance(plan_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", plan_sha256)
        ):
            raise WorkflowError(
                "CTF run binding is malformed or outside the pinned challenge scope"
            )
        expired = False
        payload: dict[str, Any] | None = None
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            expired = self._check_deadline(connection, workflow)
            if not expired:
                workflow = self._workflow_row(connection, workflow_id)
                step = self._step_row(connection, workflow_id, step_id)
                self._check_lease(step, lease_token)
                contract = json.loads(workflow["contract_json"])
                profile = {
                    "ctf_dynamic_paths_execution": (
                        "ctf_dynamic_paths_session",
                        "dp-[0-9a-f]{32}",
                    ),
                    "ctf_crypto_blessed_execution": (
                        "ctf_crypto_blessed_session",
                        "ctf-[0-9a-f]{32}",
                    ),
                    "ctf_tunnelmadness_execution": (
                        "ctf_tunnelmadness_session",
                        "tm-[0-9a-f]{32}",
                    ),
                }.get(workflow["task_class"])
                expected_endpoint = contract.get("scope", {}).get("endpoint")
                try:
                    normalized_host, normalized_port = validate_ctf_endpoint(
                        expected_endpoint.get("host")
                        if isinstance(expected_endpoint, dict)
                        else None,
                        expected_endpoint.get("port")
                        if isinstance(expected_endpoint, dict)
                        else None,
                    )
                    valid_endpoint = expected_endpoint == {
                        "host": normalized_host,
                        "port": normalized_port,
                        "protocol": "TCP",
                    }
                except CTFInstanceError:
                    valid_endpoint = False
                if (
                    workflow["state"] not in {"ready", "running"}
                    or profile is None
                    or not re.fullmatch(profile[1], run_id)
                    or step["capability"] != profile[0]
                    or step["effect"] != "remote_mutation"
                    or step["attempt_count"] != 1
                    or not valid_endpoint
                    or endpoint != expected_endpoint
                    or self._has_cancellation_request(connection, workflow_id)
                    or not self._has_current_approval(connection, workflow)
                ):
                    raise WorkflowError(
                        "CTF run identity is not backed by the current approved lease and scope"
                    )
                existing = connection.execute(
                    "SELECT 1 FROM workflow_events WHERE workflow_id=? AND event_type='ctf_run_bound'",
                    (workflow_id,),
                ).fetchone()
                if existing:
                    raise WorkflowError(
                        "a CTF run is already bound; this workflow cannot start another session"
                    )
                payload = {
                    "step_id": step_id,
                    "run_id": run_id,
                    "plan_sha256": plan_sha256,
                    "endpoint": endpoint,
                    "attempt": 1,
                    "no_replay": True,
                }
                self._event(connection, workflow_id, "ctf_run_bound", payload, step_id)
        if expired:
            raise WorkflowError("workflow deadline expired before CTF session binding")
        assert payload is not None
        return payload

    def ctf_run_binding(self, workflow_id: str) -> dict[str, Any] | None:
        matches = [
            item
            for item in self.events(workflow_id)
            if item["event_type"] == "ctf_run_bound"
        ]
        if len(matches) > 1:
            raise WorkflowError("workflow contains conflicting CTF run bindings")
        if not matches:
            return None
        payload = matches[0]["payload"]
        if (
            not isinstance(payload, dict)
            or payload.get("step_id") != "execute"
            or not isinstance(payload.get("run_id"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", str(payload.get("plan_sha256", "")))
            or payload.get("no_replay") is not True
        ):
            raise WorkflowError("persisted CTF run binding is malformed")
        workflow = self.get_workflow(workflow_id)
        profile = {
            "ctf_dynamic_paths_execution": ("dp-[0-9a-f]{32}",),
            "ctf_crypto_blessed_execution": ("ctf-[0-9a-f]{32}",),
            "ctf_tunnelmadness_execution": ("tm-[0-9a-f]{32}",),
        }.get(workflow["task_class"])
        contract = self.task_contract(workflow_id)
        expected_endpoint = contract.get("scope", {}).get("endpoint")
        if (
            profile is None
            or not re.fullmatch(profile[0], payload["run_id"])
            or payload.get("endpoint") != expected_endpoint
        ):
            raise WorkflowError(
                "persisted CTF run binding does not match its registered profile"
            )
        return payload

    def dispatch_intent_recorded(self, workflow_id: str) -> bool:
        """Verify and report whether the write-ahead ARTEX no-replay intent exists."""
        with closing(self._connect()) as connection:
            self._workflow_row(connection, workflow_id)
            binding = self._dispatch_binding(connection, workflow_id)
            rows = connection.execute(
                "SELECT step_id,payload_json FROM workflow_events WHERE workflow_id=? AND event_type='artex_dispatch_intent_committed' ORDER BY event_id",
                (workflow_id,),
            ).fetchall()
            if not rows:
                return False
            if len(rows) != 1 or binding is None:
                raise WorkflowError("ARTEX dispatch intent history is conflicting")
            try:
                payload = json.loads(rows[0]["payload_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise WorkflowError(
                    "ARTEX dispatch intent receipt is malformed"
                ) from exc
            expected = {
                "step_id": binding["step_id"],
                "plan_id": binding["plan_id"],
                "plan_approval_digest": binding["plan_approval_digest"],
                "binding_sha256": _sha(binding),
                "attempt": 1,
                "idempotency_key": f"{workflow_id}:{binding['step_id']}:1",
                "no_replay": True,
            }
            if rows[0]["step_id"] != binding["step_id"] or payload != expected:
                raise WorkflowError(
                    "ARTEX dispatch intent differs from its immutable plan binding"
                )
            return True

    def release_unstarted_step(
        self,
        workflow_id: str,
        step_id: str,
        *,
        no_remote_mutation_confirmed: bool,
        previous_process_stopped: bool,
        lease_token: str | None = None,
        reason: str,
    ) -> dict[str, Any]:
        """Return an ARTEX claim to pending only when the durable marker is absent.

        The bridge is responsible for proving that the plan remains pre-dispatch
        and the one-shot marker does not exist. The explicit attestations and
        append-only release event make this exceptional path auditable.
        """
        if (
            no_remote_mutation_confirmed is not True
            or previous_process_stopped is not True
        ):
            raise WorkflowError(
                "releasing a remote-mutation claim requires confirmation that no remote request started and the prior process stopped"
            )
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 160:
            raise WorkflowError("release reason must contain 1-160 characters")
        safe_reason = redact_text(reason.strip())[:160]
        expired = False
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            step = self._step_row(connection, workflow_id, step_id)
            if step["state"] == "running":
                if not isinstance(lease_token, str):
                    raise WorkflowError(
                        "a running step release requires its lease token"
                    )
                self._check_lease(step, lease_token)
            elif step["state"] != "interrupted_unknown":
                raise WorkflowError(
                    "only a running or interrupted ARTEX step can be released"
                )
            binding = self._dispatch_binding(connection, workflow_id)
            if (
                step["effect"] != "remote_mutation"
                or step["capability"] != "non_destructive_lab_inventory"
                or step["attempt_count"] != 1
                or binding is None
                or binding["step_id"] != step_id
                or not self._has_current_approval(connection, workflow)
                or self._has_cancellation_request(connection, workflow_id)
                or connection.execute(
                    "SELECT 1 FROM workflow_events WHERE workflow_id=? AND event_type='artex_dispatch_intent_committed' LIMIT 1",
                    (workflow_id,),
                ).fetchone()
            ):
                raise WorkflowError(
                    "only an approved ARTEX submission with no durable dispatch intent can be released before its remote effect"
                )
            expired = self._check_deadline(connection, workflow)
            if not expired:
                connection.execute(
                    "UPDATE workflow_steps SET state='pending',attempt_count=0,lease_token=NULL,idempotency_key=NULL,heartbeat_at=NULL,not_before_at=NULL,error_code=NULL WHERE workflow_id=? AND step_id=?",
                    (workflow_id, step_id),
                )
                self._set_workflow_state(connection, workflow_id, "ready")
                self._event(
                    connection,
                    workflow_id,
                    "step_released_before_remote_effect",
                    {
                        "previous_attempt": step["attempt_count"],
                        "no_remote_mutation_confirmed": True,
                        "previous_process_stopped": True,
                        "reason": safe_reason,
                    },
                    step_id,
                )
        if expired:
            raise WorkflowError(
                "workflow deadline expired; an unstarted step cannot be retried"
            )
        return self.get_workflow(workflow_id)

    def release_unstarted_ctf_step(
        self, workflow_id: str, step_id: str, lease_token: str, *, reason: str
    ) -> dict[str, Any]:
        """Release a CTF claim only when its write-ahead network marker is absent."""
        if step_id != "execute" or not isinstance(reason, str) or not reason.strip() or len(reason) > 160:
            raise WorkflowError("CTF pre-network release parameters are invalid")
        safe_reason = redact_text(reason.strip())[:160]
        expired = False
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            step = self._step_row(connection, workflow_id, step_id)
            self._check_lease(step, lease_token)
            expired = self._check_deadline(connection, workflow)
            contract = json.loads(workflow["contract_json"])
            marker = connection.execute(
                "SELECT 1 FROM workflow_events WHERE workflow_id=? AND event_type='ctf_run_bound' LIMIT 1",
                (workflow_id,),
            ).fetchone()
            if (
                expired
                or workflow["task_class"] != "ctf_tunnelmadness_execution"
                or step["state"] != "running"
                or step["effect"] != "remote_mutation"
                or step["capability"] != "ctf_tunnelmadness_session"
                or step["attempt_count"] != 1
                or marker is not None
                or contract.get("scope", {}).get("connections") != 1
                or self._has_cancellation_request(connection, workflow_id)
                or not self._has_current_approval(connection, workflow)
            ):
                raise WorkflowError("CTF claim cannot be released; pre-network safety checks failed")
            connection.execute(
                "UPDATE workflow_steps SET state='pending',attempt_count=0,lease_token=NULL,idempotency_key=NULL,heartbeat_at=NULL,not_before_at=NULL,error_code=NULL WHERE workflow_id=? AND step_id=?",
                (workflow_id, step_id),
            )
            self._set_workflow_state(connection, workflow_id, "ready")
            self._event(
                connection, workflow_id, "step_released_before_remote_effect",
                {
                    "previous_attempt": step["attempt_count"],
                    "no_remote_mutation_confirmed": True,
                    "previous_process_stopped": True,
                    "write_ahead_marker_absent": True,
                    "reason": safe_reason,
                }, step_id,
            )
        if expired:
            raise WorkflowError("workflow deadline expired before CTF session start")
        return self.get_workflow(workflow_id)

    def heartbeat(self, workflow_id: str, step_id: str, lease_token: str) -> None:
        expired = False
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            if workflow[
                "state"
            ] == "cancellation_requested" or self._has_cancellation_request(
                connection, workflow_id
            ):
                raise WorkflowError("workflow cancellation has been requested")
            expired = self._check_deadline(connection, workflow)
            if not expired:
                step = self._step_row(connection, workflow_id, step_id)
                self._check_lease(step, lease_token)
                connection.execute(
                    "UPDATE workflow_steps SET heartbeat_at=? WHERE workflow_id=? AND step_id=?",
                    (_iso(_now()), workflow_id, step_id),
                )
                self._event(
                    connection,
                    workflow_id,
                    "step_heartbeat",
                    {"attempt": step["attempt_count"]},
                    step_id,
                )
        if expired:
            raise WorkflowError(
                "workflow deadline has passed; worker must stop and reconcile"
            )

    def complete_step(
        self,
        workflow_id: str,
        step_id: str,
        lease_token: str,
        *,
        output_sha256: str,
        receipt: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(output_sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", output_sha256
        ):
            raise WorkflowError("completion requires a lowercase SHA-256 output digest")
        expired = False
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            step = self._step_row(connection, workflow_id, step_id)
            self._check_lease(step, lease_token)
            normalized_receipt = (
                self._validate_ctf_execution_receipt(receipt, output_sha256)
                if step["capability"]
                in {
                    "ctf_dynamic_paths_session",
                    "ctf_crypto_blessed_session",
                    "ctf_tunnelmadness_session",
                }
                else self._validate_dispatch_receipt(receipt)
                if step["effect"] == "remote_mutation"
                else self._validate_local_step_receipt(receipt, output_sha256)
            )
            if (
                step["effect"] != "remote_mutation"
                and step["capability"]
                in {
                    "ctf_dynamic_paths_preflight",
                    "ctf_dynamic_paths_verification",
                    "ctf_crypto_blessed_preflight",
                    "ctf_crypto_blessed_verification",
                    "ctf_router_web_firmware_preflight",
                    "ctf_router_web_firmware_analysis",
                    "ctf_router_web_firmware_verification",
                    "ctf_tunnelmadness_preflight",
                    "ctf_tunnelmadness_analysis",
                    "ctf_tunnelmadness_verification",
                    "ctf_static_artifact_preflight",
                    "ctf_static_artifact_analysis",
                    "ctf_static_artifact_verification",
                }
                and (
                    normalized_receipt is None
                    or normalized_receipt.get("adapter_id") != step["capability"]
                )
            ):
                raise WorkflowError(
                    "CTF local receipt does not match the claimed capability"
                )
            if workflow[
                "state"
            ] == "cancellation_requested" or self._has_cancellation_request(
                connection, workflow_id
            ):
                raise WorkflowError(
                    "cancelled workflow cannot accept a success receipt"
                )
            expired = self._check_deadline(connection, workflow)
            if not expired:
                if step["effect"] == "remote_mutation":
                    if step["capability"] == "non_destructive_lab_inventory":
                        binding = self._dispatch_binding(connection, workflow_id)
                        if (
                            binding is None
                            or binding["step_id"] != step_id
                            or normalized_receipt is None
                            or normalized_receipt["plan_id"] != binding["plan_id"]
                            or normalized_receipt["plan_approval_digest"]
                            != binding["plan_approval_digest"]
                            or normalized_receipt["company_name"]
                            != binding["company_name"]
                            or normalized_receipt["target"] != binding["target"]
                            or normalized_receipt["task_name"] != binding["task_name"]
                            or normalized_receipt["verification_sha256"]
                            != output_sha256
                        ):
                            raise WorkflowError(
                                "remote ARTEX mutation requires a matching verified submission receipt"
                            )
                    elif step["capability"] in {
                        "ctf_dynamic_paths_session",
                        "ctf_crypto_blessed_session",
                        "ctf_tunnelmadness_session",
                    }:
                        contract = json.loads(workflow["contract_json"])
                        scope = contract.get("scope", {})
                        run_rows = connection.execute(
                            "SELECT payload_json FROM workflow_events WHERE workflow_id=? AND event_type='ctf_run_bound' ORDER BY event_id",
                            (workflow_id,),
                        ).fetchall()
                        run_binding = (
                            json.loads(run_rows[0]["payload_json"])
                            if len(run_rows) == 1
                            else None
                        )
                        if (
                            workflow["task_class"]
                            not in {
                                "ctf_dynamic_paths_execution",
                                "ctf_crypto_blessed_execution",
                                "ctf_tunnelmadness_execution",
                            }
                            or step_id != "execute"
                            or normalized_receipt is None
                            or normalized_receipt["workflow_id"] != workflow_id
                            or normalized_receipt["challenge_id"]
                            != scope.get("challenge_id")
                            or normalized_receipt["endpoint"] != scope.get("endpoint")
                            or normalized_receipt["status"] != "completed_verified"
                            or normalized_receipt["output_sha256"] != output_sha256
                            or not isinstance(run_binding, dict)
                            or normalized_receipt["run_id"] != run_binding.get("run_id")
                            or run_binding.get("endpoint") != scope.get("endpoint")
                        ):
                            raise WorkflowError(
                                "CTF session receipt does not match the immutable task scope and verified result"
                            )
                    else:
                        raise WorkflowError("unregistered remote mutation capability")
                connection.execute(
                    "UPDATE workflow_steps SET state='succeeded',output_sha256=?,lease_token=NULL,error_code=NULL WHERE workflow_id=? AND step_id=?",
                    (output_sha256, workflow_id, step_id),
                )
                self._event(
                    connection,
                    workflow_id,
                    "step_succeeded",
                    {
                        "attempt": step["attempt_count"],
                        "output_sha256": output_sha256,
                        "receipt": normalized_receipt,
                    },
                    step_id,
                )
                self._refresh_state(connection, workflow_id)
        if expired:
            raise WorkflowError(
                "workflow deadline has passed; reconcile the running step"
            )
        return self.get_workflow(workflow_id)

    def fail_step(
        self,
        workflow_id: str,
        step_id: str,
        lease_token: str,
        *,
        error_code: str,
        retryable: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(error_code, str) or not re.fullmatch(
            r"[a-z][a-z0-9_]{0,63}", error_code
        ):
            raise WorkflowError("error_code must be a short normalized category")
        if type(retryable) is not bool:
            raise WorkflowError("retryable must be a boolean")
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            step = self._step_row(connection, workflow_id, step_id)
            self._check_lease(step, lease_token)
            expired = self._check_deadline(connection, workflow)
            workflow = self._workflow_row(connection, workflow_id)
            can_retry = (
                retryable
                and not expired
                and step["effect"] in {"none", "read_only"}
                and step["idempotent"] == 1
                and step["attempt_count"] < step["max_attempts"]
                and workflow["state"] != "cancellation_requested"
            )
            local_cancelled = step["effect"] != "remote_mutation" and (
                workflow["state"] == "cancellation_requested"
                or workflow["cancel_reason"] == "deadline exceeded"
                or self._has_cancellation_request(connection, workflow_id)
            )
            next_state = (
                "pending"
                if can_retry
                else "interrupted_unknown"
                if step["effect"] == "remote_mutation"
                else "cancelled"
                if local_cancelled
                else "failed"
            )
            retry_delay = (
                min(
                    RETRY_BACKOFF_BASE_SECONDS * (2 ** (step["attempt_count"] - 1)),
                    RETRY_BACKOFF_MAX_SECONDS,
                )
                if can_retry
                else None
            )
            next_attempt_at = (
                _iso(_now() + timedelta(seconds=retry_delay))
                if retry_delay is not None
                else None
            )
            connection.execute(
                "UPDATE workflow_steps SET state=?,lease_token=NULL,error_code=?,not_before_at=? WHERE workflow_id=? AND step_id=?",
                (next_state, error_code, next_attempt_at, workflow_id, step_id),
            )
            event_type = (
                "step_retry_scheduled"
                if can_retry
                else "step_interrupted_unknown"
                if next_state == "interrupted_unknown"
                else "step_cancelled"
                if next_state == "cancelled"
                else "step_failed"
            )
            self._event(
                connection,
                workflow_id,
                event_type,
                {
                    "attempt": step["attempt_count"],
                    "error_code": error_code,
                    "retryable_requested": retryable,
                    "retry_granted": can_retry,
                    "retry_delay_seconds": retry_delay,
                    "next_attempt_at": next_attempt_at,
                    "automatic_retry": False
                    if next_state == "interrupted_unknown"
                    else can_retry,
                },
                step_id,
            )
            self._refresh_state(connection, workflow_id)
        return self.get_workflow(workflow_id)

    def request_cancel(self, workflow_id: str, *, reason: str) -> dict[str, Any]:
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 240:
            raise WorkflowError("cancellation reason must contain 1-240 characters")
        safe_reason = redact_text(reason.strip())[:240]
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            if workflow["state"] in {
                "completed",
                "failed",
                "cancelled",
                "deadline_exceeded",
            }:
                raise WorkflowError("terminal workflow cannot be cancelled")
            connection.execute(
                "UPDATE workflow_steps SET state='cancelled',not_before_at=NULL,lease_token=NULL WHERE workflow_id=? AND state='pending'",
                (workflow_id,),
            )
            running = connection.execute(
                "SELECT COUNT(*) FROM workflow_steps WHERE workflow_id=? AND state='running'",
                (workflow_id,),
            ).fetchone()[0]
            new_state = "cancellation_requested" if running else "cancelled"
            connection.execute(
                "UPDATE workflows SET state=?,cancel_reason=?,updated_at=? WHERE workflow_id=?",
                (new_state, safe_reason, _iso(_now()), workflow_id),
            )
            self._event(
                connection,
                workflow_id,
                "cancellation_requested" if running else "workflow_cancelled",
                {"reason": safe_reason, "running_steps": running},
            )
            self._refresh_state(connection, workflow_id)
        return self.get_workflow(workflow_id)

    def acknowledge_step_cancel(
        self, workflow_id: str, step_id: str, lease_token: str
    ) -> dict[str, Any]:
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            if workflow["state"] != "cancellation_requested":
                raise WorkflowError("workflow has no pending cancellation request")
            step = self._step_row(connection, workflow_id, step_id)
            self._check_lease(step, lease_token)
            next_state = (
                "interrupted_unknown"
                if step["effect"] == "remote_mutation"
                else "cancelled"
            )
            connection.execute(
                "UPDATE workflow_steps SET state=?,lease_token=NULL WHERE workflow_id=? AND step_id=?",
                (next_state, workflow_id, step_id),
            )
            self._event(
                connection,
                workflow_id,
                "step_interrupted_unknown"
                if next_state == "interrupted_unknown"
                else "step_cancelled",
                {
                    "attempt": step["attempt_count"],
                    "effect": step["effect"],
                    "operator_must_reconcile": next_state == "interrupted_unknown",
                },
                step_id,
            )
            self._refresh_state(connection, workflow_id)
        return self.get_workflow(workflow_id)

    def recover_interrupted(
        self, workflow_id: str, *, confirm_process_stopped: bool
    ) -> dict[str, Any]:
        if confirm_process_stopped is not True:
            raise WorkflowError(
                "recovery requires confirmation that the prior worker process has stopped"
            )
        with self._transaction() as connection:
            self._workflow_row(connection, workflow_id)
            rows = connection.execute(
                "SELECT * FROM workflow_steps WHERE workflow_id=? AND state='running'",
                (workflow_id,),
            ).fetchall()
            if not rows:
                raise WorkflowError("workflow has no running steps to recover")
            for step in rows:
                connection.execute(
                    "UPDATE workflow_steps SET state='interrupted_unknown',lease_token=NULL WHERE workflow_id=? AND step_id=?",
                    (workflow_id, step["step_id"]),
                )
                self._event(
                    connection,
                    workflow_id,
                    "step_interrupted_unknown",
                    {
                        "attempt": step["attempt_count"],
                        "effect": step["effect"],
                        "automatic_retry": False,
                    },
                    step["step_id"],
                )
            self._set_workflow_state(connection, workflow_id, "needs_reconciliation")
            self._event(
                connection,
                workflow_id,
                "recovery_requires_reconciliation",
                {
                    "interrupted_steps": [row["step_id"] for row in rows],
                    "prior_worker_confirmed_stopped": True,
                },
            )
        return self.get_workflow(workflow_id)

    def resolve_interrupted(
        self,
        workflow_id: str,
        step_id: str,
        *,
        outcome: str,
        operator_confirmed: bool,
        note: str,
        evidence_sha256: str | None = None,
        receipt: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if (
            not isinstance(outcome, str)
            or outcome not in {"succeeded", "failed", "cancelled", "retry"}
            or operator_confirmed is not True
        ):
            raise WorkflowError(
                "uncertain work requires an explicit operator-confirmed terminal outcome"
            )
        if not isinstance(note, str) or not note.strip() or len(note) > 240:
            raise WorkflowError("reconciliation note must contain 1-240 characters")
        safe_note = redact_text(note.strip())[:240]
        local_read_only_receipt_ids = {
            "ctf_dynamic_paths_preflight",
            "ctf_dynamic_paths_verification",
            "ctf_crypto_blessed_preflight",
            "ctf_crypto_blessed_verification",
            "ctf_router_web_firmware_preflight",
            "ctf_router_web_firmware_analysis",
            "ctf_router_web_firmware_verification",
            "ctf_tunnelmadness_preflight",
            "ctf_tunnelmadness_analysis",
            "ctf_tunnelmadness_verification",
            "ctf_static_artifact_preflight",
            "ctf_static_artifact_analysis",
            "ctf_static_artifact_verification",
            "python_project_static_review_preflight",
            "python_project_static_review_analysis",
            "python_project_static_review_verification",
        }
        if (
            isinstance(receipt, dict)
            and receipt.get("adapter_id") in local_read_only_receipt_ids
        ):
            normalized_receipt = self._validate_local_step_receipt(
                receipt, evidence_sha256 or ""
            )
        elif isinstance(receipt, dict) and receipt.get("adapter_id") in {
            "ctf_dynamic_paths_session",
            "ctf_crypto_blessed_session",
            "ctf_tunnelmadness_session",
        }:
            normalized_receipt = self._validate_ctf_execution_receipt(
                receipt, evidence_sha256 or ""
            )
        else:
            normalized_receipt = self._validate_dispatch_receipt(receipt)
        if outcome == "succeeded" and (
            not isinstance(evidence_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", evidence_sha256)
        ):
            raise WorkflowError(
                "successful reconciliation requires a SHA-256 evidence reference"
            )
        if outcome != "succeeded" and evidence_sha256 is not None:
            raise WorkflowError(
                "evidence digest is only accepted for a successful reconciliation"
            )
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            step = self._step_row(connection, workflow_id, step_id)
            if step["state"] != "interrupted_unknown":
                raise WorkflowError("only interrupted-unknown steps can be reconciled")
            if outcome == "succeeded" and step["effect"] == "read_only" and step["capability"] in local_read_only_receipt_ids:
                if (
                    normalized_receipt is None
                    or normalized_receipt.get("adapter_id") != step["capability"]
                    or normalized_receipt.get("output_sha256") != evidence_sha256
                ):
                    raise WorkflowError(
                        "local read-only success reconciliation requires a matching step-specific adapter receipt"
                    )
            if outcome == "succeeded" and step["effect"] == "remote_mutation":
                if step["capability"] == "non_destructive_lab_inventory":
                    binding = self._dispatch_binding(connection, workflow_id)
                    if (
                        binding is None
                        or binding["step_id"] != step_id
                        or normalized_receipt is None
                        or normalized_receipt["plan_id"] != binding["plan_id"]
                        or normalized_receipt["plan_approval_digest"]
                        != binding["plan_approval_digest"]
                        or normalized_receipt["company_name"] != binding["company_name"]
                        or normalized_receipt["target"] != binding["target"]
                        or normalized_receipt["task_name"] != binding["task_name"]
                        or normalized_receipt["verification_sha256"] != evidence_sha256
                    ):
                        raise WorkflowError(
                            "remote ARTEX success reconciliation requires a matching independently verified receipt"
                        )
                elif step["capability"] in {
                    "ctf_dynamic_paths_session",
                    "ctf_crypto_blessed_session",
                    "ctf_tunnelmadness_session",
                }:
                    contract = json.loads(workflow["contract_json"])
                    scope = contract.get("scope", {})
                    run_rows = connection.execute(
                        "SELECT payload_json FROM workflow_events WHERE workflow_id=? AND event_type='ctf_run_bound' ORDER BY event_id",
                        (workflow_id,),
                    ).fetchall()
                    run_binding = (
                        json.loads(run_rows[0]["payload_json"])
                        if len(run_rows) == 1
                        else None
                    )
                    if (
                        normalized_receipt is None
                        or normalized_receipt["workflow_id"] != workflow_id
                        or normalized_receipt["challenge_id"]
                        != scope.get("challenge_id")
                        or normalized_receipt["endpoint"] != scope.get("endpoint")
                        or normalized_receipt["status"] != "completed_verified"
                        or not isinstance(run_binding, dict)
                        or normalized_receipt["run_id"] != run_binding.get("run_id")
                        or normalized_receipt["report_sha256"] != evidence_sha256
                        or run_binding.get("endpoint") != scope.get("endpoint")
                    ):
                        raise WorkflowError(
                            "CTF success reconciliation requires a matching independently verified run receipt"
                        )
                else:
                    raise WorkflowError(
                        "unknown remote execution capability cannot be reconciled"
                    )
            if outcome == "retry":
                if (
                    step["effect"] not in {"none", "read_only"}
                    or step["idempotent"] != 1
                    or step["attempt_count"] >= step["max_attempts"]
                    or self._has_cancellation_request(connection, workflow_id)
                    or workflow["cancel_reason"] == "deadline exceeded"
                    or _now() >= datetime.fromisoformat(workflow["deadline_at"])
                ):
                    raise WorkflowError(
                        "only an in-deadline, idempotent non-mutating step with attempts remaining can be retried"
                    )
                retry_delay = min(
                    RETRY_BACKOFF_BASE_SECONDS * (2 ** (step["attempt_count"] - 1)),
                    RETRY_BACKOFF_MAX_SECONDS,
                )
                next_attempt_at = _iso(_now() + timedelta(seconds=retry_delay))
                connection.execute(
                    "UPDATE workflow_steps SET state='pending',lease_token=NULL,error_code='recovered_interruption',not_before_at=? WHERE workflow_id=? AND step_id=?",
                    (next_attempt_at, workflow_id, step_id),
                )
                event_type = "step_recovery_retry_authorized"
                payload = {
                    "attempt": step["attempt_count"],
                    "operator_confirmed": True,
                    "note": safe_note,
                    "retry_delay_seconds": retry_delay,
                    "next_attempt_at": next_attempt_at,
                    "automatic_replay": False,
                    "remote_mutation": False,
                }
            else:
                connection.execute(
                    "UPDATE workflow_steps SET state=?,error_code=NULL,output_sha256=? WHERE workflow_id=? AND step_id=?",
                    (outcome, evidence_sha256, workflow_id, step_id),
                )
                event_type = "step_reconciled"
                payload = {
                    "outcome": outcome,
                    "operator_confirmed": True,
                    "note": safe_note,
                    "evidence_sha256": evidence_sha256,
                    "automatic_replay": False,
                    "receipt": normalized_receipt,
                }
            self._event(connection, workflow_id, event_type, payload, step_id)
            self._refresh_state(connection, workflow_id)
        return self.get_workflow(workflow_id)

    def append_replan(
        self,
        workflow_id: str,
        steps: list[dict[str, Any]],
        *,
        expected_scope_sha256: str,
    ) -> dict[str, Any]:
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            if not isinstance(expected_scope_sha256, str) or not secrets.compare_digest(
                expected_scope_sha256, workflow["scope_sha256"]
            ):
                raise WorkflowError(
                    "replan scope digest differs from the approved immutable scope"
                )
            if workflow["state"] not in {"ready", "running"}:
                raise WorkflowError("workflow state does not permit a replan")
            if connection.execute(
                "SELECT 1 FROM workflow_steps WHERE workflow_id=? AND state='running' LIMIT 1",
                (workflow_id,),
            ).fetchone():
                raise WorkflowError("cannot replan while a step is running")
            contract = json.loads(workflow["contract_json"])
            existing = {
                row["step_id"]
                for row in connection.execute(
                    "SELECT step_id FROM workflow_steps WHERE workflow_id=?",
                    (workflow_id,),
                )
            }
            normalized = _normalize_steps(
                steps, set(contract["capabilities"]), existing
            )
            if existing.intersection(item["step_id"] for item in normalized):
                raise WorkflowError(
                    "replan cannot replace or reuse an existing step ID"
                )
            all_steps = [
                dict(row)
                for row in connection.execute(
                    "SELECT step_id,capability,depends_on_json,effect,idempotent,max_attempts FROM workflow_steps WHERE workflow_id=?",
                    (workflow_id,),
                )
            ]
            graph = [
                {
                    "step_id": row["step_id"],
                    "capability": row["capability"],
                    "depends_on": json.loads(row["depends_on_json"]),
                    "effect": row["effect"],
                    "idempotent": bool(row["idempotent"]),
                    "max_attempts": row["max_attempts"],
                }
                for row in all_steps
            ] + normalized
            _normalize_steps(graph, set(contract["capabilities"]))
            for step in normalized:
                connection.execute(
                    "INSERT INTO workflow_steps(workflow_id,step_id,capability,depends_on_json,effect,idempotent,max_attempts,state) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        workflow_id,
                        step["step_id"],
                        step["capability"],
                        _json(step["depends_on"]),
                        step["effect"],
                        int(step["idempotent"]),
                        step["max_attempts"],
                        "pending",
                    ),
                )
            complete_steps = [
                {
                    "step_id": row["step_id"],
                    "capability": row["capability"],
                    "depends_on": json.loads(row["depends_on_json"]),
                    "effect": row["effect"],
                    "idempotent": bool(row["idempotent"]),
                    "max_attempts": row["max_attempts"],
                }
                for row in connection.execute(
                    "SELECT step_id,capability,depends_on_json,effect,idempotent,max_attempts FROM workflow_steps WHERE workflow_id=? ORDER BY rowid",
                    (workflow_id,),
                )
            ]
            new_digest = _sha(
                {
                    "workflow_id": workflow_id,
                    "contract_sha256": workflow["contract_sha256"],
                    "scope_sha256": workflow["scope_sha256"],
                    "steps": complete_steps,
                    "deadline_at": workflow["deadline_at"],
                }
            )
            new_code = f"MYTHIC-WF-APPROVE-{new_digest[:12].upper()}"
            connection.execute(
                "UPDATE workflows SET approval_digest=?,approval_code=?,state='awaiting_approval',updated_at=? WHERE workflow_id=?",
                (new_digest, new_code, _iso(_now()), workflow_id),
            )
            self._event(
                connection,
                workflow_id,
                "scope_preserving_replan",
                {
                    "scope_sha256": workflow["scope_sha256"],
                    "added_steps": [item["step_id"] for item in normalized],
                    "capabilities": sorted({item["capability"] for item in normalized}),
                },
            )
        return self.get_workflow(workflow_id)

    def get_workflow(self, workflow_id: str) -> dict[str, Any]:
        self._validate_workflow_id(workflow_id)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            try:
                # All rows must come from one SQLite snapshot. Without this read
                # transaction, concurrent workers can commit between SELECTs and
                # make a valid state/event pair appear internally inconsistent.
                workflow = self._workflow_row(connection, workflow_id)
                steps = connection.execute(
                    "SELECT * FROM workflow_steps WHERE workflow_id=? ORDER BY rowid",
                    (workflow_id,),
                ).fetchall()
                events = connection.execute(
                    "SELECT * FROM workflow_events WHERE workflow_id=? ORDER BY event_id",
                    (workflow_id,),
                ).fetchall()
                dispatch_binding = self._dispatch_binding(connection, workflow_id)
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        self._verify_event_chain(workflow_id, events)
        expected_state = self._derive_workflow_state(workflow, steps, events)
        current_approval_valid = self._has_current_approval_from_events(workflow, events)
        if workflow["state"] != expected_state:
            raise WorkflowError(
                "persisted workflow state does not match its step states and audit history"
            )
        external_observations = []
        for event in events:
            if event["event_type"] == "artex_lifecycle_observed":
                try:
                    external_observations.append(json.loads(event["payload_json"]))
                except (TypeError, json.JSONDecodeError) as exc:
                    raise WorkflowError("ARTEX lifecycle event is malformed") from exc
        return {
            "workflow_id": workflow_id,
            "state": workflow["state"],
            "task_id": workflow["task_id"],
            "task_class": workflow["task_class"],
            "contract_sha256": workflow["contract_sha256"],
            "scope_sha256": workflow["scope_sha256"],
            "approval_code": workflow["approval_code"],
            "current_approval_valid": current_approval_valid,
            "dispatch_binding": dispatch_binding,
            "created_at": workflow["created_at"],
            "updated_at": workflow["updated_at"],
            "deadline_at": workflow["deadline_at"],
            "steps": [
                {
                    "step_id": item["step_id"],
                    "capability": item["capability"],
                    "depends_on": json.loads(item["depends_on_json"]),
                    "effect": item["effect"],
                    "idempotent": bool(item["idempotent"]),
                    "max_attempts": item["max_attempts"],
                    "attempt_count": item["attempt_count"],
                    "state": item["state"],
                    "idempotency_key": item["idempotency_key"],
                    "not_before_at": item["not_before_at"],
                    "output_sha256": item["output_sha256"],
                    "error_code": item["error_code"],
                }
                for item in steps
            ],
            "event_count": len(events),
            "event_chain_valid": True,
            "external_task": external_observations[-1]
            if external_observations
            else None,
            "completion_semantics": (
                "workflow_steps_completed_not_external_objective"
                if workflow["state"] == "completed"
                else "not_completed"
            ),
        }

    def list_workflows(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 500:
            raise WorkflowError("workflow list limit must be 1-500")
        with closing(self._connect()) as connection:
            ids = [
                row[0]
                for row in connection.execute(
                    "SELECT workflow_id FROM workflows ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                )
            ]
        return [self.get_workflow(item) for item in ids]

    def events(self, workflow_id: str) -> list[dict[str, Any]]:
        self._validate_workflow_id(workflow_id)
        self.get_workflow(workflow_id)  # verifies step state and the event snapshot
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            try:
                self._workflow_row(connection, workflow_id)
                rows = connection.execute(
                    "SELECT * FROM workflow_events WHERE workflow_id=? ORDER BY event_id",
                    (workflow_id,),
                ).fetchall()
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        self._verify_event_chain(workflow_id, rows)
        return [
            {
                "event_id": row["event_id"],
                "event_type": row["event_type"],
                "event_at": row["event_at"],
                "step_id": row["step_id"],
                "payload": json.loads(row["payload_json"]),
                "event_hash": row["event_hash"],
            }
            for row in rows
        ]

    def component_handoffs(self, workflow_id: str) -> list[dict[str, Any]]:
        """Return cross-component handoff receipts from the verified event chain."""
        return [
            event["payload"]
            for event in self.events(workflow_id)
            if event["event_type"] == "component_handoff_recorded"
        ]

    def step_receipt(self, workflow_id: str, step_id: str) -> dict[str, Any] | None:
        """Return the latest hash-chain-verified success receipt for one step.

        A step may become succeeded through normal execution (`step_succeeded`)
        or through an explicit evidence-backed reconciliation (`step_reconciled`).
        Both event types are part of the same append-only workflow history.
        """
        workflow = self.get_workflow(workflow_id)
        if not any(item["step_id"] == step_id for item in workflow["steps"]):
            raise WorkflowError("step does not exist in this workflow")
        receipt = None
        for event in self.events(workflow_id):
            if event["step_id"] != step_id:
                continue
            if event["event_type"] == "step_succeeded":
                receipt = event["payload"].get("receipt")
            elif (
                event["event_type"] == "step_reconciled"
                and event["payload"].get("outcome") == "succeeded"
            ):
                receipt = event["payload"].get("receipt")
        return dict(receipt) if isinstance(receipt, dict) else None

    def record_completion_verification(
        self, workflow_id: str, report: dict[str, Any]
    ) -> dict[str, Any]:
        """Bind one verified ARTEX completion report to its immutable workflow.

        This is an attestation that the registered MYTHIC verifier produced this
        exact report for the workflow's approved plan and dispatch receipt. It
        does not assert that ARTEX source claims are universally true.
        """
        if not isinstance(report, dict) or report.get("status") != "completed_verified":
            raise WorkflowError("only completed_verified reports can be attested")
        supplied_digest = report.get("report_sha256")
        unsigned = {key: value for key, value in report.items() if key != "report_sha256"}
        if (
            not isinstance(supplied_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", supplied_digest)
            or _sha(unsigned) != supplied_digest
            or report.get("verifier_id") != "mythic.service_inventory_completion.v1"
            or report.get("verification_level") != "deterministic_contract_scope_and_provenance"
            or report.get("human_review_required") is not True
            or report.get("source_claims_are_not_truth") is not True
            or report.get("task_class_id") != "service_inventory"
            or report.get("task_class_version") != 1
            or not isinstance(report.get("plan_id"), str)
            or not PLAN_ID_RE.fullmatch(report["plan_id"])
            or not isinstance(report.get("plan_approval_digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", report["plan_approval_digest"])
            or not isinstance(report.get("task_id"), str)
            or not re.fullmatch(r"[1-9][0-9]{0,17}", report["task_id"])
            or not isinstance(report.get("scope_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", report["scope_sha256"])
            or not isinstance(report.get("goal_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", report["goal_sha256"])
            or not isinstance(report.get("checks"), list)
            or not report["checks"]
            or any(not isinstance(item, dict) or item.get("passed") is not True for item in report["checks"])
        ):
            raise WorkflowError("completion report failed verifier-attestation validation")

        self.get_workflow(workflow_id)  # Verify the pre-existing supervisor chain before attesting it.
        payload = {
            "schema_version": 1,
            "report_sha256": supplied_digest,
            "report_status": report["status"],
            "verifier_id": report["verifier_id"],
            "task_id": report["task_id"],
            "task_class_id": report["task_class_id"],
            "task_class_version": report["task_class_version"],
            "plan_id": report["plan_id"],
            "plan_approval_digest": report["plan_approval_digest"],
            "scope_sha256": report["scope_sha256"],
            "goal_sha256": report["goal_sha256"],
        }
        with self._transaction() as connection:
            workflow = self._workflow_row(connection, workflow_id)
            binding = self._dispatch_binding(connection, workflow_id)
            step = self._step_row(connection, workflow_id, "dispatch")
            receipt_rows = connection.execute(
                "SELECT payload_json FROM workflow_events WHERE workflow_id=? AND step_id='dispatch' AND event_type='step_succeeded' ORDER BY event_id DESC LIMIT 1",
                (workflow_id,),
            ).fetchall()
            if (
                workflow["state"] != "completed"
                or workflow["task_class"] != "service_inventory"
                or step["capability"] != "non_destructive_lab_inventory"
                or step["state"] != "succeeded"
                or binding is None
                or binding.get("step_id") != "dispatch"
                or binding.get("plan_id") != report["plan_id"]
                or binding.get("plan_approval_digest") != report["plan_approval_digest"]
                or len(receipt_rows) != 1
            ):
                raise WorkflowError("completion report is not bound to a completed approved ARTEX workflow")

            # The supervisor scope digest covers the complete task-contract scope
            # (authorization and network-policy metadata included). The completion
            # verifier's scope digest intentionally covers the narrower ARTEX asset
            # scope: one exact IP object. Compare like with like, deriving the
            # verifier scope from the target already pinned in the append-only
            # dispatch-plan binding rather than comparing two different schemas.
            contract = json.loads(workflow["contract_json"])
            target = binding.get("target")
            if (
                not isinstance(target, str)
                or contract.get("scope", {}).get("target") != target
                or _sha([{"kind": "ip", "value": target}]) != report["scope_sha256"]
            ):
                raise WorkflowError("completion report scope differs from the exact bound ARTEX target")
            step_payload = json.loads(receipt_rows[0]["payload_json"])
            dispatch_receipt = step_payload.get("receipt")
            if (
                not isinstance(dispatch_receipt, dict)
                or dispatch_receipt.get("plan_id") != binding["plan_id"]
                or dispatch_receipt.get("plan_approval_digest") != binding["plan_approval_digest"]
                or dispatch_receipt.get("task_id") != report["task_id"]
                or dispatch_receipt.get("goal_sha256") != report["goal_sha256"]
            ):
                raise WorkflowError("completion report differs from the successful ARTEX dispatch receipt")

            prior_rows = connection.execute(
                "SELECT event_at,payload_json,event_hash FROM workflow_events WHERE workflow_id=? AND event_type='completion_verification_recorded' ORDER BY event_id",
                (workflow_id,),
            ).fetchall()
            if prior_rows:
                if len(prior_rows) != 1 or json.loads(prior_rows[0]["payload_json"]) != payload:
                    raise WorkflowError("workflow already has a different completion-verification attestation")
                return {
                    "event_type": "completion_verification_recorded",
                    "event_at": prior_rows[0]["event_at"],
                    "payload": payload,
                    "event_hash": prior_rows[0]["event_hash"],
                }
            self._event(connection, workflow_id, "completion_verification_recorded", payload)
            row = connection.execute(
                "SELECT event_at,event_hash FROM workflow_events WHERE workflow_id=? AND event_type='completion_verification_recorded' ORDER BY event_id DESC LIMIT 1",
                (workflow_id,),
            ).fetchone()
        return {
            "event_type": "completion_verification_recorded",
            "event_at": row["event_at"],
            "payload": payload,
            "event_hash": row["event_hash"],
        }

    def record_external_observation(
        self, workflow_id: str, observation: dict[str, Any]
    ) -> dict[str, Any]:
        """Append one validated, read-only external-task observation to the audit chain."""
        required = {
            "provider",
            "task_id",
            "company_id",
            "status",
            "observed_at",
            "response_sha256",
            "sequence",
        }
        if (
            not isinstance(observation, dict)
            or set(observation) != required
            or observation.get("provider") != "ARTEX"
            or not isinstance(observation.get("task_id"), str)
            or not re.fullmatch(r"[1-9][0-9]{0,17}", observation["task_id"])
            or type(observation.get("company_id")) is not int
            or observation["company_id"] <= 0
            or observation.get("status")
            not in {
                "submitted",
                "running",
                "paused",
                "done",
                "failed",
                "timeout",
            }
            or not isinstance(observation.get("observed_at"), str)
            or not re.fullmatch(
                r"[0-9a-f]{64}", str(observation.get("response_sha256", ""))
            )
            or type(observation.get("sequence")) is not int
            or observation["sequence"] < 1
        ):
            raise WorkflowError("external task observation failed schema validation")
        try:
            observed_at = datetime.fromisoformat(observation["observed_at"])
        except ValueError as exc:
            raise WorkflowError(
                "external task observation timestamp is malformed"
            ) from exc
        if observed_at.tzinfo is None or observed_at.utcoffset() is None:
            raise WorkflowError(
                "external task observation timestamp must include a timezone"
            )
        if observed_at.astimezone(UTC) > _now() + timedelta(minutes=1):
            raise WorkflowError(
                "external task observation timestamp is implausibly in the future"
            )
        with self._transaction() as connection:
            self._workflow_row(connection, workflow_id)
            binding = self._dispatch_binding(connection, workflow_id)
            if binding is None:
                raise WorkflowError("external ARTEX observation requires a bound plan")
            rows = connection.execute(
                "SELECT event_type,payload_json FROM workflow_events WHERE workflow_id=? AND event_type='artex_lifecycle_observed' ORDER BY event_id",
                (workflow_id,),
            ).fetchall()
            previous: dict[str, Any] | None = None
            for row in rows:
                try:
                    previous = json.loads(row["payload_json"])
                except (TypeError, json.JSONDecodeError) as exc:
                    raise WorkflowError(
                        "prior ARTEX lifecycle observation is malformed"
                    ) from exc
            receipt_rows = connection.execute(
                "SELECT payload_json FROM workflow_events WHERE workflow_id=? AND step_id=? AND event_type='step_succeeded' ORDER BY event_id DESC LIMIT 1",
                (workflow_id, binding["step_id"]),
            ).fetchone()
            if receipt_rows is None:
                raise WorkflowError(
                    "ARTEX lifecycle cannot be observed before verified submission"
                )
            receipt = json.loads(receipt_rows["payload_json"]).get("receipt")
            if (
                not isinstance(receipt, dict)
                or str(receipt.get("task_id")) != observation["task_id"]
                or receipt.get("company_id") != observation["company_id"]
                or observation["sequence"] != len(rows) + 1
            ):
                raise WorkflowError(
                    "ARTEX observation identity or sequence differs from submission receipt"
                )
            if previous is not None:
                prior_status = previous.get("status")
                try:
                    prior_observed_at = datetime.fromisoformat(previous["observed_at"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise WorkflowError(
                        "prior ARTEX observation timestamp is malformed"
                    ) from exc
                if observed_at.astimezone(UTC) < prior_observed_at.astimezone(UTC):
                    raise WorkflowError(
                        "ARTEX observation timestamps cannot move backwards"
                    )
                terminal = {"done", "failed", "timeout"}
                if prior_status in terminal and observation["status"] != prior_status:
                    raise WorkflowError(
                        "ARTEX terminal task state cannot regress or change"
                    )
                allowed_next = {
                    "submitted": {
                        "submitted",
                        "running",
                        "paused",
                        "done",
                        "failed",
                        "timeout",
                    },
                    "running": {
                        "running",
                        "paused",
                        "done",
                        "failed",
                        "timeout",
                    },
                    "paused": {
                        "paused",
                        "running",
                        "done",
                        "failed",
                        "timeout",
                    },
                    "done": {"done"},
                    "failed": {"failed"},
                    "timeout": {"timeout"},
                }
                if observation["status"] not in allowed_next.get(prior_status, set()):
                    raise WorkflowError(
                        "ARTEX lifecycle observation is not a permitted state transition"
                    )
            self._event(
                connection, workflow_id, "artex_lifecycle_observed", dict(observation)
            )
        return self.external_lifecycle(workflow_id)

    def external_lifecycle(self, workflow_id: str) -> dict[str, Any] | None:
        """Return the latest hash-chain-verified ARTEX lifecycle observation."""
        observations = [
            event["payload"]
            for event in self.events(workflow_id)
            if event["event_type"] == "artex_lifecycle_observed"
        ]
        if not observations:
            return None
        return observations[-1]

    @staticmethod
    def _validate_local_step_receipt(
        receipt: dict[str, Any] | None, output_sha256: str
    ) -> dict[str, Any] | None:
        if receipt is None:
            return None
        required = {
            "schema_version",
            "adapter_id",
            "adapter_version",
            "output_sha256",
            "output_ref",
        }
        optional = {"source_artifact_sha256", "run_id"}
        static_artifact_receipt_ids = {
            "ctf_static_artifact_preflight",
            "ctf_static_artifact_analysis",
            "ctf_static_artifact_verification",
        }
        expected_adapter_version = (
            2
            if isinstance(receipt, dict)
            and receipt.get("adapter_id") in static_artifact_receipt_ids
            else 1
        )
        if (
            not isinstance(receipt, dict)
            or not required.issubset(receipt)
            or set(receipt) - required - optional
            or type(receipt.get("schema_version")) is not int
            or receipt["schema_version"] != 1
            or receipt.get("adapter_id")
            not in {
                "evidence_provenance_validation",
                "ctf_dynamic_paths_preflight",
                "ctf_dynamic_paths_verification",
                "ctf_crypto_blessed_preflight",
                "ctf_crypto_blessed_verification",
                "ctf_router_web_firmware_preflight",
                "ctf_router_web_firmware_analysis",
                "ctf_router_web_firmware_verification",
                "ctf_tunnelmadness_preflight",
                "ctf_tunnelmadness_analysis",
                "ctf_tunnelmadness_verification",
                "ctf_static_artifact_preflight",
                "ctf_static_artifact_analysis",
                "ctf_static_artifact_verification",
                "python_project_static_review_preflight",
                "python_project_static_review_analysis",
                "python_project_static_review_verification",
            }
            or type(receipt.get("adapter_version")) is not int
            or receipt["adapter_version"] != expected_adapter_version
            or receipt.get("output_sha256") != output_sha256
            or not isinstance(receipt.get("output_ref"), str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", receipt["output_ref"])
            or receipt["output_ref"] != f"sha256:{output_sha256}"
            or (
                "source_artifact_sha256" in receipt
                and (
                    receipt.get("adapter_id")
                    not in {
                        "ctf_dynamic_paths_verification",
                        "ctf_crypto_blessed_verification",
                        "ctf_router_web_firmware_verification",
                        "ctf_tunnelmadness_verification",
                        "ctf_static_artifact_verification",
                        "python_project_static_review_verification",
                    }
                    or not isinstance(receipt["source_artifact_sha256"], str)
                    or not re.fullmatch(
                        r"[0-9a-f]{64}", receipt["source_artifact_sha256"]
                    )
                )
            )
            or (
                receipt.get("adapter_id")
                in {
                    "ctf_dynamic_paths_verification",
                    "ctf_crypto_blessed_verification",
                    "ctf_router_web_firmware_verification",
                    "ctf_tunnelmadness_verification",
                    "ctf_static_artifact_verification",
                    "python_project_static_review_verification",
                }
                and "source_artifact_sha256" not in receipt
            )
            or (
                "run_id" in receipt
                and (
                    receipt.get("adapter_id") != "ctf_router_web_firmware_analysis"
                    or not isinstance(receipt.get("run_id"), str)
                    or not re.fullmatch(r"rweb-[0-9a-f]{32}", receipt["run_id"])
                )
            )
            or (
                receipt.get("adapter_id") == "ctf_router_web_firmware_analysis"
                and "run_id" not in receipt
            )
        ):
            raise WorkflowError("local execution receipt is malformed or mismatched")
        if len(_json(receipt).encode("utf-8")) > MAX_EVENT_BYTES // 2:
            raise WorkflowError("local execution receipt exceeds its size limit")
        return dict(receipt)

    @staticmethod
    def _validate_ctf_execution_receipt(
        receipt: dict[str, Any] | None, output_sha256: str
    ) -> dict[str, Any] | None:
        required = {
            "schema_version",
            "adapter_id",
            "adapter_version",
            "workflow_id",
            "run_id",
            "challenge_id",
            "endpoint",
            "status",
            "report_sha256",
            "output_sha256",
        }
        profiles = {
            "ctf_dynamic_paths_session": (
                "dp-[0-9a-f]{32}",
                "dynamic_paths",
            ),
            "ctf_crypto_blessed_session": (
                "ctf-[0-9a-f]{32}",
                "crypto_blessed",
            ),
            "ctf_tunnelmadness_session": (
                "tm-[0-9a-f]{32}",
                "tunnelmadness",
            ),
        }
        profile = (
            profiles.get(receipt.get("adapter_id"))
            if isinstance(receipt, dict)
            else None
        )
        endpoint = receipt.get("endpoint") if isinstance(receipt, dict) else None
        try:
            endpoint_host, endpoint_port = validate_ctf_endpoint(
                endpoint.get("host") if isinstance(endpoint, dict) else None,
                endpoint.get("port") if isinstance(endpoint, dict) else None,
            )
            endpoint_valid = endpoint == {
                "host": endpoint_host,
                "port": endpoint_port,
                "protocol": "TCP",
            }
        except CTFInstanceError:
            endpoint_valid = False
        if (
            not isinstance(receipt, dict)
            or set(receipt) != required
            or type(receipt.get("schema_version")) is not int
            or receipt["schema_version"] != 1
            or profile is None
            or type(receipt.get("adapter_version")) is not int
            or receipt["adapter_version"] != 1
            or not isinstance(receipt.get("workflow_id"), str)
            or not WORKFLOW_ID_RE.fullmatch(receipt["workflow_id"])
            or not isinstance(receipt.get("run_id"), str)
            or not re.fullmatch(profile[0], receipt["run_id"])
            or receipt.get("challenge_id") != profile[1]
            or not endpoint_valid
            or receipt.get("status") != "completed_verified"
            or not isinstance(receipt.get("report_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", receipt["report_sha256"])
            or receipt.get("output_sha256") != output_sha256
            or receipt.get("report_sha256") != output_sha256
        ):
            raise WorkflowError(
                "CTF execution receipt is malformed or does not match the verified result"
            )
        if len(_json(receipt).encode("utf-8")) > MAX_EVENT_BYTES // 2:
            raise WorkflowError("CTF execution receipt exceeds its size limit")
        return dict(receipt)

    @staticmethod
    def _validate_workflow_id(workflow_id: str) -> None:
        if not isinstance(workflow_id, str) or not WORKFLOW_ID_RE.fullmatch(
            workflow_id
        ):
            raise WorkflowError("workflow ID must be MYTHIC-generated")

    def _workflow_row(
        self, connection: sqlite3.Connection, workflow_id: str
    ) -> sqlite3.Row:
        self._validate_workflow_id(workflow_id)
        row = connection.execute(
            "SELECT * FROM workflows WHERE workflow_id=?", (workflow_id,)
        ).fetchone()
        if row is None:
            raise WorkflowError("workflow not found")
        if (
            type(row["schema_version"]) is not int
            or row["schema_version"] != WORKFLOW_SCHEMA_VERSION
        ):
            raise WorkflowError("persisted workflow schema version is unsupported")
        if row["state"] not in WORKFLOW_STATES:
            raise WorkflowError("persisted workflow has an unknown state")
        if _sha(json.loads(row["contract_json"])) != row["contract_sha256"]:
            raise WorkflowError("persisted task contract integrity check failed")
        try:
            validated_contract = validate_task_envelope(
                json.loads(row["contract_json"])
            )
        except (TaskContractError, TypeError, KeyError) as exc:
            raise WorkflowError(
                "persisted task contract no longer validates against the registry"
            ) from exc
        if (
            validated_contract["task_id"] != row["task_id"]
            or validated_contract["task_class"]["id"] != row["task_class"]
        ):
            raise WorkflowError(
                "persisted workflow task identity differs from its contract"
            )
        if _sha(validated_contract["scope"]) != row["scope_sha256"]:
            raise WorkflowError("persisted workflow scope integrity check failed")
        step_rows = connection.execute(
            "SELECT * FROM workflow_steps WHERE workflow_id=? ORDER BY rowid",
            (workflow_id,),
        ).fetchall()
        steps = [
            {
                "step_id": item["step_id"],
                "capability": item["capability"],
                "depends_on": json.loads(item["depends_on_json"]),
                "effect": item["effect"],
                "idempotent": bool(item["idempotent"]),
                "max_attempts": item["max_attempts"],
            }
            for item in step_rows
        ]
        expected_digest = _sha(
            {
                "workflow_id": workflow_id,
                "contract_sha256": row["contract_sha256"],
                "scope_sha256": row["scope_sha256"],
                "steps": steps,
                "deadline_at": row["deadline_at"],
            }
        )
        expected_code = f"MYTHIC-WF-APPROVE-{expected_digest[:12].upper()}"
        if (
            not secrets.compare_digest(expected_digest, row["approval_digest"])
            or row["approval_code"] != expected_code
        ):
            raise WorkflowError("workflow approval integrity check failed")
        event_rows = connection.execute(
            "SELECT * FROM workflow_events WHERE workflow_id=? ORDER BY event_id",
            (workflow_id,),
        ).fetchall()
        self._verify_event_chain(workflow_id, event_rows)
        self._validate_step_event_states(workflow_id, step_rows, event_rows)
        return row

    @staticmethod
    def _has_current_approval(
        connection: sqlite3.Connection, workflow: sqlite3.Row
    ) -> bool:
        binding = WorkflowSupervisor._dispatch_binding(
            connection, workflow["workflow_id"]
        )
        rows = connection.execute(
            "SELECT payload_json FROM workflow_events WHERE workflow_id=? AND event_type='operator_approved' ORDER BY event_id DESC",
            (workflow["workflow_id"],),
        ).fetchall()
        for item in rows:
            try:
                payload = json.loads(item["payload_json"])
            except (TypeError, json.JSONDecodeError):
                continue
            if (
                payload.get("approval_digest") == workflow["approval_digest"]
                and payload.get("dispatch_binding") == binding
            ):
                return True
        return False

    @staticmethod
    def _dispatch_binding(
        connection: sqlite3.Connection, workflow_id: str
    ) -> dict[str, Any] | None:
        rows = connection.execute(
            "SELECT step_id,payload_json FROM workflow_events WHERE workflow_id=? AND event_type='dispatch_plan_bound' ORDER BY event_id",
            (workflow_id,),
        ).fetchall()
        if len(rows) > 1:
            raise WorkflowError("workflow has conflicting ARTEX plan bindings")
        if not rows:
            reserved = connection.execute(
                "SELECT 1 FROM workflow_plan_bindings WHERE workflow_id=? LIMIT 1",
                (workflow_id,),
            ).fetchone()
            if reserved is not None:
                raise WorkflowError(
                    "ARTEX plan reservation has no append-only binding event"
                )
            return None
        try:
            value = json.loads(rows[0]["payload_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise WorkflowError("workflow ARTEX plan binding is malformed") from exc
        required = {
            "step_id",
            "plan_id",
            "plan_approval_digest",
            "company_name",
            "target",
            "task_name",
            "timeout_seconds",
        }
        if (
            not isinstance(value, dict)
            or set(value) != required
            or not isinstance(value.get("step_id"), str)
            or not STEP_ID_RE.fullmatch(value["step_id"])
            or rows[0]["step_id"] != value.get("step_id")
            or not isinstance(value.get("plan_id"), str)
            or not PLAN_ID_RE.fullmatch(value["plan_id"])
            or not isinstance(value.get("plan_approval_digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", value["plan_approval_digest"])
            or not isinstance(value.get("company_name"), str)
            or not isinstance(value.get("target"), str)
            or not isinstance(value.get("task_name"), str)
            or type(value.get("timeout_seconds")) is not int
        ):
            raise WorkflowError("workflow ARTEX plan binding failed schema validation")
        try:
            address = ipaddress.ip_address(value["target"])
        except ValueError as exc:
            raise WorkflowError(
                "workflow ARTEX plan binding target is invalid"
            ) from exc
        if (
            not isinstance(address, ipaddress.IPv4Address)
            or not address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or str(address) != value["target"]
            or not any(
                address in ipaddress.ip_network(network)
                for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            )
            or not 60 <= value["timeout_seconds"] <= 3600
            or not value["task_name"].strip()
            or len(value["task_name"]) > 80
            or any(ord(char) < 32 or ord(char) == 127 for char in value["task_name"])
            or value["company_name"] != f"MYTHIC-LAB-{value['plan_id'][5:]}"
        ):
            raise WorkflowError("workflow ARTEX plan binding violates its bounds")
        reservation = connection.execute(
            "SELECT plan_id,step_id,binding_json FROM workflow_plan_bindings WHERE workflow_id=?",
            (workflow_id,),
        ).fetchone()
        if (
            reservation is None
            or reservation["plan_id"] != value["plan_id"]
            or reservation["step_id"] != value["step_id"]
            or reservation["binding_json"] != _json(value)
        ):
            raise WorkflowError("ARTEX plan binding and unique reservation disagree")
        return value

    @staticmethod
    def _validate_dispatch_receipt(
        receipt: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        if receipt is None:
            return None
        required = {
            "plan_id",
            "plan_approval_digest",
            "company_name",
            "task_id",
            "company_id",
            "task_name",
            "target",
            "target_gate",
            "turbo",
            "goal_sha256",
            "mythic_context_sha256",
            "verification_sha256",
        }
        if (
            not isinstance(receipt, dict)
            or set(receipt) != required
            or not isinstance(receipt.get("plan_id"), str)
            or not PLAN_ID_RE.fullmatch(receipt["plan_id"])
            or not isinstance(receipt.get("plan_approval_digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", receipt["plan_approval_digest"])
            or receipt.get("company_name")
            != f"MYTHIC-LAB-{receipt.get('plan_id', '')[5:]}"
            or not isinstance(receipt.get("task_id"), str)
            or not re.fullmatch(r"[1-9][0-9]{0,17}", receipt["task_id"])
            or type(receipt.get("company_id")) is not int
            or receipt["company_id"] <= 0
            or not isinstance(receipt.get("task_name"), str)
            or not isinstance(receipt.get("target"), str)
            or receipt.get("target_gate") is not True
            or receipt.get("turbo") is not False
            or not isinstance(receipt.get("goal_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", receipt["goal_sha256"])
            or not isinstance(receipt.get("mythic_context_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", receipt["mythic_context_sha256"])
            or not isinstance(receipt.get("verification_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", receipt["verification_sha256"])
        ):
            raise WorkflowError("ARTEX submission receipt is malformed")
        if len(_json(receipt).encode("utf-8")) > MAX_EVENT_BYTES // 2:
            raise WorkflowError("ARTEX submission receipt exceeds its size limit")
        try:
            target = ipaddress.ip_address(receipt["target"])
        except ValueError as exc:
            raise WorkflowError("ARTEX submission receipt target is invalid") from exc
        if (
            not isinstance(target, ipaddress.IPv4Address)
            or not target.is_private
            or target.is_loopback
            or target.is_link_local
            or target.is_multicast
            or target.is_unspecified
            or target.is_reserved
            or not any(
                target in ipaddress.ip_network(network)
                for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            )
            or not receipt["task_name"].strip()
            or len(receipt["task_name"]) > 80
        ):
            raise WorkflowError("ARTEX submission receipt violates its scope bounds")
        return dict(receipt)

    @staticmethod
    def _has_cancellation_request(
        connection: sqlite3.Connection, workflow_id: str
    ) -> bool:
        return (
            connection.execute(
                "SELECT 1 FROM workflow_events WHERE workflow_id=? AND event_type IN ('cancellation_requested','workflow_cancelled') LIMIT 1",
                (workflow_id,),
            ).fetchone()
            is not None
        )

    @staticmethod
    def _step_row(
        connection: sqlite3.Connection, workflow_id: str, step_id: str
    ) -> sqlite3.Row:
        if not isinstance(step_id, str) or not STEP_ID_RE.fullmatch(step_id):
            raise WorkflowError("step ID is invalid")
        row = connection.execute(
            "SELECT * FROM workflow_steps WHERE workflow_id=? AND step_id=?",
            (workflow_id, step_id),
        ).fetchone()
        if row is None or row["state"] not in STEP_STATES:
            raise WorkflowError("workflow step not found or has an unknown state")
        return row

    @staticmethod
    def _check_lease(step: sqlite3.Row, lease_token: str) -> None:
        if (
            step["state"] != "running"
            or not isinstance(lease_token, str)
            or not step["lease_token"]
            or not secrets.compare_digest(lease_token, step["lease_token"])
        ):
            raise WorkflowError("step lease is invalid, stale, or no longer active")

    def _set_workflow_state(
        self, connection: sqlite3.Connection, workflow_id: str, state: str
    ) -> None:
        connection.execute(
            "UPDATE workflows SET state=?,updated_at=? WHERE workflow_id=?",
            (state, _iso(_now()), workflow_id),
        )

    def _check_deadline(
        self, connection: sqlite3.Connection, workflow: sqlite3.Row
    ) -> bool:
        if _now() < datetime.fromisoformat(workflow["deadline_at"]):
            return False
        if (
            workflow["state"]
            in {
                "cancellation_requested",
                "deadline_exceeded",
                "cancelled",
            }
            or workflow["cancel_reason"] == "deadline exceeded"
        ):
            return True
        connection.execute(
            "UPDATE workflows SET cancel_reason='deadline exceeded' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
        connection.execute(
            "UPDATE workflow_steps SET state='cancelled',not_before_at=NULL,lease_token=NULL WHERE workflow_id=? AND state='pending'",
            (workflow["workflow_id"],),
        )
        running = connection.execute(
            "SELECT COUNT(*) FROM workflow_steps WHERE workflow_id=? AND state='running'",
            (workflow["workflow_id"],),
        ).fetchone()[0]
        uncertain = connection.execute(
            "SELECT COUNT(*) FROM workflow_steps WHERE workflow_id=? AND state='interrupted_unknown'",
            (workflow["workflow_id"],),
        ).fetchone()[0]
        state = (
            "needs_reconciliation"
            if uncertain
            else "cancellation_requested"
            if running
            else "deadline_exceeded"
        )
        self._set_workflow_state(connection, workflow["workflow_id"], state)
        self._event(
            connection,
            workflow["workflow_id"],
            "workflow_deadline_reached",
            {"running_steps": running, "automatic_retry": False},
        )
        return True

    def _refresh_state(self, connection: sqlite3.Connection, workflow_id: str) -> None:
        workflow = self._workflow_row(connection, workflow_id)
        rows = connection.execute(
            "SELECT state FROM workflow_steps WHERE workflow_id=?", (workflow_id,)
        ).fetchall()
        states = [row[0] for row in rows]
        if any(state == "interrupted_unknown" for state in states):
            state = "needs_reconciliation"
        elif workflow["cancel_reason"] == "deadline exceeded":
            state = (
                "cancellation_requested"
                if any(item == "running" for item in states)
                else "deadline_exceeded"
            )
        elif any(item == "running" for item in states):
            state = (
                "cancellation_requested"
                if self._has_cancellation_request(connection, workflow_id)
                else "running"
            )
        elif any(item == "failed" for item in states):
            state = "failed"
        elif self._has_cancellation_request(connection, workflow_id):
            state = "cancelled"
        elif states and all(item == "succeeded" for item in states):
            state = "completed"
        elif (
            states
            and all(item in {"succeeded", "cancelled"} for item in states)
            and "cancelled" in states
        ):
            state = "cancelled"
        elif any(item == "running" for item in states):
            state = "running"
        else:
            state = "ready"
        self._set_workflow_state(connection, workflow_id, state)

    def _verify_event_chain(self, workflow_id: str, rows: Any) -> None:
        previous = "0" * 64
        for row in rows:
            body = {
                "workflow_id": workflow_id,
                "step_id": row["step_id"],
                "event_type": row["event_type"],
                "event_at": row["event_at"],
                "payload_json": row["payload_json"],
                "previous_hash": previous,
            }
            expected = hashlib.sha256(_json(body).encode("utf-8")).hexdigest()
            if row["previous_hash"] != previous or not secrets.compare_digest(
                expected, row["event_hash"]
            ):
                raise WorkflowError("workflow event history integrity check failed")
            previous = row["event_hash"]

    @staticmethod
    def _validate_step_event_states(workflow_id: str, steps: Any, events: Any) -> None:
        """Ensure mutable step rows agree with their append-only transition receipts."""
        transition_states = {
            "step_claimed": "running",
            "step_heartbeat": "running",
            "artex_dispatch_intent_committed": "running",
            "step_succeeded": "succeeded",
            "step_failed": "failed",
            "step_retry_scheduled": "pending",
            "step_interrupted_unknown": "interrupted_unknown",
            "step_cancelled": "cancelled",
            "step_recovery_retry_authorized": "pending",
            "step_released_before_remote_effect": "pending",
        }
        latest: dict[str, Any] = {}
        cancellation_event_ids = [
            event["event_id"]
            for event in events
            if event["event_type"]
            in {
                "cancellation_requested",
                "workflow_cancelled",
                "workflow_deadline_reached",
            }
        ]
        for event in events:
            step_id = event["step_id"]
            if step_id is not None and (
                event["event_type"] in transition_states
                or event["event_type"] == "step_reconciled"
            ):
                latest[step_id] = event

        for step in steps:
            step_id = step["step_id"]
            event = latest.get(step_id)
            payload: dict[str, Any] = {}
            if event is None:
                expected_state = "pending"
                last_transition_id = 0
            else:
                try:
                    payload = json.loads(event["payload_json"])
                except (TypeError, json.JSONDecodeError) as exc:
                    raise WorkflowError(
                        f"step {step_id} has a malformed transition receipt"
                    ) from exc
                if event["event_type"] == "step_reconciled":
                    expected_state = payload.get("outcome")
                else:
                    expected_state = transition_states[event["event_type"]]
                last_transition_id = event["event_id"]

            if expected_state == "pending" and any(
                event_id > last_transition_id for event_id in cancellation_event_ids
            ):
                expected_state = "cancelled"
            if expected_state not in STEP_STATES or step["state"] != expected_state:
                raise WorkflowError(
                    f"persisted state for step {step_id} does not match its append-only transition history"
                )

            attempt_count = 0
            for step_event in events:
                if step_event["step_id"] != step_id:
                    continue
                try:
                    step_payload = json.loads(step_event["payload_json"])
                except (TypeError, json.JSONDecodeError) as exc:
                    raise WorkflowError(
                        f"step {step_id} has a malformed audit payload"
                    ) from exc
                if type(step_payload.get("attempt")) is int:
                    attempt_count = step_payload["attempt"]
                if step_event["event_type"] == "step_released_before_remote_effect":
                    attempt_count = 0
            if step["attempt_count"] != attempt_count:
                raise WorkflowError(
                    f"persisted attempt count for step {step_id} differs from its audit history"
                )
            expected_idempotency_key = (
                f"{workflow_id}:{step_id}:{attempt_count}" if attempt_count else None
            )
            if step["idempotency_key"] != expected_idempotency_key:
                raise WorkflowError(
                    f"persisted idempotency key for step {step_id} differs from its attempt history"
                )
            expected_not_before = None
            if (
                expected_state == "pending"
                and event is not None
                and event["event_type"]
                in {"step_retry_scheduled", "step_recovery_retry_authorized"}
            ):
                expected_not_before = payload.get("next_attempt_at")
                if not isinstance(expected_not_before, str):
                    raise WorkflowError(
                        f"step {step_id} retry receipt omits its durable backoff deadline"
                    )
            if step["not_before_at"] != expected_not_before:
                raise WorkflowError(
                    f"persisted retry deadline for step {step_id} differs from its audit receipt"
                )
            if step["state"] == "running":
                if not isinstance(step["lease_token"], str) or not step["lease_token"]:
                    raise WorkflowError(f"running step {step_id} has no active lease")
                if (
                    not isinstance(step["heartbeat_at"], str)
                    or not step["heartbeat_at"]
                ):
                    raise WorkflowError(
                        f"running step {step_id} has no heartbeat timestamp"
                    )
            elif step["lease_token"] is not None:
                raise WorkflowError(
                    f"non-running step {step_id} retains an active lease"
                )

            if step["state"] == "succeeded":
                if event is None:
                    raise WorkflowError(f"succeeded step {step_id} has no receipt")
                expected_output = payload.get(
                    "output_sha256", payload.get("evidence_sha256")
                )
                if (
                    not isinstance(expected_output, str)
                    or step["output_sha256"] != expected_output
                ):
                    raise WorkflowError(
                        f"succeeded step {step_id} output digest differs from its receipt"
                    )
            elif step["output_sha256"] is not None:
                raise WorkflowError(
                    f"non-succeeded step {step_id} unexpectedly has a success digest"
                )

    @staticmethod
    def _derive_workflow_state(workflow: sqlite3.Row, steps: Any, events: Any) -> str:
        states = [step["state"] for step in steps]
        cancelled = any(
            event["event_type"] in {"cancellation_requested", "workflow_cancelled"}
            for event in events
        )
        if any(state == "interrupted_unknown" for state in states):
            return "needs_reconciliation"
        if workflow["cancel_reason"] == "deadline exceeded":
            return (
                "cancellation_requested" if "running" in states else "deadline_exceeded"
            )
        if "running" in states:
            return "cancellation_requested" if cancelled else "running"
        if "failed" in states:
            return "failed"
        if cancelled:
            return "cancelled"
        if states and all(state == "succeeded" for state in states):
            return "completed"
        if (
            states
            and all(state in {"succeeded", "cancelled"} for state in states)
            and "cancelled" in states
        ):
            return "cancelled"
        return (
            "ready"
            if WorkflowSupervisor._has_current_approval_from_events(workflow, events)
            else "awaiting_approval"
        )

    @staticmethod
    def _has_current_approval_from_events(workflow: sqlite3.Row, events: Any) -> bool:
        binding = None
        for event in events:
            if event["event_type"] == "dispatch_plan_bound":
                binding = json.loads(event["payload_json"])
        for event in reversed(events):
            if event["event_type"] != "operator_approved":
                continue
            payload = json.loads(event["payload_json"])
            if (
                payload.get("approval_digest") == workflow["approval_digest"]
                and payload.get("dispatch_binding") == binding
            ):
                return True
        return False
