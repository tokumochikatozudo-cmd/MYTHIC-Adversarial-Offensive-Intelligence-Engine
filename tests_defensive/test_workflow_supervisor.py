from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timedelta

import pytest

import mythic_brain.workflow_supervisor as supervisor_module
from mythic_brain.task_registry import create_task_envelope
from mythic_brain.workflow_supervisor import WorkflowError, WorkflowSupervisor


def _contract(task_class: str = "service_inventory") -> dict:
    if task_class == "service_inventory":
        return create_task_envelope(
            task_class,
            inputs={"target": "192.168.56.101", "operator_authorized": True},
        )
    if task_class == "ctf_artifact_analysis":
        return create_task_envelope(
            task_class,
            inputs={
                "challenge_id": "ctf-01",
                "rules_ref": "rules-01",
                "artifact_refs": ["artifact-01"],
            },
        )
    raise AssertionError(task_class)


def _step(
    step_id: str = "dispatch",
    *,
    dependencies: list[str] | None = None,
    capability: str = "non_destructive_lab_inventory",
    effect: str = "remote_mutation",
    idempotent: bool = False,
    attempts: int = 1,
) -> dict:
    return {
        "step_id": step_id,
        "capability": capability,
        "depends_on": dependencies or [],
        "effect": effect,
        "idempotent": idempotent,
        "max_attempts": attempts,
    }


def _create(tmp_path, steps=None, *, deadline_seconds: int = 300):
    store = WorkflowSupervisor(tmp_path / "workflow.sqlite3")
    contract = _contract()
    selected_steps = steps or [_step()]
    workflow = store.create_workflow(
        contract, selected_steps, deadline_seconds=deadline_seconds
    )
    if any(item["effect"] == "remote_mutation" for item in selected_steps):
        target = contract["scope"]["target"]
        dispatch_step_id = next(
            item["step_id"]
            for item in selected_steps
            if item["effect"] == "remote_mutation"
        )
        store.bind_dispatch_plan(
            workflow["workflow_id"],
            dispatch_step_id,
            plan_id="plan-" + ("0" * 32),
            plan_approval_digest="a" * 64,
            company_name="MYTHIC-LAB-" + ("0" * 32),
            target=target,
            task_name="MYTHIC test lab task",
            timeout_seconds=max(60, deadline_seconds),
        )
        workflow = store.get_workflow(workflow["workflow_id"])
    return store, workflow


def _approve(store: WorkflowSupervisor, workflow: dict) -> dict:
    return store.approve_workflow(
        workflow["workflow_id"], workflow["approval_code"], confirm_authorized_lab=True
    )


def _receipt(workflow: dict, evidence_sha256: str) -> dict:
    binding = workflow["dispatch_binding"]
    return {
        "plan_id": binding["plan_id"],
        "plan_approval_digest": binding["plan_approval_digest"],
        "company_name": binding["company_name"],
        "task_id": "77",
        "company_id": 51,
        "task_name": binding["task_name"],
        "target": binding["target"],
        "target_gate": True,
        "turbo": False,
        "goal_sha256": "b" * 64,
        "mythic_context_sha256": "c" * 64,
        "verification_sha256": evidence_sha256,
    }


def test_workflow_is_persisted_and_reopened_with_contract_and_event_integrity(tmp_path):
    store, workflow = _create(tmp_path)
    reopened = WorkflowSupervisor(store.path)
    loaded = reopened.get_workflow(workflow["workflow_id"])
    assert loaded["state"] == "awaiting_approval"
    assert loaded["scope_sha256"] == workflow["scope_sha256"]
    assert loaded["event_chain_valid"] is True
    assert loaded["event_count"] == 2


def test_contract_only_ctf_and_unknown_capabilities_cannot_be_scheduled(tmp_path):
    store = WorkflowSupervisor(tmp_path / "workflow.sqlite3")
    with pytest.raises(WorkflowError, match="no validated workflow execution adapter"):
        store.create_workflow(_contract("ctf_artifact_analysis"), [_step()])
    with pytest.raises(
        WorkflowError, match="not present in the immutable task contract"
    ):
        store.create_workflow(_contract(), [_step(capability="arbitrary_shell")])


@pytest.mark.parametrize(
    "steps, message",
    [
        ([_step("a", dependencies=["b"]), _step("b", dependencies=["a"])], "cycle"),
        ([_step("a"), _step("a")], "unique"),
        (
            [_step(effect="remote_mutation", idempotent=True, attempts=2)],
            "at-most-once",
        ),
        (
            [_step(effect="read_only", idempotent=True, attempts=2)],
            "requires effect classification",
        ),
        (
            [_step(effect="none", idempotent=True, attempts=1)],
            "requires effect classification",
        ),
        ([_step(attempts=6)], "max_attempts"),
    ],
)
def test_invalid_graphs_and_retry_contracts_fail_closed(tmp_path, steps, message):
    store = WorkflowSupervisor(tmp_path / "workflow.sqlite3")
    with pytest.raises(WorkflowError, match=message):
        store.create_workflow(_contract(), steps)


def test_dependencies_require_success_and_completion_requires_current_lease(tmp_path):
    store, workflow = _create(
        tmp_path,
        [
            _step("first"),
            _step(
                "second",
                dependencies=["first"],
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            ),
        ],
    )
    _approve(store, workflow)
    with pytest.raises(WorkflowError, match="dependencies"):
        store.claim_step(workflow["workflow_id"], "second")
    claim = store.claim_step(workflow["workflow_id"], "first")
    with pytest.raises(WorkflowError, match="lease"):
        store.complete_step(
            workflow["workflow_id"], "first", "stale", output_sha256="a" * 64
        )
    store.complete_step(
        workflow["workflow_id"],
        "first",
        claim["lease_token"],
        output_sha256="a" * 64,
        receipt=_receipt(workflow, "a" * 64),
    )
    second = store.claim_step(workflow["workflow_id"], "second")
    store.complete_step(
        workflow["workflow_id"], "second", second["lease_token"], output_sha256="b" * 64
    )
    final = store.get_workflow(workflow["workflow_id"])
    assert final["state"] == "completed"
    assert [item["state"] for item in final["steps"]] == ["succeeded", "succeeded"]


def test_read_only_idempotent_failure_uses_backoff_and_distinct_attempt_key(
    tmp_path, monkeypatch
):
    store, workflow = _create(
        tmp_path,
        [
            _step(
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            )
        ],
    )
    _approve(store, workflow)
    first = store.claim_step(workflow["workflow_id"], "dispatch")
    retry_scheduled = store.fail_step(
        workflow["workflow_id"],
        "dispatch",
        first["lease_token"],
        error_code="temporary_io",
        retryable=True,
    )
    retry_at = datetime.fromisoformat(retry_scheduled["steps"][0]["not_before_at"])
    with pytest.raises(WorkflowError, match="delayed"):
        store.claim_step(workflow["workflow_id"], "dispatch")
    monkeypatch.setattr(supervisor_module, "_now", lambda: retry_at)
    second = store.claim_step(workflow["workflow_id"], "dispatch")
    assert second["attempt"] == 2
    assert second["idempotency_key"] != first["idempotency_key"]
    store.fail_step(
        workflow["workflow_id"],
        "dispatch",
        second["lease_token"],
        error_code="temporary_io",
        retryable=True,
    )
    assert store.get_workflow(workflow["workflow_id"])["state"] == "failed"


def test_manual_edit_cannot_shorten_a_durable_retry_backoff(tmp_path):
    store, workflow = _create(
        tmp_path,
        [
            _step(
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            )
        ],
    )
    _approve(store, workflow)
    claim = store.claim_step(workflow["workflow_id"], "dispatch")
    pending = store.fail_step(
        workflow["workflow_id"],
        "dispatch",
        claim["lease_token"],
        error_code="temporary_read_error",
        retryable=True,
    )
    retry_at = datetime.fromisoformat(pending["steps"][0]["not_before_at"])
    early_retry_at = (retry_at - timedelta(seconds=1)).isoformat()
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE workflow_steps SET not_before_at=? WHERE workflow_id=? AND step_id='dispatch'",
            (early_retry_at, workflow["workflow_id"]),
        )
    with pytest.raises(WorkflowError, match="retry deadline.*audit receipt"):
        store.get_workflow(workflow["workflow_id"])
    with pytest.raises(WorkflowError, match="retry deadline.*audit receipt"):
        store.claim_step(workflow["workflow_id"], "dispatch")


def test_remote_mutation_is_never_retried_even_when_caller_requests_retry(tmp_path):
    store, workflow = _create(tmp_path)
    _approve(store, workflow)
    claim = store.claim_step(workflow["workflow_id"], "dispatch")
    result = store.fail_step(
        workflow["workflow_id"],
        "dispatch",
        claim["lease_token"],
        error_code="remote_timeout",
        retryable=True,
    )
    assert result["state"] == "needs_reconciliation"
    assert result["steps"][0]["state"] == "interrupted_unknown"
    assert result["steps"][0]["attempt_count"] == 1
    with pytest.raises(WorkflowError, match="not permit claims"):
        store.claim_step(workflow["workflow_id"], "dispatch")


def test_crash_recovery_marks_running_mutation_uncertain_without_replay(tmp_path):
    store, workflow = _create(tmp_path)
    _approve(store, workflow)
    store.claim_step(workflow["workflow_id"], "dispatch")
    with pytest.raises(WorkflowError, match="process"):
        store.recover_interrupted(
            workflow["workflow_id"], confirm_process_stopped=False
        )
    recovered = store.recover_interrupted(
        workflow["workflow_id"], confirm_process_stopped=True
    )
    assert recovered["state"] == "needs_reconciliation"
    assert recovered["steps"][0]["state"] == "interrupted_unknown"
    with pytest.raises(WorkflowError, match="does not permit claims"):
        store.claim_step(workflow["workflow_id"], "dispatch")
    with pytest.raises(WorkflowError, match="idempotent non-mutating"):
        store.resolve_interrupted(
            workflow["workflow_id"],
            "dispatch",
            outcome="retry",
            operator_confirmed=True,
            note="do not replay remote mutation",
        )
    resolved = store.resolve_interrupted(
        workflow["workflow_id"],
        "dispatch",
        outcome="succeeded",
        operator_confirmed=True,
        note="ARTEX task reference independently checked",
        evidence_sha256=hashlib.sha256(b"verified ARTEX task record").hexdigest(),
        receipt=_receipt(
            workflow, hashlib.sha256(b"verified ARTEX task record").hexdigest()
        ),
    )
    assert resolved["state"] == "completed"
    assert resolved["steps"][0]["attempt_count"] == 1


def test_crash_recovery_can_retry_only_an_idempotent_read_only_step(
    tmp_path, monkeypatch
):
    store, workflow = _create(
        tmp_path,
        [
            _step(
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            )
        ],
    )
    _approve(store, workflow)
    first = store.claim_step(workflow["workflow_id"], "dispatch")
    store.recover_interrupted(workflow["workflow_id"], confirm_process_stopped=True)
    retried = store.resolve_interrupted(
        workflow["workflow_id"],
        "dispatch",
        outcome="retry",
        operator_confirmed=True,
        note="prior process confirmed stopped; read-only operation is safe to repeat",
    )
    assert retried["state"] == "ready"
    retry_at = datetime.fromisoformat(retried["steps"][0]["not_before_at"])
    monkeypatch.setattr(supervisor_module, "_now", lambda: retry_at)
    second = store.claim_step(workflow["workflow_id"], "dispatch")
    assert second["attempt"] == first["attempt"] + 1
    assert second["idempotency_key"] != first["idempotency_key"]


def test_cancel_is_cooperative_and_blocks_new_claims(tmp_path):
    store, workflow = _create(
        tmp_path,
        [
            _step(
                "active",
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            ),
            _step(
                "queued",
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            ),
        ],
    )
    _approve(store, workflow)
    claim = store.claim_step(workflow["workflow_id"], "active")
    cancelled = store.request_cancel(workflow["workflow_id"], reason="operator stop")
    assert cancelled["state"] == "cancellation_requested"
    assert cancelled["steps"][1]["state"] == "cancelled"
    with pytest.raises(WorkflowError, match="cancellation"):
        store.heartbeat(workflow["workflow_id"], "active", claim["lease_token"])
    final = store.acknowledge_step_cancel(
        workflow["workflow_id"], "active", claim["lease_token"]
    )
    assert final["state"] == "cancelled"


def test_local_worker_failure_after_cancel_is_recorded_as_cancelled_not_failed(
    tmp_path,
):
    store, workflow = _create(
        tmp_path,
        [
            _step(
                "active",
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            )
        ],
    )
    _approve(store, workflow)
    claim = store.claim_step(workflow["workflow_id"], "active")
    store.request_cancel(workflow["workflow_id"], reason="operator stop")
    final = store.fail_step(
        workflow["workflow_id"],
        "active",
        claim["lease_token"],
        error_code="worker_cancelled",
        retryable=True,
    )
    assert final["state"] == "cancelled"
    assert final["steps"][0]["state"] == "cancelled"


def test_cancelling_in_flight_remote_mutation_requires_reconciliation(tmp_path):
    store, workflow = _create(tmp_path)
    _approve(store, workflow)
    claim = store.claim_step(workflow["workflow_id"], "dispatch")
    store.request_cancel(workflow["workflow_id"], reason="operator stop")
    result = store.acknowledge_step_cancel(
        workflow["workflow_id"], "dispatch", claim["lease_token"]
    )
    assert result["state"] == "needs_reconciliation"
    assert result["steps"][0]["state"] == "interrupted_unknown"


def test_cancellation_request_does_not_hide_an_existing_uncertain_mutation(tmp_path):
    store, workflow = _create(tmp_path)
    _approve(store, workflow)
    claim = store.claim_step(workflow["workflow_id"], "dispatch")
    store.fail_step(
        workflow["workflow_id"],
        "dispatch",
        claim["lease_token"],
        error_code="remote_timeout",
        retryable=False,
    )
    cancelled = store.request_cancel(
        workflow["workflow_id"], reason="operator requests no further work"
    )
    assert cancelled["state"] == "needs_reconciliation"
    assert cancelled["steps"][0]["state"] == "interrupted_unknown"


def test_deadline_is_persisted_before_claim_error(tmp_path, monkeypatch):
    store, workflow = _create(tmp_path, deadline_seconds=30)
    _approve(store, workflow)
    expired_at = datetime.fromisoformat(workflow["deadline_at"]) + timedelta(seconds=1)
    monkeypatch.setattr(supervisor_module, "_now", lambda: expired_at)
    with pytest.raises(WorkflowError, match="deadline"):
        store.claim_step(workflow["workflow_id"], "dispatch")
    assert store.get_workflow(workflow["workflow_id"])["state"] == "deadline_exceeded"
    assert (
        store.get_workflow(workflow["workflow_id"])["steps"][0]["state"] == "cancelled"
    )


def test_deadline_during_remote_mutation_preserves_uncertainty_until_reconciled(
    tmp_path, monkeypatch
):
    store, workflow = _create(tmp_path, deadline_seconds=30)
    _approve(store, workflow)
    claim = store.claim_step(workflow["workflow_id"], "dispatch")
    expired_at = datetime.fromisoformat(workflow["deadline_at"]) + timedelta(seconds=1)
    monkeypatch.setattr(supervisor_module, "_now", lambda: expired_at)
    with pytest.raises(WorkflowError, match="deadline"):
        store.complete_step(
            workflow["workflow_id"],
            "dispatch",
            claim["lease_token"],
            output_sha256=hashlib.sha256(b"late result").hexdigest(),
        )
    assert (
        store.get_workflow(workflow["workflow_id"])["state"] == "cancellation_requested"
    )
    uncertain = store.acknowledge_step_cancel(
        workflow["workflow_id"], "dispatch", claim["lease_token"]
    )
    assert uncertain["state"] == "needs_reconciliation"
    resolved = store.resolve_interrupted(
        workflow["workflow_id"],
        "dispatch",
        outcome="succeeded",
        operator_confirmed=True,
        note="external state checked after deadline",
        evidence_sha256=hashlib.sha256(b"external task receipt").hexdigest(),
        receipt=_receipt(
            workflow, hashlib.sha256(b"external task receipt").hexdigest()
        ),
    )
    assert resolved["state"] == "deadline_exceeded"


def test_replan_cannot_expand_scope_and_requires_new_approval(tmp_path):
    store, workflow = _create(
        tmp_path,
        [
            _step(
                "inspect",
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            )
        ],
    )
    approved = _approve(store, workflow)
    with pytest.raises(WorkflowError, match="scope digest"):
        store.append_replan(
            workflow["workflow_id"], [_step("verify")], expected_scope_sha256="0" * 64
        )
    replanned = store.append_replan(
        workflow["workflow_id"],
        [
            _step(
                "verify",
                dependencies=["inspect"],
                capability="evidence_provenance_validation",
                effect="read_only",
                idempotent=True,
                attempts=2,
            )
        ],
        expected_scope_sha256=approved["scope_sha256"],
    )
    assert replanned["state"] == "awaiting_approval"
    assert replanned["approval_code"] != approved["approval_code"]
    _approve(store, replanned)
    first = store.claim_step(workflow["workflow_id"], "inspect")
    store.complete_step(
        workflow["workflow_id"],
        "inspect",
        first["lease_token"],
        output_sha256=hashlib.sha256(b"inspect").hexdigest(),
    )
    second = store.claim_step(workflow["workflow_id"], "verify")
    assert second["attempt"] == 1


def test_workflow_event_history_is_append_only_and_hash_verified(tmp_path):
    store, workflow = _create(tmp_path)
    with sqlite3.connect(store.path) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE workflow_events SET payload_json='{}' WHERE workflow_id=?",
                (workflow["workflow_id"],),
            )
        connection.execute("DROP TRIGGER trg_workflow_events_no_update")
        connection.execute(
            "UPDATE workflow_events SET payload_json='{}' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
    with pytest.raises(WorkflowError, match="event history integrity"):
        store.get_workflow(workflow["workflow_id"])


def test_repeated_claim_cannot_duplicate_a_running_step(tmp_path):
    store, workflow = _create(tmp_path)
    _approve(store, workflow)
    first = store.claim_step(workflow["workflow_id"], "dispatch")
    with pytest.raises(WorkflowError, match="not claimable"):
        store.claim_step(workflow["workflow_id"], "dispatch")
    assert (
        store.get_workflow(workflow["workflow_id"])["steps"][0]["idempotency_key"]
        == first["idempotency_key"]
    )


def test_manual_state_edit_cannot_bypass_the_operator_approval_receipt(tmp_path):
    store, workflow = _create(tmp_path)
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE workflows SET state='ready' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
    with pytest.raises(WorkflowError, match="approval receipt"):
        store.claim_step(workflow["workflow_id"], "dispatch")


def test_manual_workflow_state_edit_cannot_falsely_report_completion(tmp_path):
    store, workflow = _create(tmp_path)
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE workflows SET state='completed' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
    with pytest.raises(WorkflowError, match="workflow state does not match"):
        store.get_workflow(workflow["workflow_id"])


def test_manual_step_state_edit_cannot_forge_a_success_receipt(tmp_path):
    store, workflow = _create(tmp_path)
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE workflow_steps SET state='succeeded',output_sha256=? WHERE workflow_id=? AND step_id='dispatch'",
            (hashlib.sha256(b"forged completion").hexdigest(), workflow["workflow_id"]),
        )
        connection.execute(
            "UPDATE workflows SET state='completed' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
    with pytest.raises(WorkflowError, match="append-only transition history"):
        store.get_workflow(workflow["workflow_id"])


def test_remote_artEx_workflow_cannot_be_approved_without_exact_plan_binding(tmp_path):
    store = WorkflowSupervisor(tmp_path / "workflow.sqlite3")
    workflow = store.create_workflow(_contract(), [_step()])
    with pytest.raises(WorkflowError, match="bound to its exact approved plan"):
        _approve(store, workflow)


def test_one_plan_can_be_reserved_by_only_one_workflow(tmp_path):
    store, first = _create(tmp_path)
    second = store.create_workflow(_contract(), [_step()])
    with pytest.raises(WorkflowError, match="already reserved"):
        store.bind_dispatch_plan(
            second["workflow_id"],
            "dispatch",
            plan_id=first["dispatch_binding"]["plan_id"],
            plan_approval_digest=first["dispatch_binding"]["plan_approval_digest"],
            company_name=first["dispatch_binding"]["company_name"],
            target=first["dispatch_binding"]["target"],
            task_name=first["dispatch_binding"]["task_name"],
            timeout_seconds=300,
        )
    assert (
        store.find_workflow_for_plan(first["dispatch_binding"]["plan_id"])
        == first["workflow_id"]
    )


def test_dispatch_binding_requires_matching_unique_reservation(tmp_path):
    store, workflow = _create(tmp_path)
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "DELETE FROM workflow_plan_bindings WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
    with pytest.raises(WorkflowError, match="unique reservation disagree"):
        store.dispatch_binding(workflow["workflow_id"])


def test_remote_artEx_step_cannot_be_completed_without_verified_receipt(tmp_path):
    store, workflow = _create(tmp_path)
    _approve(store, workflow)
    claim = store.claim_step(workflow["workflow_id"], "dispatch")
    evidence = hashlib.sha256(b"verified ARTEX task").hexdigest()
    with pytest.raises(WorkflowError, match="verified submission receipt"):
        store.complete_step(
            workflow["workflow_id"],
            "dispatch",
            claim["lease_token"],
            output_sha256=evidence,
        )
    store.complete_step(
        workflow["workflow_id"],
        "dispatch",
        claim["lease_token"],
        output_sha256=evidence,
        receipt=_receipt(workflow, evidence),
    )
    assert store.get_workflow(workflow["workflow_id"])["state"] == "completed"


def test_manual_state_edit_cannot_clear_a_durable_cancellation_request(tmp_path):
    store, workflow = _create(tmp_path)
    _approve(store, workflow)
    store.claim_step(workflow["workflow_id"], "dispatch")
    store.request_cancel(workflow["workflow_id"], reason="operator stop")
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE workflows SET state='running' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
    with pytest.raises(WorkflowError, match="cancellation request"):
        store.claim_step(workflow["workflow_id"], "dispatch")


def test_manual_state_edit_cannot_reopen_a_cancelled_pending_workflow(tmp_path):
    store, workflow = _create(tmp_path)
    _approve(store, workflow)
    store.request_cancel(workflow["workflow_id"], reason="cancel before execution")
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE workflows SET state='ready' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
        connection.execute(
            "UPDATE workflow_steps SET state='pending' WHERE workflow_id=?",
            (workflow["workflow_id"],),
        )
    with pytest.raises(WorkflowError, match="append-only transition history"):
        store.claim_step(workflow["workflow_id"], "dispatch")


def test_concurrent_claims_are_capped_and_slot_is_released_on_completion(tmp_path):
    def read_step(step_id: str) -> dict:
        return _step(
            step_id,
            capability="evidence_provenance_validation",
            effect="read_only",
            idempotent=True,
            attempts=2,
        )

    store, workflow = _create(
        tmp_path, [read_step(f"step-{index}") for index in range(1, 6)]
    )
    _approve(store, workflow)
    claims = [
        store.claim_step(workflow["workflow_id"], f"step-{index}")
        for index in range(1, 5)
    ]
    with pytest.raises(WorkflowError, match="concurrent-step ceiling"):
        store.claim_step(workflow["workflow_id"], "step-5")
    store.complete_step(
        workflow["workflow_id"],
        "step-1",
        claims[0]["lease_token"],
        output_sha256=hashlib.sha256(b"slot-released").hexdigest(),
    )
    fifth = store.claim_step(workflow["workflow_id"], "step-5")
    assert fifth["attempt"] == 1
