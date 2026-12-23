from __future__ import annotations

import pytest

from mythic_brain.task_registry import create_task_envelope
from mythic_brain.workflow_supervisor import WorkflowError, WorkflowSupervisor


def _workflow(tmp_path):
    store = WorkflowSupervisor(tmp_path / "handoffs.sqlite3")
    contract = create_task_envelope(
        "ctf_crypto_blessed_execution",
        inputs={
            "challenge_id": "crypto_blessed",
            "intake_id": "intake-test",
            "planning_preview_id": "plan-test",
            "host": "93.184.216.34",
            "port": "49152",
        },
    )
    steps = [
        {
            "step_id": "preflight",
            "capability": "ctf_crypto_blessed_preflight",
            "depends_on": [],
            "effect": "read_only",
            "idempotent": True,
            "max_attempts": 2,
        },
        {
            "step_id": "execute",
            "capability": "ctf_crypto_blessed_session",
            "depends_on": ["preflight"],
            "effect": "remote_mutation",
            "idempotent": False,
            "max_attempts": 1,
        },
        {
            "step_id": "verify",
            "capability": "ctf_crypto_blessed_verification",
            "depends_on": ["execute"],
            "effect": "read_only",
            "idempotent": True,
            "max_attempts": 2,
        },
    ]
    workflow = store.create_workflow(contract, steps, deadline_seconds=600)
    store.approve_workflow(
        workflow["workflow_id"],
        workflow["approval_code"],
        confirm_authorized_lab=True,
    )
    return store, workflow["workflow_id"]


def test_component_handoff_is_hash_chained_and_content_addressed(tmp_path):
    store, workflow_id = _workflow(tmp_path)
    claim = store.claim_step(workflow_id, "preflight")
    digest = "a" * 64
    store.complete_step(
        workflow_id,
        "preflight",
        claim["lease_token"],
        output_sha256=digest,
        receipt={
            "schema_version": 1,
            "adapter_id": "ctf_crypto_blessed_preflight",
            "adapter_version": 1,
            "output_sha256": digest,
            "output_ref": f"sha256:{digest}",
        },
    )
    handoff = store.record_component_handoff(
        workflow_id,
        "intake",
        "crypto_blessed_adapter",
        artifact_sha256=digest,
        artifact_kind="preflight_manifest",
        trust_state="source_provenance_preserved",
        step_id="preflight",
    )
    assert handoff["artifact_sha256"] == "a" * 64
    assert "content" not in handoff
    assert store.component_handoffs(workflow_id) == [handoff]
    assert store.get_workflow(workflow_id)["event_chain_valid"] is True


def test_only_completion_verifier_can_emit_verified_handoff(tmp_path):
    store, workflow_id = _workflow(tmp_path)
    with pytest.raises(WorkflowError, match="only the independent completion verifier"):
        store.record_component_handoff(
            workflow_id,
            "nariq",
            "mythic_orchestrator",
            artifact_sha256="b" * 64,
            artifact_kind="verified_completion_report",
            trust_state="independently_verified",
        )


def test_handoff_digest_must_match_completed_step_receipt(tmp_path):
    store, workflow_id = _workflow(tmp_path)
    claim = store.claim_step(workflow_id, "preflight")
    digest = "d" * 64
    store.complete_step(
        workflow_id,
        "preflight",
        claim["lease_token"],
        output_sha256=digest,
        receipt={
            "schema_version": 1,
            "adapter_id": "ctf_crypto_blessed_preflight",
            "adapter_version": 1,
            "output_sha256": digest,
            "output_ref": f"sha256:{digest}",
        },
    )
    with pytest.raises(WorkflowError, match="digest or source identity"):
        store.record_component_handoff(
            workflow_id,
            "intake",
            "crypto_blessed_adapter",
            artifact_sha256="e" * 64,
            artifact_kind="preflight_manifest",
            trust_state="source_provenance_preserved",
            step_id="preflight",
        )


def test_unregistered_components_and_artifact_kinds_fail_closed(tmp_path):
    store, workflow_id = _workflow(tmp_path)
    with pytest.raises(WorkflowError, match="not a registered"):
        store.record_component_handoff(
            workflow_id,
            "unknown_component",
            "evidence_ledger",
            artifact_sha256="c" * 64,
            artifact_kind="execution_report",
            trust_state="adapter_report_unverified",
        )
    with pytest.raises(WorkflowError, match="artifact kind or trust state"):
        store.record_component_handoff(
            workflow_id,
            "crypto_blessed_adapter",
            "evidence_ledger",
            artifact_sha256="c" * 64,
            artifact_kind="arbitrary_blob",
            trust_state="adapter_report_unverified",
        )
