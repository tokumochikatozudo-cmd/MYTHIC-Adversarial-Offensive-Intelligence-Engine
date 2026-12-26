from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from threading import Lock
from unittest.mock import patch

import pytest

import mythic_brain.workflow_supervisor as supervisor_module
from mythic_brain.artex_adapter import ArtexTaskResult
from mythic_brain.unified_orchestrator import (
    _dispatch_marker_path,
    create_plan,
    load_plan,
)
from mythic_brain.workflow_dispatch import (
    WorkflowDispatchError,
    create_dispatch_workflow,
    create_execution_workflow,
    dispatch_workflow,
    reconcile_dispatch_workflow,
    verify_dispatch_completion,
)
from mythic_brain.workflow_runtime import (
    WorkflowRuntimeError,
    observe_artex_lifecycle,
    recover_execution_workflow,
    run_execution_workflow,
    supervise_artex_until_terminal,
)
from mythic_brain.workflow_supervisor import WorkflowError, WorkflowSupervisor


def _route():
    return {
        "route": "authorized_lab_task",
        "confidence": 0.99,
        "probabilities": {
            "authorized_lab_task": 0.99,
            "local_defensive_review": 0.005,
            "out_of_scope": 0.005,
        },
        "model": "OpenMythos-test",
        "needs_human_review": True,
    }


def _model(*_args, **_kwargs):
    import json

    return {
        "content": json.dumps(
            {
                "intent": "authorized_lab_task",
                "profile": "service_inventory",
                "risk_flags": [],
            }
        ),
        "model": "NariQ-test",
        "duration_ms": 1,
    }


class _FakeArtexClient:
    credential_profile = "operator"

    def __init__(
        self, *, fail_auth=False, fail_create=False, locate_status="verified_task", task_id="77"
    ):
        self.fail_auth = fail_auth
        self.fail_create = fail_create
        self.task_id = str(task_id)
        self.locate_status = locate_status
        self.create_calls = []
        self.verify_calls = []
        self.locate_calls = []
        self.evidence_calls = []
        self.completion_snapshot = None
        self.live_status = "running"
        self.live_statuses = []

    def _ensure_token(self):
        if self.fail_auth:
            raise RuntimeError("simulated authentication failure")

    def create_local_lab_task(self, **kwargs):
        self.create_calls.append(kwargs)
        if self.fail_create:
            raise RuntimeError(
                "simulated connection loss after remote company/task writes"
            )
        return ArtexTaskResult(
            base_url="http://127.0.0.1:8787",
            company_id=51,
            company_name=kwargs["company_name"],
            task_id=self.task_id,
            task_name=kwargs["name"],
            target=kwargs["target"],
            target_gate=True,
            turbo=False,
            raw_task={"id": self.task_id},
        )

    def verify_local_lab_task_submission(
        self,
        *,
        task_id,
        company_id,
        company_name,
        task_name,
        target,
        expected_goal=None,
        expected_mythic_context_sha256=None,
    ):
        self.verify_calls.append((task_id, company_id, task_name, target))
        return {
            "task_id": str(task_id),
            "company_id": company_id,
            "company_name": company_name,
            "task_name": task_name,
            "target": target,
            "target_gate": True,
            "turbo": False,
            "goal_sha256": hashlib.sha256(expected_goal.encode()).hexdigest()
            if expected_goal is not None
            else None,
            "mythic_context_sha256": expected_mythic_context_sha256,
            "evidence_sha256": hashlib.sha256(
                f"{task_id}:{company_id}:{task_name}:{target}".encode()
            ).hexdigest(),
        }

    def locate_local_lab_submission(
        self,
        *,
        company_name,
        task_name,
        target,
        expected_goal=None,
        expected_mythic_context_sha256=None,
    ):
        self.locate_calls.append((company_name, task_name, target))
        if self.locate_status == "verified_task":
            verification = self.verify_local_lab_task_submission(
                task_id=self.task_id,
                company_id=51,
                company_name=company_name,
                task_name=task_name,
                target=target,
                expected_goal=expected_goal,
                expected_mythic_context_sha256=expected_mythic_context_sha256,
            )
            return {
                "status": "verified_task",
                "company_id": 51,
                "task": verification,
            }
        return {"status": self.locate_status, "company_id": 51, "task": None}

    def task_evidence_bundle(self, task_id, *, activity_limit=500):
        self.evidence_calls.append((str(task_id), activity_limit))
        if self.completion_snapshot is None:
            raise RuntimeError("completion snapshot fixture was not configured")
        return self.completion_snapshot

    def task(self, task_id):
        status = self.live_statuses.pop(0) if self.live_statuses else self.live_status
        task_name = self.create_calls[-1]["name"] if self.create_calls else "unknown"
        return {
            "id": str(task_id),
            "name": task_name,
            "company_ids": [51],
            "target_gate": True,
            "turbo": False,
            "status": status,
        }


def _setup(tmp_path: Path, *, evidence_page_size: int | None = None):
    plan_root = tmp_path / "plans"
    db_path = tmp_path / "workflows.sqlite3"
    supervisor = WorkflowSupervisor(db_path)
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        plan_kwargs = {}
        if evidence_page_size is not None:
            plan_kwargs["evidence_activity_page_size"] = evidence_page_size
        plan = create_plan(
            request="Assess my own isolated private lab host using a non-destructive service inventory.",
            target="192.168.56.101",
            timeout_seconds=600,
            model_timeout_seconds=60,
            route_fn=lambda _value: _route(),
            model_fn=_model,
            **plan_kwargs,
        )
        workflow = create_dispatch_workflow(plan["plan_id"], supervisor=supervisor)
    return plan_root, supervisor, plan, workflow


def _dispatch(plan_root, supervisor, plan, workflow, client):
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        return dispatch_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            plan_approval_code=plan["approval_code"],
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )


def test_model_assessments_are_digest_bound_advisory_handoffs(tmp_path):
    _plan_root, supervisor, plan, workflow = _setup(tmp_path)
    handoffs = supervisor.component_handoffs(workflow["workflow_id"])
    by_source = {item["source_component"]: item for item in handoffs}
    for source in ("openmythos", "nariq"):
        assert by_source[source]["destination_component"] == "mythic_orchestrator"
        assert by_source[source]["trust_state"] == "advisory_unverified"
        expected = hashlib.sha256(
            json.dumps(
                plan[source], ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest()
        assert by_source[source]["artifact_sha256"] == expected


def _reconcile(plan_root, supervisor, workflow, client):
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        return reconcile_dispatch_workflow(
            workflow["workflow_id"],
            confirm_process_stopped=True,
            client=client,
            supervisor=supervisor,
        )


def _completion_fixture(tmp_path, workflow, plan, client):
    task_id = str(getattr(client, "task_id", "77"))
    activity = {
        "seq": 10,
        "worker": "work#1",
        "kind": "result",
        "summary": "Service inventory evidence captured.",
    }
    client.completion_snapshot = {
        "source": "ARTEX",
        "task_id": task_id,
        "task": {
            "id": task_id,
            "name": plan["task_name"],
            "company_ids": [51],
            "target_gate": True,
            "turbo": False,
            "status": "done",
        },
        "outcome": {"task_id": int(task_id), "status": "done"},
        "scope": {"scope": [{"kind": "ip", "value": plan["target"]}]},
        "goals": [{"id": "goal-1", "text": plan["task_goal"]}],
        "completeness": {
            "activity": {"may_have_more": False},
            "findings": {"may_be_truncated": False},
            "intents": {"may_be_truncated": False},
            "exploration_graph": {"may_be_truncated": False},
            "retests": {"may_be_truncated": False},
            "egress": {"audit_written": True, "entries_truncated": False},
        },
        "activity": {"items": [activity]},
        "findings": [],
        "intents": [],
        "graph": {"nodes": []},
        "egress": {"audit_written": True, "entries_truncated": False, "entries": []},
    }
    artifact_root = tmp_path / "completion-artifacts"
    artifact_root.mkdir(parents=True, exist_ok=True)
    output_values = [
        (
            "inventory",
            "service_inventory",
            {"target": plan["target"], "collection_complete": True, "services": []},
        ),
        (
            "scope",
            "scope_observation",
            {
                "approved_target": plan["target"],
                "observed_target": plan["target"],
                "scope_match": True,
                "observed_scope": [{"kind": "ip", "value": plan["target"]}],
            },
        ),
        (
            "evidence",
            "evidence_references",
            {
                "references": [
                    {
                        "source": "ARTEX",
                        "record_type": "activity",
                        "record_id": "10",
                        "sha256": hashlib.sha256(
                            json.dumps(
                                activity, sort_keys=True, separators=(",", ":")
                            ).encode()
                        ).hexdigest(),
                    }
                ]
            },
        ),
    ]
    outputs = []
    for output_id, output_type, value in output_values:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        filename = f"{output_type}.json"
        (artifact_root / filename).write_bytes(raw)
        outputs.append(
            {
                "output_id": output_id,
                "output_type": output_type,
                "path": filename,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw),
            }
        )
    manifest = {
        "schema_version": 1,
        "workflow_id": workflow["workflow_id"],
        "task_id": task_id,
        "task_class_id": "service_inventory",
        "task_class_version": 1,
        "outputs": outputs,
        "claims": [
            {
                "claim_id": "claim-1",
                "text": "Inventory captured.",
                "evidence_refs": ["inventory", "scope", "evidence"],
            }
        ],
        "limitations": ["Service observations require human review."],
    }
    manifest_path = tmp_path / "completion-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path, artifact_root


def test_workflow_dispatch_requires_both_approval_codes_before_artEx_mutation(tmp_path):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        pytest.raises(WorkflowDispatchError, match="workflow approval code"),
    ):
        dispatch_workflow(
            workflow["workflow_id"],
            workflow_approval_code="wrong",
            plan_approval_code=plan["approval_code"],
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )
    assert client.create_calls == []
    assert (
        supervisor.get_workflow(workflow["workflow_id"])["state"] == "awaiting_approval"
    )
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        pytest.raises(WorkflowDispatchError, match="plan approval code"),
    ):
        dispatch_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            plan_approval_code="wrong",
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )
    assert (
        supervisor.get_workflow(workflow["workflow_id"])["state"] == "awaiting_approval"
    )


def test_workflow_dispatch_completes_only_after_independent_artEx_verification(
    tmp_path,
):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    completed = _dispatch(plan_root, supervisor, plan, workflow, client)
    assert completed["state"] == "completed"
    assert completed["steps"][0]["state"] == "succeeded"
    assert len(client.create_calls) == 1
    assert client.create_calls[0]["company_name"] == plan["company_name"]
    assert client.verify_calls == [("77", 51, plan["task_name"], plan["target"])]
    assert completed["dispatch_binding"]["plan_id"] == plan["plan_id"]
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        assert load_plan(plan["plan_id"])["state"] == "submitted"
        with pytest.raises(WorkflowDispatchError):
            dispatch_workflow(
                workflow["workflow_id"],
                workflow_approval_code=workflow["approval_code"],
                plan_approval_code=plan["approval_code"],
                confirm_authorized_lab=True,
                client=client,
                supervisor=supervisor,
            )
    assert len(client.create_calls) == 1


def test_crash_after_remote_submission_before_local_receipt_is_reconciled_without_replay(
    tmp_path, monkeypatch
):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    original_complete = supervisor.complete_step

    def crash_before_local_receipt(*_args, **_kwargs):
        raise RuntimeError(
            "simulated MYTHIC process interruption before receipt commit"
        )

    monkeypatch.setattr(supervisor, "complete_step", crash_before_local_receipt)
    with pytest.raises(WorkflowDispatchError, match="must be reconciled"):
        _dispatch(plan_root, supervisor, plan, workflow, client)
    assert (
        supervisor.get_workflow(workflow["workflow_id"])["state"]
        == "needs_reconciliation"
    )
    assert len(client.create_calls) == 1
    monkeypatch.setattr(supervisor, "complete_step", original_complete)
    reconciled = _reconcile(plan_root, supervisor, workflow, client)
    assert reconciled["state"] == "completed"
    assert len(client.create_calls) == 1
    assert len(client.verify_calls) == 2


def test_durable_dispatch_intent_prevents_replay_if_marker_and_plan_state_are_lost(
    tmp_path, monkeypatch
):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    original_complete = supervisor.complete_step

    def crash_before_local_receipt(*_args, **_kwargs):
        raise RuntimeError("simulated interruption after ARTEX accepted the task")

    monkeypatch.setattr(supervisor, "complete_step", crash_before_local_receipt)
    with pytest.raises(WorkflowDispatchError, match="must be reconciled"):
        _dispatch(plan_root, supervisor, plan, workflow, client)
    assert supervisor.dispatch_intent_recorded(workflow["workflow_id"]) is True
    assert len(client.create_calls) == 1

    # Simulate loss/rollback of both mutable filesystem indicators. The
    # write-ahead SQLite event must still force read-only remote reconciliation.
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        marker = _dispatch_marker_path(plan["plan_id"])
    marker.unlink()
    plan_path = plan_root / f"{plan['plan_id']}.json"
    import json

    record = json.loads(plan_path.read_text(encoding="utf-8"))
    record["state"] = "awaiting_approval"
    for key in (
        "dispatch_started_at",
        "operator_attested_authorized_lab",
        "dispatch_finished_at",
        "artex",
    ):
        record.pop(key, None)
    plan_path.write_text(json.dumps(record), encoding="utf-8")

    monkeypatch.setattr(supervisor, "complete_step", original_complete)
    reconciled = _reconcile(plan_root, supervisor, workflow, client)
    assert reconciled["state"] == "completed"
    assert len(client.create_calls) == 1
    assert len(client.locate_calls) == 1


def test_crash_after_write_ahead_intent_before_marker_never_releases_for_replay(
    tmp_path, monkeypatch
):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient(locate_status="not_found")
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        patch(
            "mythic_brain.unified_orchestrator._write_dispatch_marker",
            side_effect=OSError("simulated marker write failure after durable intent"),
        ),
        pytest.raises(WorkflowDispatchError, match="must be reconciled"),
    ):
        _dispatch(plan_root, supervisor, plan, workflow, client)

    current = supervisor.get_workflow(workflow["workflow_id"])
    assert current["state"] == "needs_reconciliation"
    assert current["steps"][0]["state"] == "interrupted_unknown"
    assert supervisor.dispatch_intent_recorded(workflow["workflow_id"]) is True
    assert client.create_calls == []

    # No marker exists, but the durable intent prevents the pre-marker release
    # branch from reopening the step. Remote lookup is read-only and inconclusive.
    with pytest.raises(WorkflowDispatchError, match="no replay is permitted"):
        _reconcile(plan_root, supervisor, workflow, client)
    assert client.create_calls == []
    assert len(client.locate_calls) == 1


def test_cancellation_after_marker_but_before_artEx_post_prevents_submission(tmp_path):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient(locate_status="not_found")
    from mythic_brain import unified_orchestrator

    original_write_marker = unified_orchestrator._write_dispatch_marker

    def write_marker_then_cancel(plan_id: str) -> None:
        original_write_marker(plan_id)
        supervisor.request_cancel(
            workflow["workflow_id"], reason="operator cancelled before remote POST"
        )

    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        patch(
            "mythic_brain.unified_orchestrator._write_dispatch_marker",
            side_effect=write_marker_then_cancel,
        ),
        pytest.raises(WorkflowDispatchError, match="uncertain and must be reconciled"),
    ):
        _dispatch(plan_root, supervisor, plan, workflow, client)

    current = supervisor.get_workflow(workflow["workflow_id"])
    assert current["state"] == "needs_reconciliation"
    assert current["steps"][0]["state"] == "interrupted_unknown"
    assert supervisor.dispatch_intent_recorded(workflow["workflow_id"]) is True
    assert client.create_calls == []
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        assert _dispatch_marker_path(plan["plan_id"]).exists()


def test_crash_after_marker_before_plan_state_write_uses_deterministic_remote_identity(
    tmp_path,
):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    supervisor.approve_workflow(
        workflow["workflow_id"],
        workflow["approval_code"],
        confirm_authorized_lab=True,
    )
    supervisor.claim_step(workflow["workflow_id"], "dispatch")
    supervisor.recover_interrupted(
        workflow["workflow_id"], confirm_process_stopped=True
    )
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        marker = _dispatch_marker_path(plan["plan_id"])
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("simulated durable dispatch marker", encoding="utf-8")
    client = _FakeArtexClient()
    reconciled = _reconcile(plan_root, supervisor, workflow, client)
    assert reconciled["state"] == "completed"
    assert client.create_calls == []
    assert len(client.locate_calls) == 1


def test_uncertain_dispatch_with_partial_company_stays_blocked_and_is_not_replayed(
    tmp_path,
):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient(fail_create=True, locate_status="company_only")
    with pytest.raises(WorkflowDispatchError, match="must be reconciled"):
        _dispatch(plan_root, supervisor, plan, workflow, client)
    with pytest.raises(WorkflowDispatchError, match="no replay is permitted"):
        _reconcile(plan_root, supervisor, workflow, client)
    assert (
        supervisor.get_workflow(workflow["workflow_id"])["state"]
        == "needs_reconciliation"
    )
    assert len(client.create_calls) == 1
    assert len(client.locate_calls) == 1


def test_pre_marker_authentication_failure_releases_claim_for_safe_retry(tmp_path):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient(fail_auth=True)
    with pytest.raises(WorkflowDispatchError, match="no ARTEX mutation started"):
        _dispatch(plan_root, supervisor, plan, workflow, client)
    ready = supervisor.get_workflow(workflow["workflow_id"])
    assert ready["state"] == "ready"
    assert ready["steps"][0]["state"] == "pending"
    assert client.create_calls == []
    successful_client = _FakeArtexClient()
    completed = _dispatch(plan_root, supervisor, plan, workflow, successful_client)
    assert completed["state"] == "completed"
    assert len(successful_client.create_calls) == 1


def test_process_crash_before_marker_releases_interrupted_claim_after_confirmation(
    tmp_path,
):
    plan_root, supervisor, _plan, workflow = _setup(tmp_path)
    supervisor.approve_workflow(
        workflow["workflow_id"],
        workflow["approval_code"],
        confirm_authorized_lab=True,
    )
    supervisor.claim_step(workflow["workflow_id"], "dispatch")
    supervisor.recover_interrupted(
        workflow["workflow_id"], confirm_process_stopped=True
    )
    client = _FakeArtexClient()
    ready = _reconcile(plan_root, supervisor, workflow, client)
    assert ready["state"] == "ready"
    assert ready["steps"][0]["state"] == "pending"
    assert client.locate_calls == []
    assert client.create_calls == []


def test_architecture_snapshot_drift_is_rejected_before_marker_and_artEx_write(
    tmp_path,
):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    changed_snapshot = {
        "version": "changed-v2",
        "sha256": "f" * 64,
        "content": "# Changed snapshot",
    }
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        patch(
            "mythic_brain.architecture_snapshot.load_architecture_snapshot",
            return_value=changed_snapshot,
        ),
        pytest.raises(WorkflowDispatchError, match="no ARTEX mutation started"),
    ):
        dispatch_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            plan_approval_code=plan["approval_code"],
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )
    assert client.create_calls == []
    assert supervisor.get_workflow(workflow["workflow_id"])["state"] == "ready"
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        assert not _dispatch_marker_path(plan["plan_id"]).exists()


def test_dispatch_plan_tampering_after_workflow_binding_is_rejected(tmp_path):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    path = plan_root / f"{plan['plan_id']}.json"
    import json

    record = json.loads(path.read_text(encoding="utf-8"))
    record["company_name"] = "MYTHIC-LAB-" + ("f" * 32)
    path.write_text(json.dumps(record), encoding="utf-8")
    client = _FakeArtexClient()
    with pytest.raises(WorkflowDispatchError):
        _dispatch(plan_root, supervisor, plan, workflow, client)
    assert client.create_calls == []


def test_workflow_verify_reads_task_evidence_and_persists_separate_completion_receipt(
    tmp_path,
):
    plan_root, supervisor, plan, workflow = _setup(tmp_path, evidence_page_size=750)
    client = _FakeArtexClient()
    submitted = _dispatch(plan_root, supervisor, plan, workflow, client)
    assert submitted["state"] == "completed"
    manifest_path, artifact_root = _completion_fixture(tmp_path, workflow, plan, client)

    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        report = verify_dispatch_completion(
            workflow["workflow_id"],
            manifest_path=str(manifest_path),
            artifact_root=str(artifact_root),
            client=client,
            supervisor=supervisor,
            report_store_root=str(tmp_path / "verification-reports"),
        )

    assert report["status"] == "completed_verified"
    assert report["human_review_required"] is True
    assert Path(report["report_path"]).is_file()
    assert client.create_calls and len(client.create_calls) == 1
    assert client.evidence_calls == [("77", 750)]


def test_workflow_verify_never_treats_incomplete_artEx_stream_as_verified(tmp_path):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    _dispatch(plan_root, supervisor, plan, workflow, client)
    manifest_path, artifact_root = _completion_fixture(tmp_path, workflow, plan, client)
    client.completion_snapshot["completeness"]["activity"]["may_have_more"] = True

    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        report = verify_dispatch_completion(
            workflow["workflow_id"],
            manifest_path=str(manifest_path),
            artifact_root=str(artifact_root),
            client=client,
            supervisor=supervisor,
            report_store_root=str(tmp_path / "verification-reports"),
        )

    assert report["status"] == "completed_unverified"
    assert Path(report["report_path"]).is_file()
    assert len(client.create_calls) == 1


def test_full_execution_runtime_runs_preflight_dispatch_postflight_and_observes_external_task(
    tmp_path,
):
    plan_root = tmp_path / "plans"
    supervisor = WorkflowSupervisor(tmp_path / "workflows.sqlite3")
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        plan = create_plan(
            request="Assess my own isolated private lab host using a non-destructive service inventory.",
            target="192.168.56.101",
            timeout_seconds=600,
            model_timeout_seconds=60,
            route_fn=lambda _value: _route(),
            model_fn=_model,
        )
        workflow = create_execution_workflow(plan["plan_id"], supervisor=supervisor)

    client = _FakeArtexClient()
    import mythic_brain.workflow_runtime as runtime_module

    active_workers = 0
    max_active_workers = 0
    worker_lock = Lock()
    original_adapter = runtime_module._execute_provenance_adapter

    def tracked_adapter(*args, **kwargs):
        nonlocal active_workers, max_active_workers
        with worker_lock:
            active_workers += 1
            max_active_workers = max(max_active_workers, active_workers)
        time.sleep(0.05)
        try:
            return original_adapter(*args, **kwargs)
        finally:
            with worker_lock:
                active_workers -= 1

    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        pytest.raises(WorkflowDispatchError, match="dependencies"),
    ):
        dispatch_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            plan_approval_code=plan["approval_code"],
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )
    assert client.create_calls == []

    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        patch(
            "mythic_brain.workflow_runtime._artifact_root",
            return_value=tmp_path / "workflow-artifacts",
        ),
        patch.object(
            runtime_module, "_execute_provenance_adapter", side_effect=tracked_adapter
        ),
    ):
        completed = run_execution_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            plan_approval_code=plan["approval_code"],
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )

    assert completed["state"] == "completed"
    assert [step["state"] for step in completed["steps"]] == [
        "succeeded",
        "succeeded",
        "succeeded",
        "succeeded",
        "succeeded",
    ]
    assert (
        completed["completion_semantics"]
        == "workflow_steps_completed_not_external_objective"
    )
    assert len(client.create_calls) == 1
    assert max_active_workers >= 2
    assert (
        supervisor.step_receipt(workflow["workflow_id"], "preflight")["adapter_id"]
        == "evidence_provenance_validation"
    )
    assert (
        supervisor.step_receipt(workflow["workflow_id"], "postflight")["adapter_id"]
        == "evidence_provenance_validation"
    )
    assert (
        supervisor.step_receipt(workflow["workflow_id"], "final_audit")["adapter_id"]
        == "evidence_provenance_validation"
    )
    preflight_receipt = supervisor.step_receipt(workflow["workflow_id"], "preflight")
    artifact_path = (
        tmp_path
        / "workflow-artifacts"
        / preflight_receipt["output_sha256"][:2]
        / f"{preflight_receipt['output_sha256']}.json"
    )
    artifact_path.write_text("{}", encoding="utf-8")
    with (
        patch(
            "mythic_brain.workflow_runtime._artifact_root",
            return_value=tmp_path / "workflow-artifacts",
        ),
        pytest.raises(WorkflowRuntimeError, match="content-address verification"),
    ):
        runtime_module._verify_artifact_receipt(preflight_receipt)

    client.live_statuses = ["running", "done"]
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        running = observe_artex_lifecycle(
            workflow["workflow_id"], client=client, supervisor=supervisor
        )
        with pytest.raises(WorkflowDispatchError, match="terminal observation"):
            verify_dispatch_completion(
                workflow["workflow_id"],
                manifest_path="unused.json",
                artifact_root="unused",
                client=client,
                supervisor=supervisor,
            )
        with patch("mythic_brain.workflow_runtime.time.sleep"):
            done = supervise_artex_until_terminal(
                workflow["workflow_id"],
                client=client,
                supervisor=supervisor,
                poll_interval_seconds=1,
                max_polls=3,
                max_duration_seconds=10,
            )
    assert running["status"] == "running"
    assert done["status"] == "done"
    assert done["sequence"] == 2
    assert supervisor.get_workflow(workflow["workflow_id"])["external_task"] == done
    manifest_path, artifact_root = _completion_fixture(tmp_path, workflow, plan, client)
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        report = verify_dispatch_completion(
            workflow["workflow_id"],
            manifest_path=str(manifest_path),
            artifact_root=str(artifact_root),
            client=client,
            supervisor=supervisor,
            report_store_root=str(tmp_path / "verification-reports"),
        )
    assert report["status"] == "completed_verified"


def test_full_execution_runtime_rejects_scope_drift_before_any_artEx_submission(
    tmp_path,
):
    plan_root = tmp_path / "plans"
    supervisor = WorkflowSupervisor(tmp_path / "workflows.sqlite3")
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        plan = create_plan(
            request="Assess my own isolated private lab host using a non-destructive service inventory.",
            target="192.168.56.101",
            timeout_seconds=600,
            model_timeout_seconds=60,
            route_fn=lambda _value: _route(),
            model_fn=_model,
        )
        workflow = create_execution_workflow(plan["plan_id"], supervisor=supervisor)
    client = _FakeArtexClient()
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        patch(
            "mythic_brain.workflow_runtime.load_architecture_snapshot",
            return_value={"version": "drift", "sha256": "f" * 64, "content": "changed"},
        ),
        pytest.raises(WorkflowRuntimeError, match="architecture snapshot changed"),
    ):
        run_execution_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            plan_approval_code=plan["approval_code"],
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )
    assert client.create_calls == []
    assert supervisor.get_workflow(workflow["workflow_id"])["state"] == "ready"


def test_full_runtime_retries_idempotent_local_adapter_without_replaying_remote_dispatch(
    tmp_path, monkeypatch
):
    plan_root = tmp_path / "plans"
    supervisor = WorkflowSupervisor(tmp_path / "workflows.sqlite3")
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        plan = create_plan(
            request="Assess my own isolated private lab host using a non-destructive service inventory.",
            target="192.168.56.101",
            timeout_seconds=600,
            model_timeout_seconds=60,
            route_fn=lambda _value: _route(),
            model_fn=_model,
        )
        workflow = create_execution_workflow(plan["plan_id"], supervisor=supervisor)

    import mythic_brain.workflow_runtime as runtime_module

    original_adapter = runtime_module._execute_provenance_adapter
    failed_once = False

    def flaky_adapter(workflow_id, step, store):
        nonlocal failed_once
        if step["step_id"] == "preflight" and not failed_once:
            failed_once = True
            raise OSError("simulated transient local read failure")
        return original_adapter(workflow_id, step, store)

    monkeypatch.setattr(runtime_module, "_execute_provenance_adapter", flaky_adapter)
    monkeypatch.setattr(supervisor_module, "RETRY_BACKOFF_BASE_SECONDS", 0)
    client = _FakeArtexClient()
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        patch(
            "mythic_brain.workflow_runtime._artifact_root",
            return_value=tmp_path / "workflow-artifacts",
        ),
        pytest.raises(WorkflowRuntimeError, match="local adapter worker"),
    ):
        run_execution_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            plan_approval_code=plan["approval_code"],
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )

    interrupted = supervisor.get_workflow(workflow["workflow_id"])
    assert interrupted["steps"][0]["state"] == "pending"
    assert interrupted["steps"][0]["not_before_at"] is not None
    assert interrupted["steps"][1]["state"] == "succeeded"
    assert interrupted["steps"][2]["state"] == "pending"
    assert client.create_calls == []

    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        patch(
            "mythic_brain.workflow_runtime._artifact_root",
            return_value=tmp_path / "workflow-artifacts",
        ),
    ):
        completed = run_execution_workflow(
            workflow["workflow_id"],
            workflow_approval_code=workflow["approval_code"],
            plan_approval_code=plan["approval_code"],
            confirm_authorized_lab=True,
            client=client,
            supervisor=supervisor,
        )
    assert completed["state"] == "completed"
    assert len(client.create_calls) == 1


def test_runtime_recovery_retries_only_interrupted_local_read_only_steps(tmp_path):
    plan_root = tmp_path / "plans"
    supervisor = WorkflowSupervisor(tmp_path / "workflows.sqlite3")
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        plan = create_plan(
            request="Assess my own isolated private lab host using a non-destructive service inventory.",
            target="192.168.56.101",
            timeout_seconds=600,
            model_timeout_seconds=60,
            route_fn=lambda _value: _route(),
            model_fn=_model,
        )
        workflow = create_execution_workflow(plan["plan_id"], supervisor=supervisor)
    supervisor.approve_workflow(
        workflow["workflow_id"], workflow["approval_code"], confirm_authorized_lab=True
    )
    supervisor.claim_step(workflow["workflow_id"], "preflight")
    supervisor.claim_step(workflow["workflow_id"], "scope_check")

    recovered = recover_execution_workflow(
        workflow["workflow_id"],
        confirm_previous_process_stopped=True,
        supervisor=supervisor,
    )
    assert recovered["state"] == "ready"
    assert [step["state"] for step in recovered["steps"]] == [
        "pending",
        "pending",
        "pending",
        "pending",
        "pending",
    ]
    events = supervisor.events(workflow["workflow_id"])
    assert (
        sum(event["event_type"] == "step_recovery_retry_authorized" for event in events)
        == 2
    )
    assert not any(
        event["event_type"] == "artex_dispatch_intent_committed" for event in events
    )


def test_runtime_recovery_never_retries_an_interrupted_artEx_mutation(tmp_path):
    plan_root, supervisor, _plan, workflow = _setup(tmp_path)
    supervisor.approve_workflow(
        workflow["workflow_id"], workflow["approval_code"], confirm_authorized_lab=True
    )
    supervisor.claim_step(workflow["workflow_id"], "dispatch")
    recovered = recover_execution_workflow(
        workflow["workflow_id"],
        confirm_previous_process_stopped=True,
        supervisor=supervisor,
    )
    assert recovered["state"] == "needs_reconciliation"
    assert recovered["steps"][0]["state"] == "interrupted_unknown"
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        assert supervisor.step_receipt(workflow["workflow_id"], "dispatch") is None


def test_runtime_recovery_preserves_cancellation_for_interrupted_local_step(tmp_path):
    plan_root = tmp_path / "plans"
    supervisor = WorkflowSupervisor(tmp_path / "workflows.sqlite3")
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        plan = create_plan(
            request="Assess my own isolated private lab host using a non-destructive service inventory.",
            target="192.168.56.101",
            timeout_seconds=600,
            model_timeout_seconds=60,
            route_fn=lambda _value: _route(),
            model_fn=_model,
        )
        workflow = create_execution_workflow(plan["plan_id"], supervisor=supervisor)
    supervisor.approve_workflow(
        workflow["workflow_id"], workflow["approval_code"], confirm_authorized_lab=True
    )
    supervisor.claim_step(workflow["workflow_id"], "preflight")
    supervisor.request_cancel(workflow["workflow_id"], reason="operator stop")
    recovered = recover_execution_workflow(
        workflow["workflow_id"],
        confirm_previous_process_stopped=True,
        supervisor=supervisor,
    )
    assert recovered["state"] == "cancelled"
    assert recovered["steps"][0]["state"] == "cancelled"


def test_artEx_observer_rejects_identity_mismatch(tmp_path):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    _dispatch(plan_root, supervisor, plan, workflow, client)
    client.task = lambda _task_id: {
        "id": "999",
        "name": "wrong",
        "company_ids": [51],
        "target_gate": True,
        "turbo": False,
        "status": "running",
    }
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        pytest.raises(WorkflowRuntimeError, match="identity, controls or status"),
    ):
        observe_artex_lifecycle(
            workflow["workflow_id"], client=client, supervisor=supervisor
        )


def test_artEx_observer_rejects_unrecognized_live_status(tmp_path):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    _dispatch(plan_root, supervisor, plan, workflow, client)
    client.task = lambda task_id: {
        "id": str(task_id),
        "name": client.create_calls[-1]["name"],
        "company_ids": [51],
        "target_gate": True,
        "turbo": False,
        "status": "unknown_future_state",
    }
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        pytest.raises(WorkflowRuntimeError, match="identity, controls or status"),
    ):
        observe_artex_lifecycle(
            workflow["workflow_id"], client=client, supervisor=supervisor
        )


def test_artEx_observer_refuses_terminal_state_regression(tmp_path):
    plan_root, supervisor, plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    _dispatch(plan_root, supervisor, plan, workflow, client)
    client.live_status = "done"
    with patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root):
        first_done = observe_artex_lifecycle(
            workflow["workflow_id"], client=client, supervisor=supervisor
        )
        repeated_done = observe_artex_lifecycle(
            workflow["workflow_id"], client=client, supervisor=supervisor
        )
    assert repeated_done["sequence"] == first_done["sequence"] + 1
    client.live_status = "running"
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        pytest.raises(WorkflowError, match="terminal task state"),
    ):
        observe_artex_lifecycle(
            workflow["workflow_id"], client=client, supervisor=supervisor
        )


def test_workflow_verify_refuses_before_verified_submission_and_makes_no_reads(
    tmp_path,
):
    plan_root, supervisor, _plan, workflow = _setup(tmp_path)
    client = _FakeArtexClient()
    with (
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
        pytest.raises(WorkflowDispatchError, match="submission receipt"),
    ):
        verify_dispatch_completion(
            workflow["workflow_id"],
            manifest_path="unused.json",
            artifact_root="unused",
            client=client,
            supervisor=supervisor,
        )
    assert client.verify_calls == []
    assert client.evidence_calls == []
