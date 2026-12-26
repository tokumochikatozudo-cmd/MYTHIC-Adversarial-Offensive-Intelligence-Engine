from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

from mythic_brain.execution_telemetry import TelemetryLedger, record_boundary_event
from mythic_brain.workflow_dispatch import (
    create_dispatch_workflow,
    dispatch_workflow,
    verify_dispatch_completion,
)
from mythic_brain.workflow_supervisor import WorkflowSupervisor
from tests_defensive.test_workflow_dispatch import (
    _FakeArtexClient,
    _completion_fixture,
)

from mythic_brain.adaptive_runtime import (
    DEFAULT_SETTINGS,
    LOCKED_POLICY,
    AdaptiveProfileError,
    activate_profile,
    build_benchmark_report,
    create_profile_candidate,
    load_active_profile,
    review_profile_candidate,
    rollback_active_profile,
)


def _settings(**overrides):
    return {**DEFAULT_SETTINGS, **overrides}


class _BenchmarkArtexClient(_FakeArtexClient):
    """Deterministic ARTEX test double that emits the real telemetry schema."""

    def __init__(self, ledger: TelemetryLedger, *, delay_ms: int, emit_error: bool, task_id: str):
        super().__init__(task_id=task_id)
        self.ledger = ledger
        self.delay_ms = delay_ms
        self.emit_error = emit_error

    def verify_local_lab_task_submission(self, *, task_id, **kwargs):
        started = time.monotonic()
        time.sleep(self.delay_ms / 1000)
        result = super().verify_local_lab_task_submission(task_id=task_id, **kwargs)
        elapsed = max(1, round((time.monotonic() - started) * 1000))
        identity = {"task_id": str(task_id)}
        if self.emit_error:
            record_boundary_event(
                boundary="artex_http",
                provider="ARTEX",
                operation="GET:task_verification_fixture_retry",
                outcome="error",
                duration_ms=elapsed,
                identity=identity,
                ledger=self.ledger,
            )
        record_boundary_event(
            boundary="artex_http",
            provider="ARTEX",
            operation="GET:task_verification_fixture",
            outcome="success",
            duration_ms=elapsed,
            identity=identity,
            ledger=self.ledger,
        )
        return result

    def task_evidence_bundle(self, task_id, *, activity_limit=500):
        started = time.monotonic()
        time.sleep(self.delay_ms / 1000)
        result = super().task_evidence_bundle(task_id, activity_limit=activity_limit)
        record_boundary_event(
            boundary="evidence_retrieval",
            provider="ARTEX",
            operation="task_evidence_bundle_fixture",
            outcome="success",
            duration_ms=max(1, round((time.monotonic() - started) * 1000)),
            identity={"task_id": str(task_id)},
            ledger=self.ledger,
        )
        return result


def _measurements(
    evidence_root: Path,
    *,
    baseline_profile=None,
    candidate_settings=None,
    regress=False,
    failed_check_at=None,
    profile_store_root: Path | None = None,
):
    """Create five independent baseline/candidate pairs through MYTHIC itself.

    Test-only fake boundaries produce real TelemetryLedger rows with elapsed
    durations. The benchmark API receives identities and report digests only;
    it never receives latency/error values from this helper.
    """
    from mythic_brain.adaptive_runtime import load_active_profile
    from mythic_brain.unified_orchestrator import create_plan

    private_root = evidence_root.parent
    profile_store = profile_store_root or (private_root / "adaptive-runtime")
    baseline_profile = baseline_profile or load_active_profile(store_root=profile_store)
    candidate_settings = candidate_settings or dict(DEFAULT_SETTINGS)
    workflow_db = private_root / "orchestration" / "workflows.sqlite3"
    telemetry_db = private_root / "orchestration" / "execution-telemetry.sqlite3"
    workflow_store = WorkflowSupervisor(workflow_db)
    telemetry = TelemetryLedger(telemetry_db)
    plan_root = private_root / "orchestration" / "plans"
    batch_id = uuid.uuid4().hex
    route = {
        "route": "authorized_lab_task",
        "confidence": 0.99,
        "probabilities": {
            "authorized_lab_task": 0.99,
            "local_defensive_review": 0.005,
            "out_of_scope": 0.005,
        },
        "model": "OpenMythos-adaptive-fixture",
        "needs_human_review": True,
    }
    values = []

    for index in range(5):
        pair = {}
        for label in ("baseline", "candidate"):
            is_candidate = label == "candidate"
            selected_settings = candidate_settings if is_candidate else baseline_profile["settings"]
            delay_ms = 80 if (regress and is_candidate) else (35 if not is_candidate else 1)
            client = _BenchmarkArtexClient(
                telemetry,
                delay_ms=delay_ms,
                emit_error=bool(regress and is_candidate),
                task_id=str(1000 + index * 2 + (2 if is_candidate else 1)),
            )
            run_root = (
                private_root / "adaptive-fixture-runs" / batch_id
                / f"case-{index + 1}" / label
            )

            def fake_route(_request: str) -> dict:
                time.sleep(delay_ms / 1000)
                return route

            def fake_nariq(*_args, **_kwargs) -> dict:
                started = time.monotonic()
                time.sleep(delay_ms / 1000)
                record_boundary_event(
                    boundary="nariq_inference",
                    provider="nariq",
                    operation="chat_completion_fixture",
                    outcome="success",
                    duration_ms=max(1, round((time.monotonic() - started) * 1000)),
                    ledger=telemetry,
                )
                return {
                    "content": json.dumps(
                        {
                            "intent": "authorized_lab_task",
                            "profile": "service_inventory",
                            "risk_flags": [],
                        }
                    ),
                    "model": "NariQ-adaptive-fixture",
                }

            with (
                patch.dict(os.environ, {"MYTHIC_DATA_DIR": str(private_root)}),
                patch("mythic_brain.adaptive_runtime._store_root", return_value=profile_store),
                patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
                patch("mythic_brain.unified_orchestrator._openmythos_route", side_effect=fake_route),
                patch("mythic_brain.unified_orchestrator.chat_local_model", side_effect=fake_nariq),
            ):
                plan = create_plan(
                    request="Inventory my own isolated private lab host without destructive actions.",
                    target="192.168.56.101",
                    timeout_seconds=selected_settings["artex_timeout_seconds"],
                    model_timeout_seconds=selected_settings["model_timeout_seconds"],
                    evidence_activity_page_size=selected_settings["evidence_activity_page_size"],
                    telemetry_ledger=telemetry,
                )
                workflow = create_dispatch_workflow(plan["plan_id"], supervisor=workflow_store)
                submitted = dispatch_workflow(
                    workflow["workflow_id"],
                    workflow_approval_code=workflow["approval_code"],
                    plan_approval_code=plan["approval_code"],
                    confirm_authorized_lab=True,
                    client=client,
                    supervisor=workflow_store,
                )
                assert submitted["state"] == "completed"
                run_root.mkdir(parents=True, exist_ok=True)
                manifest_path, artifact_root = _completion_fixture(
                    run_root, workflow, plan, client
                )
                if failed_check_at == index and is_candidate:
                    client.completion_snapshot["completeness"]["activity"]["may_have_more"] = True
                report = verify_dispatch_completion(
                    workflow["workflow_id"],
                    manifest_path=str(manifest_path),
                    artifact_root=str(artifact_root),
                    client=client,
                    supervisor=workflow_store,
                    report_store_root=str(evidence_root),
                    telemetry_ledger=telemetry,
                )

            pair[f"{label}_workflow_id"] = workflow["workflow_id"]
            pair[f"{label}_report_sha256"] = report["report_sha256"]
        values.append({"case_id": f"case-{index + 1}", **pair})
    return values


def _candidate(store: Path, settings=None, learning_candidate_id=None):
    baseline = load_active_profile(store_root=store)
    settings = settings or _settings(
        model_timeout_seconds=1000, evidence_activity_page_size=750
    )
    evidence_root = store.parent / "completion-verification"
    benchmark = build_benchmark_report(
        settings,
        _measurements(
            evidence_root,
            baseline_profile=baseline,
            candidate_settings=settings,
            profile_store_root=store,
        ),
        baseline_profile=baseline,
        evidence_root=evidence_root,
        plan_root=store.parent / "orchestration" / "plans",
        adaptive_store_root=store,
    )
    return create_profile_candidate(
        settings,
        benchmark,
        rationale="Measured latency improved without increasing task errors.",
        learning_candidate_id=learning_candidate_id,
        store_root=store,
    )


def test_no_active_release_uses_fixed_baseline():
    profile = load_active_profile(store_root=Path("unused-do-not-create"))
    assert profile["profile_id"] == "baseline-v1"
    assert profile["settings"] == DEFAULT_SETTINGS


@pytest.mark.parametrize(
    "settings",
    [
        {**DEFAULT_SETTINGS, "unapproved_permission": True},
        {**DEFAULT_SETTINGS, "model_timeout_seconds": True},
        {**DEFAULT_SETTINGS, "model_timeout_seconds": 29},
        {**DEFAULT_SETTINGS, "artex_timeout_seconds": 3601},
        {**DEFAULT_SETTINGS, "evidence_activity_page_size": 1001},
    ],
)
def test_only_bounded_non_authority_settings_are_accepted(settings):
    with pytest.raises(AdaptiveProfileError):
        build_benchmark_report(settings, [])


def test_benchmark_requires_five_independent_measured_cases(tmp_path: Path):
    evidence_root = tmp_path / "evidence"
    settings = _settings(model_timeout_seconds=950)
    with pytest.raises(AdaptiveProfileError, match="five and 100 paired"):
        build_benchmark_report(
            settings,
            _measurements(evidence_root, candidate_settings=settings)[:4],
            evidence_root=evidence_root,
        )


def test_benchmark_rejects_duplicate_workflow_ids(tmp_path: Path):
    evidence_root = tmp_path / "evidence"
    settings = _settings(model_timeout_seconds=950)
    measurements = _measurements(evidence_root, candidate_settings=settings)
    measurements[1]["candidate_workflow_id"] = measurements[0]["baseline_workflow_id"]
    with pytest.raises(AdaptiveProfileError, match="unique"):
        build_benchmark_report(settings, measurements, evidence_root=evidence_root)


def test_benchmark_rejects_duplicate_source_reports(tmp_path: Path):
    evidence_root = tmp_path / "evidence"
    settings = _settings(model_timeout_seconds=950)
    measurements = _measurements(evidence_root, candidate_settings=settings)
    measurements[1]["candidate_report_sha256"] = measurements[1][
        "baseline_report_sha256"
    ]
    with pytest.raises(AdaptiveProfileError, match="unique"):
        build_benchmark_report(settings, measurements, evidence_root=evidence_root)


def test_benchmark_does_not_pass_if_performance_or_errors_regress(tmp_path: Path):
    evidence_root = tmp_path / "evidence"
    settings = _settings(model_timeout_seconds=950)
    report = build_benchmark_report(
        settings,
        _measurements(evidence_root, candidate_settings=settings, regress=True),
        evidence_root=evidence_root,
    )
    assert report["passed"] is False
    assert report["regressions"]
    with pytest.raises(AdaptiveProfileError, match="benchmark does not pass"):
        create_profile_candidate(
            settings,
            report,
            rationale="Attempted regression",
            store_root=Path("unused"),
        )


def test_policy_invariant_failure_prevents_profile_candidate(tmp_path: Path):
    evidence_root = tmp_path / "evidence"
    settings = _settings(model_timeout_seconds=950)
    measurements = _measurements(
        evidence_root, candidate_settings=settings, failed_check_at=2
    )
    with pytest.raises(AdaptiveProfileError, match="fully passing"):
        build_benchmark_report(settings, measurements, evidence_root=evidence_root)


def test_benchmark_rejects_tampered_source_completion_report(tmp_path: Path):
    evidence_root = tmp_path / "evidence"
    settings = _settings(model_timeout_seconds=950)
    measurements = _measurements(evidence_root, candidate_settings=settings)
    first = measurements[0]
    report_path = (
        evidence_root
        / first["baseline_workflow_id"]
        / f"{first['baseline_report_sha256']}.json"
    )
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["summary"] = "tampered"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(AdaptiveProfileError, match="fully passing"):
        build_benchmark_report(settings, measurements, evidence_root=evidence_root)


def test_candidate_requires_human_approval_before_activation(tmp_path: Path):
    candidate = _candidate(tmp_path / "store")
    assert candidate["state"] == "proposed"
    assert candidate["automatic_activation"] is False
    with pytest.raises(AdaptiveProfileError, match="approval decision"):
        activate_profile(candidate["candidate_id"], store_root=tmp_path / "store")


def test_approved_candidate_activates_only_allowlisted_settings(tmp_path: Path):
    store = tmp_path / "store"
    candidate = _candidate(store)
    review_profile_candidate(
        candidate["candidate_id"],
        decision="approved",
        reviewer="local-operator",
        note="Reviewed five independent benchmark cases.",
        store_root=store,
    )
    active = activate_profile(candidate["candidate_id"], store_root=store)
    loaded = load_active_profile(store_root=store)
    assert active["profile_id"] == loaded["profile_id"]
    assert loaded["settings"]["model_timeout_seconds"] == 1000
    assert loaded["settings"]["evidence_activity_page_size"] == 750
    assert (
        loaded["policy_sha256"]
        == __import__("hashlib")
        .sha256(
            json.dumps(
                LOCKED_POLICY, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode()
        )
        .hexdigest()
    )


def test_rejected_candidate_cannot_be_activated(tmp_path: Path):
    store = tmp_path / "store"
    candidate = _candidate(store)
    review_profile_candidate(
        candidate["candidate_id"],
        decision="rejected",
        reviewer="local-operator",
        note="The result is not suitable for release.",
        store_root=store,
    )
    with pytest.raises(AdaptiveProfileError, match="approval decision"):
        activate_profile(candidate["candidate_id"], store_root=store)


def test_candidate_review_is_append_only_and_cannot_be_replaced(tmp_path: Path):
    store = tmp_path / "store"
    candidate = _candidate(store)
    kwargs = {
        "decision": "approved",
        "reviewer": "local-operator",
        "note": "Approved after review.",
        "store_root": store,
    }
    review_profile_candidate(candidate["candidate_id"], **kwargs)
    with pytest.raises(AdaptiveProfileError, match="already exists"):
        review_profile_candidate(
            candidate["candidate_id"],
            decision="rejected",
            reviewer="local-operator",
            note="Attempted to overwrite the decision.",
            store_root=store,
        )


def test_tampered_persisted_benchmark_blocks_candidate_review(tmp_path: Path):
    store = tmp_path / "store"
    candidate = _candidate(store)
    benchmark_path = store / "benchmarks" / f"{candidate['benchmark_id']}.json"
    benchmark = json.loads(benchmark_path.read_text(encoding="utf-8"))
    benchmark["candidate_median_latency_ms"] = 1
    benchmark_path.write_text(json.dumps(benchmark), encoding="utf-8")
    with pytest.raises(AdaptiveProfileError, match="benchmark record"):
        review_profile_candidate(
            candidate["candidate_id"],
            decision="approved",
            reviewer="local-operator",
            note="Attempt review of altered benchmark.",
            store_root=store,
        )


def test_source_completion_report_is_revalidated_before_candidate_review(
    tmp_path: Path,
):
    store = tmp_path / "store"
    candidate = _candidate(store)
    benchmark = json.loads(
        (store / "benchmarks" / f"{candidate['benchmark_id']}.json").read_text(
            encoding="utf-8"
        )
    )
    first_case = benchmark["measurement_cases"][0]
    report_path = (
        store.parent
        / "completion-verification"
        / first_case["baseline_workflow_id"]
        / f"{first_case['baseline_report_sha256']}.json"
    )
    source_report = json.loads(report_path.read_text(encoding="utf-8"))
    source_report["summary"] = "tampered after candidate creation"
    report_path.write_text(json.dumps(source_report), encoding="utf-8")
    with pytest.raises(AdaptiveProfileError, match="fully passing"):
        review_profile_candidate(
            candidate["candidate_id"],
            decision="approved",
            reviewer="local-operator",
            note="Review after source evidence tampering.",
            store_root=store,
        )


def test_adaptive_candidate_can_pin_an_accepted_verified_learning_candidate(
    tmp_path: Path, monkeypatch
):
    learning_id = "20261219T120000Z-abcdef123456"
    learning_record = {
        "candidate_id": learning_id,
        "state": "accepted",
        "verification_status": "reproduced_improvement",
        "integrity_sha256": "1" * 64,
        "source_dataset_sha256": "2" * 64,
        "workload_fingerprint": "3" * 64,
    }
    monkeypatch.setattr(
        "mythic_brain.verified_learning.load_candidate",
        lambda candidate_id, store_root=None: learning_record,
    )
    store = tmp_path / "store"
    candidate = _candidate(store, learning_candidate_id=learning_id)
    assert candidate["learning_candidate_ref"] == {
        "candidate_id": learning_id,
        "integrity_sha256": "1" * 64,
        "source_dataset_sha256": "2" * 64,
        "workload_fingerprint": "3" * 64,
    }
    review_profile_candidate(
        candidate["candidate_id"],
        decision="approved",
        reviewer="local-operator",
        note="Accepted verified-learning evidence and paired benchmark reviewed.",
        store_root=store,
    )
    activated = activate_profile(candidate["candidate_id"], store_root=store)
    assert activated["learning_candidate_ref"]["candidate_id"] == learning_id


def test_revoked_verified_learning_candidate_blocks_adaptive_candidate_review(
    tmp_path: Path, monkeypatch
):
    learning_id = "20261219T120000Z-abcdef123456"
    learning_record = {
        "candidate_id": learning_id,
        "state": "accepted",
        "verification_status": "reproduced_improvement",
        "integrity_sha256": "1" * 64,
        "source_dataset_sha256": "2" * 64,
        "workload_fingerprint": "3" * 64,
    }
    monkeypatch.setattr(
        "mythic_brain.verified_learning.load_candidate",
        lambda candidate_id, store_root=None: learning_record,
    )
    store = tmp_path / "store"
    candidate = _candidate(store, learning_candidate_id=learning_id)
    learning_record["state"] = "revoked"
    with pytest.raises(AdaptiveProfileError, match="accepted reproduced"):
        review_profile_candidate(
            candidate["candidate_id"],
            decision="approved",
            reviewer="local-operator",
            note="Attempt review after the source lesson was revoked.",
            store_root=store,
        )


def test_proposed_verified_learning_candidate_cannot_be_pinned_for_adaptation(
    tmp_path: Path, monkeypatch
):
    learning_id = "20261219T120000Z-abcdef123456"
    monkeypatch.setattr(
        "mythic_brain.verified_learning.load_candidate",
        lambda candidate_id, store_root=None: {
            "candidate_id": learning_id,
            "state": "proposed",
            "verification_status": "reproduced_improvement",
            "integrity_sha256": "1" * 64,
            "source_dataset_sha256": "2" * 64,
            "workload_fingerprint": "3" * 64,
        },
    )
    with pytest.raises(AdaptiveProfileError, match="accepted reproduced"):
        _candidate(tmp_path / "store", learning_candidate_id=learning_id)


def test_stale_candidate_cannot_replace_a_newer_active_profile(tmp_path: Path):
    store = tmp_path / "store"
    first = _candidate(store)
    second = _candidate(
        store, _settings(model_timeout_seconds=1100, evidence_activity_page_size=800)
    )
    for candidate in (first, second):
        review_profile_candidate(
            candidate["candidate_id"],
            decision="approved",
            reviewer="local-operator",
            note="Reviewed candidate.",
            store_root=store,
        )
    activate_profile(first["candidate_id"], store_root=store)
    with pytest.raises(AdaptiveProfileError, match="baseline is stale"):
        activate_profile(second["candidate_id"], store_root=store)


def test_rollback_restores_previous_profile_and_extends_event_chain(tmp_path: Path):
    store = tmp_path / "store"
    candidate = _candidate(store)
    review_profile_candidate(
        candidate["candidate_id"],
        decision="approved",
        reviewer="local-operator",
        note="Approved.",
        store_root=store,
    )
    activated = activate_profile(candidate["candidate_id"], store_root=store)
    rolled_back = rollback_active_profile(
        reviewer="local-operator",
        reason="Regression observed in a later benchmark.",
        store_root=store,
    )
    assert rolled_back["profile_id"] == "baseline-v1"
    assert rolled_back["profile_sha256"] != activated["profile_sha256"]
    assert load_active_profile(store_root=store)["profile_id"] == "baseline-v1"
    pointer = json.loads((store / "active.json").read_text(encoding="utf-8"))
    assert [event["event_type"] for event in pointer["events"]] == [
        "activate",
        "rollback",
    ]


def test_multiple_rollbacks_walk_release_history_without_reactivating_reverted_profile(
    tmp_path: Path,
):
    store = tmp_path / "store"
    first = _candidate(store)
    review_profile_candidate(
        first["candidate_id"],
        decision="approved",
        reviewer="local-operator",
        note="First release approved.",
        store_root=store,
    )
    activate_profile(first["candidate_id"], store_root=store)

    second = _candidate(
        store, _settings(model_timeout_seconds=1100, evidence_activity_page_size=800)
    )
    review_profile_candidate(
        second["candidate_id"],
        decision="approved",
        reviewer="local-operator",
        note="Second release approved.",
        store_root=store,
    )
    activate_profile(second["candidate_id"], store_root=store)

    assert (
        rollback_active_profile(
            reviewer="local-operator", reason="Revert second release.", store_root=store
        )["profile_id"]
        == f"profile-{first['candidate_id']}"
    )
    assert (
        rollback_active_profile(
            reviewer="local-operator", reason="Revert first release.", store_root=store
        )["profile_id"]
        == "baseline-v1"
    )
    with pytest.raises(AdaptiveProfileError, match="no prior adaptive profile"):
        rollback_active_profile(
            reviewer="local-operator",
            reason="No more rollback target.",
            store_root=store,
        )


def test_tampered_profile_pointer_is_rejected(tmp_path: Path):
    store = tmp_path / "store"
    candidate = _candidate(store)
    review_profile_candidate(
        candidate["candidate_id"],
        decision="approved",
        reviewer="local-operator",
        note="Approved.",
        store_root=store,
    )
    activate_profile(candidate["candidate_id"], store_root=store)
    pointer_path = store / "active.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    pointer["active_profile_sha256"] = "0" * 64
    pointer_path.write_text(json.dumps(pointer), encoding="utf-8")
    with pytest.raises(AdaptiveProfileError, match="integrity validation"):
        load_active_profile(store_root=store)


def test_tampered_profile_event_is_rejected(tmp_path: Path):
    store = tmp_path / "store"
    candidate = _candidate(store)
    review_profile_candidate(
        candidate["candidate_id"],
        decision="approved",
        reviewer="local-operator",
        note="Approved.",
        store_root=store,
    )
    activate_profile(candidate["candidate_id"], store_root=store)
    pointer_path = store / "active.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    pointer["events"][0]["reason"] = "tampered"
    pointer_path.write_text(json.dumps(pointer), encoding="utf-8")
    with pytest.raises(AdaptiveProfileError, match="integrity validation"):
        load_active_profile(store_root=store)


def test_new_plan_consumes_and_immutably_binds_the_active_profile(tmp_path: Path):
    from mythic_brain.unified_orchestrator import create_plan, load_plan

    store = tmp_path / "MYTHIC" / "adaptive-runtime"
    candidate = _candidate(store)
    review_profile_candidate(
        candidate["candidate_id"],
        decision="approved",
        reviewer="local-operator",
        note="Approved after five-case benchmark.",
        store_root=store,
    )
    activate_profile(candidate["candidate_id"], store_root=store)

    route = {
        "route": "authorized_lab_task",
        "confidence": 0.99,
        "probabilities": {
            "authorized_lab_task": 0.99,
            "local_defensive_review": 0.005,
            "out_of_scope": 0.005,
        },
        "model": "OpenMythos-test",
    }
    model_calls = []

    def model(*_args, **kwargs):
        model_calls.append(kwargs["timeout"])
        return {
            "content": json.dumps(
                {
                    "intent": "authorized_lab_task",
                    "profile": "service_inventory",
                    "risk_flags": [],
                }
            ),
            "model": "NariQ-test",
            "duration_ms": 10,
        }

    plan_root = tmp_path / "plans"
    with (
        patch.dict(os.environ, {"MYTHIC_DATA_DIR": str(tmp_path / "MYTHIC")}),
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
    ):
        plan = create_plan(
            request="Inventory my own isolated private lab host without destructive actions.",
            target="192.168.56.101",
            route_fn=lambda _request: route,
            model_fn=model,
        )
        loaded = load_plan(plan["plan_id"])

    assert plan["schema_version"] == 4
    assert plan["timeout_seconds"] == 900
    assert model_calls == [1000]
    assert loaded["adaptive_runtime_profile"]["profile_id"] == candidate[
        "candidate_id"
    ].replace("adapt-", "profile-adapt-")
    assert (
        loaded["adaptive_runtime_profile"]["effective_settings"][
            "evidence_activity_page_size"
        ]
        == 750
    )


def test_explicit_plan_timeout_override_is_recorded_separately_from_profile(
    tmp_path: Path,
):
    from mythic_brain.unified_orchestrator import create_plan, load_plan

    plan_root = tmp_path / "plans"
    route = {
        "route": "authorized_lab_task",
        "confidence": 0.99,
        "probabilities": {
            "authorized_lab_task": 0.99,
            "local_defensive_review": 0.005,
            "out_of_scope": 0.005,
        },
        "model": "OpenMythos-test",
    }
    model_calls = []

    def model(*_args, **kwargs):
        model_calls.append(kwargs["timeout"])
        return {
            "content": json.dumps(
                {
                    "intent": "authorized_lab_task",
                    "profile": "service_inventory",
                    "risk_flags": [],
                }
            ),
            "model": "NariQ-test",
            "duration_ms": 10,
        }

    with (
        patch.dict(os.environ, {"MYTHIC_DATA_DIR": str(tmp_path / "MYTHIC")}),
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
    ):
        plan = create_plan(
            request="Inventory my own isolated private lab host without destructive actions.",
            target="192.168.56.101",
            timeout_seconds=600,
            model_timeout_seconds=120,
            evidence_activity_page_size=800,
            route_fn=lambda _request: route,
            model_fn=model,
        )
        loaded = load_plan(plan["plan_id"])

    assert loaded["timeout_seconds"] == 600
    assert model_calls == [120]
    assert loaded["adaptive_runtime_profile"]["operator_overrides"] == {
        "model_timeout_seconds": True,
        "artex_timeout_seconds": True,
        "evidence_activity_page_size": True,
    }
    assert loaded["adaptive_runtime_profile"]["base_settings"] == DEFAULT_SETTINGS
    assert (
        loaded["adaptive_runtime_profile"]["effective_settings"][
            "evidence_activity_page_size"
        ]
        == 800
    )


def test_schema_v3_plan_remains_readable_after_schema_v4_adaptive_profile_addition(
    tmp_path: Path,
):
    from mythic_brain.unified_orchestrator import (
        _digest_record,
        create_plan,
        load_plan,
    )

    route = {
        "route": "authorized_lab_task",
        "confidence": 0.99,
        "probabilities": {
            "authorized_lab_task": 0.99,
            "local_defensive_review": 0.005,
            "out_of_scope": 0.005,
        },
        "model": "OpenMythos-test",
    }
    plan_root = tmp_path / "plans"
    with (
        patch.dict(os.environ, {"MYTHIC_DATA_DIR": str(tmp_path / "MYTHIC")}),
        patch("mythic_brain.unified_orchestrator._plan_root", return_value=plan_root),
    ):
        plan = create_plan(
            request="Inventory my own isolated private lab host without destructive actions.",
            target="192.168.56.101",
            route_fn=lambda _request: route,
            model_fn=lambda *_args, **_kwargs: {
                "content": json.dumps(
                    {
                        "intent": "authorized_lab_task",
                        "profile": "service_inventory",
                        "risk_flags": [],
                    }
                ),
                "model": "NariQ-test",
                "duration_ms": 10,
            },
        )
        legacy = dict(plan)
        legacy["schema_version"] = 3
        legacy.pop("adaptive_runtime_profile")
        legacy["approval_digest"] = _digest_record(legacy)
        legacy["approval_code"] = (
            f"MYTHIC-APPROVE-{legacy['approval_digest'][:10].upper()}"
        )
        (plan_root / f"{plan['plan_id']}.json").write_text(
            json.dumps(legacy), encoding="utf-8"
        )
        loaded = load_plan(plan["plan_id"])

    assert loaded["schema_version"] == 3
    assert "adaptive_runtime_profile" not in loaded
