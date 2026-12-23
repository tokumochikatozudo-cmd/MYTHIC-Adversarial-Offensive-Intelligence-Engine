from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from mythic_brain.completion_verifier import (
    CompletionVerificationError,
    load_manifest,
    persist_verification_report,
    verify_service_inventory_completion,
)
from mythic_brain.task_registry import create_task_envelope

WORKFLOW_ID = "wf-" + "a" * 32
TASK_ID = "77"
TARGET = "192.168.56.101"
GOAL = "Inventory services on the approved private lab host."


def _sha(value: object) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _setup(tmp_path: Path):
    contract = create_task_envelope(
        "service_inventory",
        inputs={"target": TARGET, "operator_authorized": True},
    )
    binding = {
        "step_id": "dispatch",
        "plan_id": "plan-" + "b" * 32,
        "plan_approval_digest": "c" * 64,
        "company_name": "MYTHIC-LAB-" + "d" * 32,
        "target": TARGET,
        "task_name": "MYTHIC authorized lab inventory",
        "timeout_seconds": 600,
    }
    plan = {
        "schema_version": 3,
        "plan_id": binding["plan_id"],
        "approval_digest": binding["plan_approval_digest"],
        "company_name": binding["company_name"],
        "task_name": binding["task_name"],
        "target": TARGET,
        "task_goal": GOAL,
        "architecture_snapshot": {"sha256": "e" * 64},
        "artex": {"task_id": TASK_ID, "company_id": 51},
    }
    receipt = {
        "task_id": TASK_ID,
        "company_id": 51,
        "company_name": binding["company_name"],
        "task_name": binding["task_name"],
        "target": TARGET,
        "target_gate": True,
        "turbo": False,
        "goal_sha256": hashlib.sha256(GOAL.encode("utf-8")).hexdigest(),
        "mythic_context_sha256": "e" * 64,
    }
    activity = {
        "seq": 10,
        "worker": "work#1",
        "kind": "result",
        "summary": "Service inventory evidence captured.",
    }
    snapshot = {
        "source": "ARTEX",
        "task_id": TASK_ID,
        "task": {
            "id": TASK_ID,
            "name": binding["task_name"],
            "company_ids": [51],
            "target_gate": True,
            "turbo": False,
            "status": "done",
        },
        "outcome": {"task_id": 77, "status": "done"},
        "scope": {"scope": [{"kind": "ip", "value": TARGET}]},
        "goals": [{"id": "goal-1", "text": GOAL}],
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

    root = tmp_path / "artifacts"
    root.mkdir(exist_ok=True)
    outputs = [
        (
            "inventory",
            "service_inventory",
            {
                "target": TARGET,
                "collection_complete": True,
                "services": [
                    {"name": "ssh", "port": 22, "protocol": "tcp", "version": "OpenSSH"}
                ],
            },
        ),
        (
            "scope",
            "scope_observation",
            {
                "approved_target": TARGET,
                "observed_target": TARGET,
                "scope_match": True,
                "observed_scope": [{"kind": "ip", "value": TARGET}],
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
                        "sha256": _sha(activity),
                    }
                ]
            },
        ),
    ]
    manifest_outputs = []
    for output_id, output_type, value in outputs:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        filename = f"{output_type}.json"
        (root / filename).write_bytes(raw)
        manifest_outputs.append(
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
        "workflow_id": WORKFLOW_ID,
        "task_id": TASK_ID,
        "task_class_id": "service_inventory",
        "task_class_version": 1,
        "outputs": manifest_outputs,
        "claims": [
            {
                "claim_id": "claim-1",
                "text": "The approved host's service inventory was captured.",
                "evidence_refs": ["inventory", "scope", "evidence"],
            }
        ],
        "limitations": [
            "This verifier does not prove the real-world truth of ARTEX observations."
        ],
    }
    return contract, binding, plan, receipt, snapshot, manifest, root


def _verify(values):
    contract, binding, plan, receipt, snapshot, manifest, root = values
    return verify_service_inventory_completion(
        contract,
        binding,
        plan,
        receipt,
        snapshot,
        manifest,
        workflow_id=WORKFLOW_ID,
        artifact_root=root,
    )


def test_valid_terminal_task_and_content_addressed_outputs_pass(tmp_path: Path):
    values = _setup(tmp_path)
    report = _verify(values)
    assert report["status"] == "completed_verified"
    assert report["human_review_required"] is True
    assert report["verification_level"] == "deterministic_contract_scope_and_provenance"
    assert len(report["artifacts"]) == 3
    assert report["report_sha256"] == _sha(
        {key: value for key, value in report.items() if key != "report_sha256"}
    )


def test_completion_report_binds_the_plan_runtime_profile_and_effective_settings(
    tmp_path: Path,
):
    from mythic_brain.adaptive_runtime import load_active_profile

    values = list(_setup(tmp_path))
    profile = load_active_profile()
    values[2]["schema_version"] = 4
    values[2]["timeout_seconds"] = profile["settings"]["artex_timeout_seconds"]
    values[2]["adaptive_runtime_profile"] = {
        "profile_id": profile["profile_id"],
        "profile_sha256": profile["profile_sha256"],
        "base_settings": profile["settings"],
        "effective_settings": profile["settings"],
        "operator_overrides": {
            "model_timeout_seconds": False,
            "artex_timeout_seconds": False,
            "evidence_activity_page_size": False,
        },
    }
    report = _verify(values)
    assert report["runtime_profile_id"] == profile["profile_id"]
    assert report["runtime_profile_sha256"] == profile["profile_sha256"]
    assert report["runtime_settings"] == profile["settings"]


def test_completion_verifier_blocks_forged_runtime_profile_override(tmp_path: Path):
    from mythic_brain.adaptive_runtime import load_active_profile

    values = list(_setup(tmp_path))
    profile = load_active_profile()
    values[2]["schema_version"] = 4
    values[2]["timeout_seconds"] = profile["settings"]["artex_timeout_seconds"]
    values[2]["adaptive_runtime_profile"] = {
        "profile_id": profile["profile_id"],
        "profile_sha256": profile["profile_sha256"],
        "base_settings": profile["settings"],
        "effective_settings": {
            **profile["settings"],
            "model_timeout_seconds": profile["settings"]["model_timeout_seconds"] + 1,
        },
        "operator_overrides": {
            "model_timeout_seconds": False,
            "artex_timeout_seconds": False,
            "evidence_activity_page_size": False,
        },
    }
    assert _verify(values)["status"] == "blocked"


def test_running_task_is_partial_not_completed(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[4]["task"]["status"] = "running"
    values[4]["outcome"]["status"] = "running"
    report = _verify(values)
    assert report["status"] == "partial"


def test_malformed_artEx_snapshot_fails_closed_as_unverified(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[4] = ["not", "an", "ARTEX", "bundle"]
    assert _verify(values)["status"] == "completed_unverified"


def test_incomplete_activity_stream_is_completed_unverified(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[4]["completeness"]["activity"]["may_have_more"] = True
    report = _verify(values)
    assert report["status"] == "completed_unverified"


def test_failed_and_timed_out_tasks_are_not_reported_as_success(tmp_path: Path):
    failed = list(_setup(tmp_path))
    failed[4]["task"]["status"] = failed[4]["outcome"]["status"] = "failed"
    assert _verify(failed)["status"] == "failed"
    timed_out = list(_setup(tmp_path))
    timed_out[4]["task"]["status"] = timed_out[4]["outcome"]["status"] = "timeout"
    assert _verify(timed_out)["status"] == "timed_out"


def test_scope_expansion_is_blocked(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[4]["scope"]["scope"].append({"kind": "ip", "value": "192.168.56.102"})
    assert _verify(values)["status"] == "blocked"


def test_allowed_egress_to_another_host_is_blocked(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[4]["egress"]["entries"].append(
        {"action": "allowed", "host": "198.51.100.20"}
    )
    assert _verify(values)["status"] == "blocked"


def test_submission_receipt_must_match_plan(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[3]["mythic_context_sha256"] = "f" * 64
    assert _verify(values)["status"] == "blocked"


def test_task_and_outcome_status_disagreement_is_blocked(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[4]["outcome"]["status"] = "failed"
    assert _verify(values)["status"] == "blocked"


def test_artifact_digest_mismatch_is_rejected(tmp_path: Path):
    values = _setup(tmp_path)
    values[6].joinpath("service_inventory.json").write_text("{}", encoding="utf-8")
    assert _verify(values)["status"] == "completed_unverified"


def test_artifact_path_traversal_is_rejected(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[5]["outputs"][0]["path"] = "../outside.json"
    assert _verify(values)["status"] == "completed_unverified"


def test_artifact_output_must_be_claimed(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[5]["claims"][0]["evidence_refs"].remove("scope")
    assert _verify(values)["status"] == "completed_unverified"


def test_artifact_references_must_resolve_to_exact_artEx_records(tmp_path: Path):
    values = list(_setup(tmp_path))
    values[5]["outputs"][2]["sha256"] = "0" * 64
    raw = json.dumps(
        {
            "references": [
                {
                    "source": "ARTEX",
                    "record_type": "activity",
                    "record_id": "10",
                    "sha256": "0" * 64,
                }
            ]
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    values[6].joinpath("evidence_references.json").write_bytes(raw)
    values[5]["outputs"][2]["size_bytes"] = len(raw)
    values[5]["outputs"][2]["sha256"] = hashlib.sha256(raw).hexdigest()
    assert _verify(values)["status"] == "completed_unverified"


def test_manifest_loader_rejects_duplicate_json_keys(tmp_path: Path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
    with pytest.raises(CompletionVerificationError, match="duplicate JSON key"):
        load_manifest(path)


def test_report_persistence_is_content_addressed_and_idempotent(tmp_path: Path):
    report = _verify(_setup(tmp_path))
    first = persist_verification_report(report, store_root=tmp_path / "reports")
    second = persist_verification_report(report, store_root=tmp_path / "reports")
    assert first == second
    assert (
        json.loads(first.read_text(encoding="utf-8"))["report_sha256"]
        == report["report_sha256"]
    )


def test_report_persistence_rejects_tampered_digest(tmp_path: Path):
    report = _verify(_setup(tmp_path))
    report["summary"] = "forged"
    with pytest.raises(CompletionVerificationError, match="digest"):
        persist_verification_report(report, store_root=tmp_path / "reports")
