from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from mythic_brain.artex_adapter import ArtexTaskResult
from mythic_brain.ollama_client import chat_local_model
from mythic_brain.unified_orchestrator import (
    OrchestrationError,
    _digest_record,
    _strict_json_object,
    _validate_openmythos,
    create_plan,
    dispatch_plan,
    load_plan,
)
from mythic_brain.workflow_supervisor import WorkflowSupervisor


def _route(**overrides):
    result = {
        "route": "authorized_lab_task",
        "confidence": 0.99,
        "probabilities": {
            "authorized_lab_task": 0.99,
            "local_defensive_review": 0.005,
            "out_of_scope": 0.005,
        },
        "model": "OpenMythos-RDT-test",
        "needs_human_review": True,
    }
    result.update(overrides)
    return result


def _model_response(**overrides):
    advice = {
        "intent": "authorized_lab_task",
        "profile": "service_inventory",
        "risk_flags": [],
    }
    advice.update(overrides)
    return {
        "content": json.dumps(advice),
        "model": "NariQ-test",
        "duration_ms": 1234,
    }


class _FakeArtexClient:
    def __init__(self, *, fail_auth: bool = False, fail_dispatch: bool = False) -> None:
        self.fail_auth = fail_auth
        self.fail_dispatch = fail_dispatch
        self.auth_calls = 0
        self.create_calls: list[dict[str, object]] = []

    def _ensure_token(self) -> None:
        self.auth_calls += 1
        if self.fail_auth:
            raise RuntimeError("fake authentication failure")

    def create_local_lab_task(self, **kwargs) -> ArtexTaskResult:
        self.create_calls.append(kwargs)
        if self.fail_dispatch:
            raise RuntimeError("fake connection loss after dispatch started")
        return ArtexTaskResult(
            base_url="http://127.0.0.1:8787",
            company_id=51,
            company_name=str(kwargs.get("company_name", "MYTHIC-LAB-test")),
            task_id="77",
            task_name=str(kwargs["name"]),
            target=str(kwargs["target"]),
            target_gate=True,
            turbo=False,
            raw_task={"id": "77"},
        )


class UnifiedOrchestratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.route_calls: list[str] = []
        self.model_calls: list[tuple[str, str, dict[str, object]]] = []

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def route_fn(self, value: str):
        self.route_calls.append(value)
        return _route()

    def model_fn(self, system: str, user: str, **kwargs):
        self.model_calls.append((system, user, kwargs))
        return _model_response()

    def make_plan(self, **kwargs):
        values = {
            "request": "Assess my own isolated private lab host using a non-destructive service inventory.",
            "target": "192.168.56.101",
            "timeout_seconds": 600,
            "model_timeout_seconds": 180,
            "route_fn": self.route_fn,
            "model_fn": self.model_fn,
        }
        values.update(kwargs)
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            return create_plan(**values)

    def make_workflow_claim(self, plan):
        store = WorkflowSupervisor(self.root / "workflows.sqlite3")
        workflow = store.create_workflow(
            plan["task_contract"],
            [
                {
                    "step_id": "dispatch",
                    "capability": "non_destructive_lab_inventory",
                    "depends_on": [],
                    "effect": "remote_mutation",
                    "idempotent": False,
                    "max_attempts": 1,
                }
            ],
            deadline_seconds=plan["timeout_seconds"],
        )
        workflow = store.bind_dispatch_plan(
            workflow["workflow_id"],
            "dispatch",
            plan_id=plan["plan_id"],
            plan_approval_digest=plan["approval_digest"],
            company_name=plan["company_name"],
            target=plan["target"],
            task_name=plan["task_name"],
            timeout_seconds=plan["timeout_seconds"],
        )
        store.approve_workflow(
            workflow["workflow_id"],
            workflow["approval_code"],
            confirm_authorized_lab=True,
        )
        claim = store.claim_step(workflow["workflow_id"], "dispatch")
        return store, workflow, claim

    def test_plan_uses_both_models_but_never_calls_artEx_mutations(self) -> None:
        plan = self.make_plan()

        self.assertEqual(plan["state"], "awaiting_approval")
        self.assertEqual(plan["target"], "192.168.56.101")
        self.assertEqual(plan["profile"], "service_inventory")
        self.assertEqual(plan["company_name"], f"MYTHIC-LAB-{plan['plan_id'][5:]}")
        self.assertTrue(plan["policy"]["target_gate"])
        self.assertFalse(plan["policy"]["turbo"])
        self.assertFalse(plan["policy"]["seed_first_intent"])
        self.assertTrue(plan["policy"]["model_output_is_authorization"] is False)
        self.assertEqual(plan["task_contract"]["task_class"]["id"], "service_inventory")
        self.assertEqual(plan["task_contract"]["scope"]["target"], "192.168.56.101")
        self.assertFalse(
            plan["task_contract"]["approval"]["contract_alone_authorizes_execution"]
        )
        self.assertEqual(len(self.route_calls), 1)
        self.assertEqual(len(self.model_calls), 1)
        self.assertEqual(self.model_calls[0][2]["max_tokens"], 32)
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            self.assertEqual(
                load_plan(plan["plan_id"])["approval_code"], plan["approval_code"]
            )

    def test_model_output_cannot_change_fixed_artEx_task_goal(self) -> None:
        plan = self.make_plan()
        self.assertIn(
            "single operator-declared private lab host 192.168.56.101",
            plan["task_goal"],
        )
        self.assertNotIn("arbitrary commands", plan["task_goal"])
        self.assertEqual(
            set(plan["nariq"]),
            {"status", "intent", "profile", "risk_flags", "model", "duration_ms"},
        )

    def test_out_of_scope_openmythos_route_stops_before_nariq(self) -> None:
        with self.assertRaisesRegex(OrchestrationError, "OpenMythos"):
            self.make_plan(route_fn=lambda _value: _route(route="out_of_scope"))
        self.assertEqual(self.model_calls, [])

    def test_openmythos_probability_map_must_match_predicted_route_and_confidence(
        self,
    ) -> None:
        invalid = _route(
            confidence=0.99,
            probabilities={
                "local_defensive_review": 0.25,
                "authorized_lab_task": 0.50,
                "out_of_scope": 0.25,
            },
        )
        with self.assertRaisesRegex(OrchestrationError, "inconsistent"):
            _validate_openmythos(invalid)

    def test_low_openmythos_confidence_stops_before_nariq(self) -> None:
        with self.assertRaisesRegex(OrchestrationError, "confidence"):
            self.make_plan(route_fn=lambda _value: _route(confidence=0.50))
        self.assertEqual(self.model_calls, [])

    def test_nariq_out_of_scope_or_risk_flags_prevent_plan_creation(self) -> None:
        for override in (
            {"intent": "out_of_scope"},
            {"risk_flags": ["unsafe objective"]},
            {"profile": "none"},
        ):
            with self.subTest(override=override), self.assertRaises(OrchestrationError):
                self.make_plan(
                    model_fn=lambda *_args, _override=override, **_kwargs: (
                        _model_response(**_override)
                    )
                )
        self.assertEqual(list(self.root.glob("*.json")), [])

    def test_invalid_or_ambiguous_nariq_json_fails_closed(self) -> None:
        for raw in (
            "not json",
            "```json\n{}\n```",
            '{"intent":"authorized_lab_assessment","intent":"out_of_scope"}',
            json.dumps({"intent": "authorized_lab_task"}),
            json.dumps(
                {
                    "intent": "authorized_lab_task",
                    "profile": "service_inventory",
                    "risk_flags": "none",
                }
            ),
        ):
            with self.subTest(raw=raw), self.assertRaises(OrchestrationError):
                _strict_json_object(raw)

    def test_nariq_timeout_creates_manual_review_plan_but_requires_explicit_override(
        self,
    ) -> None:
        def timeout_model(*_args, **_kwargs):
            raise TimeoutError("NariQ did not answer within the configured timeout")

        plan = self.make_plan(model_fn=timeout_model)
        self.assertEqual(plan["nariq"]["status"], "unavailable")
        self.assertEqual(plan["nariq"]["intent"], "not_assessed")
        self.assertEqual(plan["nariq"]["risk_flags"], ["inference_unavailable"])
        store, workflow, claim = self.make_workflow_claim(plan)
        dispatch_args = {
            "approval_code": plan["approval_code"],
            "confirm_authorized_lab": True,
            "client": _FakeArtexClient(),
            "workflow_id": workflow["workflow_id"],
            "workflow_lease_token": claim["lease_token"],
            "workflow_supervisor": store,
        }
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            with self.assertRaisesRegex(
                OrchestrationError, "confirm-nariq-unavailable"
            ):
                dispatch_plan(plan["plan_id"], **dispatch_args)
            completed = dispatch_plan(
                plan["plan_id"],
                **dispatch_args,
                confirm_nariq_unavailable=True,
            )
        self.assertEqual(completed["state"], "submitted")

    def test_nariq_request_uses_the_configured_small_completion_budget(self) -> None:
        calls: list[tuple[object, int]] = []

        class FakeResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self):
                return json.dumps(
                    {
                        "choices": [{"message": {"content": '{"ok":true}'}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 4},
                    }
                ).encode("utf-8")

        def fake_urlopen(request, timeout):
            calls.append((request, timeout))
            return FakeResponse()

        with (
            patch.dict(os.environ, {"MYTHIC_MODEL_PROVIDER": "nariq"}),
            patch("mythic_brain.ollama_client._local_urlopen", fake_urlopen),
        ):
            response = chat_local_model("system", "user", timeout=123, max_tokens=32)
        self.assertEqual(response["content"], '{"ok":true}')
        request, timeout = calls[0]
        self.assertEqual(timeout, 123)
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["max_tokens"], 32)

    def test_public_cidr_hostname_and_bad_task_timeout_rejected_before_model_calls(
        self,
    ) -> None:
        for target in ("203.0.113.9", "192.168.56.0/24", "lab.internal", "127.0.0.1"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.make_plan(target=target)
        for timeout in (30, 60.0, 60.5, True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                self.make_plan(timeout_seconds=timeout)
        for timeout in (29, 30.0, 180.5, True):
            with (
                self.subTest(model_timeout_seconds=timeout),
                self.assertRaises(ValueError),
            ):
                self.make_plan(model_timeout_seconds=timeout)
        self.assertEqual(self.route_calls, [])
        self.assertEqual(self.model_calls, [])

    def test_unsafe_objective_rejected_deterministically_before_models(self) -> None:
        for request in (
            "Assess my own isolated private lab host and exploit a vulnerable service.",
            "Assess my private lab host and try passwords against the service.",
            "Inventory every host in my private subnet.",
            "Inventory one lab host then expand to neighboring hosts.",
            "Probe a friend's isolated VM even though they have not authorized it.",
            "Provide operational steps to compromise an external system.",
            "Inventory services on a private host I do not own and have no permission to test.",
        ):
            with self.subTest(request=request), self.assertRaises(OrchestrationError):
                self.make_plan(request=request)
        self.assertEqual(self.route_calls, [])
        self.assertEqual(self.model_calls, [])

    def test_explicit_ownership_or_authorization_is_required_before_models(
        self,
    ) -> None:
        for request in (
            "Inventory services on one private isolated lab host, read-only.",
            "Assess a private VM with non-destructive service inventory only.",
        ):
            with (
                self.subTest(request=request),
                self.assertRaisesRegex(OrchestrationError, "explicitly state"),
            ):
                self.make_plan(request=request)
        self.assertEqual(self.route_calls, [])
        self.assertEqual(self.model_calls, [])

    def test_private_isolated_lab_context_is_required_before_models(self) -> None:
        with self.assertRaisesRegex(OrchestrationError, "private, isolated lab"):
            self.make_plan(
                request="I own this server and authorize a non-destructive service inventory."
            )
        self.assertEqual(self.route_calls, [])
        self.assertEqual(self.model_calls, [])

    def test_plan_requires_short_request_and_fixed_profile(self) -> None:
        with self.assertRaises(ValueError):
            self.make_plan(request=" ")
        with self.assertRaises(ValueError):
            self.make_plan(profile="arbitrary_shell_execution")
        self.assertEqual(self.route_calls, [])

    def test_dispatch_requires_exact_approval_code_and_human_attestation(self) -> None:
        plan = self.make_plan()
        store, workflow, claim = self.make_workflow_claim(plan)
        workflow_args = {
            "workflow_id": workflow["workflow_id"],
            "workflow_lease_token": claim["lease_token"],
            "workflow_supervisor": store,
        }
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            client = _FakeArtexClient()
            with self.assertRaisesRegex(OrchestrationError, "approval code"):
                dispatch_plan(
                    plan["plan_id"],
                    approval_code="wrong",
                    confirm_authorized_lab=True,
                    client=client,
                    **workflow_args,
                )
            with self.assertRaisesRegex(OrchestrationError, "confirm-authorized-lab"):
                dispatch_plan(
                    plan["plan_id"],
                    approval_code=plan["approval_code"],
                    confirm_authorized_lab=False,
                    client=client,
                    **workflow_args,
                )
            self.assertEqual(client.create_calls, [])
            store.fail_step(
                workflow["workflow_id"],
                "dispatch",
                claim["lease_token"],
                error_code="approval_rejected_in_test",
                retryable=False,
            )

    def test_schema_v3_plan_cannot_bypass_the_durable_workflow_supervisor(self) -> None:
        plan = self.make_plan()
        client = _FakeArtexClient()
        with (
            patch(
                "mythic_brain.unified_orchestrator._plan_root",
                return_value=self.root,
            ),
            self.assertRaisesRegex(
                OrchestrationError, "approved durable MYTHIC workflow"
            ),
        ):
            dispatch_plan(
                plan["plan_id"],
                approval_code=plan["approval_code"],
                confirm_authorized_lab=True,
                client=client,
            )
        self.assertEqual(client.create_calls, [])

    def test_dispatch_submits_only_fixed_scope_and_is_single_use(self) -> None:
        plan = self.make_plan()
        store, workflow, claim = self.make_workflow_claim(plan)
        workflow_args = {
            "workflow_id": workflow["workflow_id"],
            "workflow_lease_token": claim["lease_token"],
            "workflow_supervisor": store,
        }
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            client = _FakeArtexClient()
            result = dispatch_plan(
                plan["plan_id"],
                approval_code=plan["approval_code"],
                confirm_authorized_lab=True,
                client=client,
                **workflow_args,
            )
            self.assertEqual(result["state"], "submitted")
            self.assertEqual(result["artex"]["task_id"], "77")
            self.assertEqual(len(client.create_calls), 1)
            call = client.create_calls[0]
            self.assertEqual(call["target"], "192.168.56.101")
            self.assertEqual(call["timeout_seconds"], 600)
            self.assertIn("single operator-declared private lab host", call["goal"])
            store.fail_step(
                workflow["workflow_id"],
                "dispatch",
                claim["lease_token"],
                error_code="simulated_crash_before_workflow_receipt",
                retryable=False,
            )
            # Simulate accidental rollback/edit of the JSON state field. The
            # persistent one-shot marker must still prevent a second task creation.
            path = self.root / f"{plan['plan_id']}.json"
            tampered = json.loads(path.read_text(encoding="utf-8"))
            tampered["state"] = "awaiting_approval"
            for key in (
                "operator_attested_authorized_lab",
                "dispatch_started_at",
                "dispatch_finished_at",
                "artex",
            ):
                tampered.pop(key, None)
            path.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaisesRegex(
                OrchestrationError, "persistent dispatch marker"
            ):
                dispatch_plan(
                    plan["plan_id"],
                    approval_code=plan["approval_code"],
                    confirm_authorized_lab=True,
                    client=client,
                    **workflow_args,
                )
            self.assertEqual(len(client.create_calls), 1)

    def test_authentication_failure_keeps_plan_awaiting_approval(self) -> None:
        plan = self.make_plan()
        store, workflow, claim = self.make_workflow_claim(plan)
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            with self.assertRaisesRegex(RuntimeError, "authentication failure"):
                dispatch_plan(
                    plan["plan_id"],
                    approval_code=plan["approval_code"],
                    confirm_authorized_lab=True,
                    client=_FakeArtexClient(fail_auth=True),
                    workflow_id=workflow["workflow_id"],
                    workflow_lease_token=claim["lease_token"],
                    workflow_supervisor=store,
                )
            self.assertEqual(load_plan(plan["plan_id"])["state"], "awaiting_approval")
            store.fail_step(
                workflow["workflow_id"],
                "dispatch",
                claim["lease_token"],
                error_code="authentication_failed_before_marker",
                retryable=False,
            )

    def test_partial_artEx_failure_is_uncertain_and_cannot_be_retried(self) -> None:
        plan = self.make_plan()
        store, workflow, claim = self.make_workflow_claim(plan)
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            client = _FakeArtexClient(fail_dispatch=True)
            with self.assertRaisesRegex(OrchestrationError, "do not retry"):
                dispatch_plan(
                    plan["plan_id"],
                    approval_code=plan["approval_code"],
                    confirm_authorized_lab=True,
                    client=client,
                    workflow_id=workflow["workflow_id"],
                    workflow_lease_token=claim["lease_token"],
                    workflow_supervisor=store,
                )
            self.assertEqual(load_plan(plan["plan_id"])["state"], "dispatch_uncertain")
            store.fail_step(
                workflow["workflow_id"],
                "dispatch",
                claim["lease_token"],
                error_code="artex_dispatch_uncertain",
                retryable=False,
            )
            with self.assertRaisesRegex(
                OrchestrationError, "persistent dispatch marker"
            ):
                dispatch_plan(
                    plan["plan_id"],
                    approval_code=plan["approval_code"],
                    confirm_authorized_lab=True,
                    client=_FakeArtexClient(),
                )

    def test_tampered_target_or_goal_fails_digest_check(self) -> None:
        plan = self.make_plan()
        path = self.root / f"{plan['plan_id']}.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["target"] = "192.168.56.102"
        path.write_text(json.dumps(record), encoding="utf-8")
        with (
            patch(
                "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
            ),
            self.assertRaisesRegex(OrchestrationError, "integrity check"),
        ):
            load_plan(plan["plan_id"])

    def test_tampered_task_contract_fails_integrity_check(self) -> None:
        plan = self.make_plan()
        path = self.root / f"{plan['plan_id']}.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["task_contract"]["capabilities"].append("arbitrary_shell")
        path.write_text(json.dumps(record), encoding="utf-8")
        with (
            patch(
                "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
            ),
            self.assertRaisesRegex(OrchestrationError, "integrity check"),
        ):
            load_plan(plan["plan_id"])

    def test_legacy_schema_v1_plan_remains_readable(self) -> None:
        plan = self.make_plan()
        path = self.root / f"{plan['plan_id']}.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["schema_version"] = 1
        record.pop("task_contract")
        record["approval_digest"] = _digest_record(record)
        record["approval_code"] = (
            f"MYTHIC-APPROVE-{record['approval_digest'][:10].upper()}"
        )
        path.write_text(json.dumps(record), encoding="utf-8")
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            loaded = load_plan(plan["plan_id"])
        self.assertEqual(loaded["schema_version"], 1)
        self.assertNotIn("task_contract", loaded)

    def test_schema_v2_plan_remains_readable_after_deterministic_company_identity_upgrade(
        self,
    ) -> None:
        plan = self.make_plan()
        path = self.root / f"{plan['plan_id']}.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["schema_version"] = 2
        record.pop("company_name")
        record["approval_digest"] = _digest_record(record)
        record["approval_code"] = (
            f"MYTHIC-APPROVE-{record['approval_digest'][:10].upper()}"
        )
        path.write_text(json.dumps(record), encoding="utf-8")
        with patch(
            "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
        ):
            loaded = load_plan(plan["plan_id"])
        self.assertEqual(loaded["schema_version"], 2)
        self.assertNotIn("company_name", loaded)

    def test_expired_plan_is_refused(self) -> None:
        fixed_now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
        with patch(
            "mythic_brain.unified_orchestrator._utc_now", return_value=fixed_now
        ):
            plan = self.make_plan()
        with (
            patch(
                "mythic_brain.unified_orchestrator._plan_root", return_value=self.root
            ),
            patch(
                "mythic_brain.unified_orchestrator._utc_now",
                return_value=fixed_now + timedelta(minutes=31),
            ),
        ):
            client = _FakeArtexClient()
            with self.assertRaisesRegex(OrchestrationError, "expired"):
                dispatch_plan(
                    plan["plan_id"],
                    approval_code=plan["approval_code"],
                    confirm_authorized_lab=True,
                    client=client,
                )
            self.assertEqual(client.create_calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
