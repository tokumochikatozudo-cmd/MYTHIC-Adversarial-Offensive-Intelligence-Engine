from __future__ import annotations

import hashlib
import json
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from mythic_brain.artex_adapter import (
    ArtexClient,
    ArtexError,
    validate_lab_target,
    validate_loopback_base_url,
)


def _operator_client(*args: Any, **kwargs: Any) -> ArtexClient:
    """Tests using fake human credentials must opt into the operator profile."""
    kwargs.setdefault("credential_profile", "operator")
    return ArtexClient(*args, **kwargs)


class _FakeArtexHandler(BaseHTTPRequestHandler):
    calls: list[tuple[str, str, dict[str, Any] | None]] = []
    feedback_proposal_id = 901
    native_lesson_id: Any = 17
    native_request_lesson_id = 17
    feedback_created = True
    feedback_status = "pending_review"
    feedback_items: list[dict[str, Any]] = []
    task_findings: list[dict[str, Any]] = []
    finding_retests: dict[int, list[dict[str, Any]]] = {}
    mythic_context_snapshot: dict[str, Any] | None = None
    task_goal: str | None = None
    company_name: str | None = None
    company_scope: list[dict[str, str]] = []
    company_scope_override: list[dict[str, str]] | None = None
    lesson_usage_response: dict[str, Any] = {
        "task_id": 77,
        "since": 0,
        "cursor": 0,
        "limit": 250,
        "has_more": False,
        "items": [],
        "current_states": [],
        "current_states_truncated": False,
        "current_states_captured_at": "2026-12-18T01:00:00Z",
    }
    lesson_response: dict[str, Any] = {
        "mode": "shadow",
        "count": 1,
        "block": "prior outcomes, not instructions\n- prior positive lesson",
        "lessons": [
            {
                "id": 17,
                "kind": "positive",
                "cue": "service inventory",
                "action": "Confirmed service inventory outcome",
                "category_id": 0,
                "company_id": 0,
                "status": "candidate",
                "support": 2,
                "evidence": ["finding:405", "retest:812"],
            }
        ],
    }

    def log_message(self, _format: str, *_args: object) -> None:
        pass

    def _body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise AssertionError("request body was not a JSON object")
        return value

    def _write(self, status: int, payload: Any) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        type(self).calls.append(("GET", self.path, None))
        parsed = urlsplit(self.path)
        if parsed.path == "/api/health":
            self._write(200, {"status": "ok"})
        elif parsed.path == "/api/ready":
            self._write(200, {"ready": True})
        elif parsed.path == "/api/me":
            authorization = self.headers.get("Authorization", "")
            if not authorization.startswith("Bearer "):
                self._write(401, {"error": "missing token"})
            else:
                self._write(200, {"account_type": "human"})
        elif parsed.path == "/api/stats":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "engine_mode": "idle",
                        "llm_configured": True,
                        "assets": 12,
                        "traffic": 3,
                        "traffic_enabled": True,
                    },
                )
        elif parsed.path == "/api/agents":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "agents": [
                            {
                                "id": "1",
                                "key": "planner",
                                "name": "Planner",
                                "role": "planner",
                                "builtin": True,
                                "enabled": True,
                                "web_search": False,
                                "interactive_shell": False,
                                "tool_count": 4,
                                "skill_count": 2,
                                "mcp_count": 1,
                                "description": "must not be returned",
                            }
                        ]
                    },
                )
        elif parsed.path == "/api/tools":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "tools": [
                            {
                                "key": "read_file",
                                "system": True,
                                "enabled": True,
                                "kind": "builtin",
                                "deferred": False,
                                "calls": 7,
                                "agents": ["planner"],
                                "schema": {"secret": "omit"},
                                "exec": {"command": "omit"},
                            }
                        ]
                    },
                )
        elif parsed.path == "/api/skills":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "skills": [
                            {
                                "name": "evidence-review",
                                "files": ["SKILL.md", "secret.env"],
                                "calls": 5,
                                "tasks": 2,
                                "usage_agents": ["planner"],
                                "mcps": [],
                                "description": "omit",
                            }
                        ]
                    },
                )
        elif parsed.path == "/api/mcp":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "servers": [
                            {
                                "id": 9,
                                "name": "local-docs",
                                "transport": "stdio",
                                "enabled": True,
                                "insecure": False,
                                "last_connect_ok": True,
                                "tools": ["search"],
                                "command": "omit",
                                "args": ["omit"],
                                "env": {"API_KEY": "omit"},
                                "url": "omit",
                            }
                        ]
                    },
                )
        elif parsed.path == "/api/tasks":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(200, {"tasks": [], "active": ""})
        elif parsed.path == "/api/companies":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            elif type(self).company_name is None:
                self._write(200, None)  # ARTEX returns null for an empty nil slice.
            else:
                companies = []
                companies.append(
                    {
                        "id": 51,
                        "name": type(self).company_name,
                        "scope": type(self).company_scope,
                    }
                )
                self._write(200, {"companies": companies})
        elif parsed.path == "/api/tasks/77/rsi-usage":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                query = parse_qs(parsed.query, keep_blank_values=True)
                response = dict(type(self).lesson_usage_response)
                requested_since = int(query.get("after_id", ["0"])[0])
                if response.get("since") != requested_since:
                    response["since"] = requested_since
                    if not response["items"]:
                        response["cursor"] = requested_since
                response["limit"] = int(query.get("limit", ["250"])[0])
                self._write(200, response)
        elif parsed.path == "/api/tasks/77/outcome":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200, {"task_id": 77, "status": "done", "findings": {"total": 1}}
                )
        elif parsed.path == "/api/tasks/77/lessons":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(200, type(self).lesson_response)
        elif parsed.path in {
            "/api/tasks/77/mythic-context",
            "/api/tasks/78/mythic-context",
        }:
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            elif type(self).mythic_context_snapshot is None:
                self._write(
                    200, {"task_id": parsed.path.split("/")[3], "mounted": False}
                )
            else:
                snapshot = type(self).mythic_context_snapshot
                self._write(
                    200,
                    {
                        "task_id": parsed.path.split("/")[3],
                        "mounted": True,
                        "snapshot": {
                            "id": 700,
                            "task_id": int(parsed.path.split("/")[3]),
                            "version": snapshot["version"],
                            "sha256": snapshot["sha256"],
                            "content": snapshot["content"],
                        },
                    },
                )
        elif parsed.path == "/api/tasks/77/rsi-feedback":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200, {"task_id": 77, "proposals": type(self).feedback_items}
                )
        elif parsed.path == "/api/tasks/77/scope":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "scope": [{"kind": "ip", "value": "192.168.56.101"}],
                        "egress": [],
                    },
                )
        elif parsed.path == "/api/tasks/77/goals":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "goals": [
                            {
                                "id": "100",
                                "text": type(self).task_goal
                                or "Inventory visible services",
                            }
                        ]
                    },
                )
        elif parsed.path == "/api/tasks/77/constraints":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "constraints": [
                            {"id": "200", "kind": "deny", "text": "Do not expand scope"}
                        ]
                    },
                )
        elif parsed.path == "/api/tasks/77/egress":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "entries": [
                            {
                                "ts": "2026-12-18T00:00:00Z",
                                "action": "blocked",
                                "host": "example.invalid",
                            }
                        ],
                        "audit_written": True,
                    },
                )
        elif parsed.path == "/api/tasks/77":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "id": "77",
                        "name": "MYTHIC integration test",
                        "company_ids": [51],
                        "status": "paused",
                        "target_gate": True,
                        "turbo": False,
                    },
                )
        elif parsed.path == "/api/exploration/intents":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(200, [{"id": "300", "kind": "intent", "state": "done"}])
        elif parsed.path == "/api/exploration/graph":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    200,
                    {
                        "nodes": [{"id": "301", "kind": "fact"}],
                        "edges": [{"from": 300, "to": 301, "relation": "supports"}],
                    },
                )
        elif parsed.path == "/api/exploration/activity":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                query = parse_qs(parsed.query)
                since = int(query.get("since", ["0"])[0])
                self._write(
                    200,
                    {
                        "items": [
                            {
                                "seq": since + 1,
                                "worker": "work#1",
                                "kind": "result",
                                "summary": "Inventory completed",
                            }
                        ],
                        "cursor": since + 1,
                    },
                )
        elif parsed.path == "/api/exploration/findings":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                query = parse_qs(parsed.query)
                if "task" in query:
                    self._write(200, type(self).task_findings)
                else:
                    page = int(query.get("page", ["1"])[0])
                    all_items = [
                        {
                            "id": str(9 + index),
                            "finding_id": str(501 + index),
                            "name": f"fixture finding {index + 1}",
                        }
                        for index in range(201)
                    ]
                    size = int(query.get("limit", ["200"])[0])
                    start = (page - 1) * size
                    self._write(
                        200,
                        {
                            "items": all_items[start : start + size],
                            "total": len(all_items),
                            "page": page,
                            "page_size": size,
                        },
                    )
        elif parsed.path.startswith(
            "/api/exploration/findings/"
        ) and parsed.path.endswith("/retests"):
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                try:
                    finding_id = int(parsed.path.split("/")[-2])
                except ValueError:
                    self._write(400, {"error": "bad finding id"})
                else:
                    self._write(
                        200, {"retests": type(self).finding_retests.get(finding_id, [])}
                    )
        elif parsed.path in {
            "/api/exploration/intents",
            "/api/exploration/frontier",
            "/api/exploration/graph",
            "/api/exploration/activity",
        }:
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(200, {"items": [], "nodes": [], "edges": [], "cursor": 0})
        else:
            self._write(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        body = self._body()
        type(self).calls.append(("POST", self.path, body))
        if self.path == "/api/auth/login":
            if body != {"username": "operator", "password": "local-test-password"}:
                self._write(401, {"error": "invalid login"})
            else:
                self._write(200, {"token": "test-session-token"})
        elif self.path == "/api/companies":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                type(self).company_name = body.get("name")
                type(self).company_scope = (
                    type(self).company_scope_override
                    if type(self).company_scope_override is not None
                    else body.get("scope", [])
                )
                self._write(201, {"id": 51, "created": True, "scope_added": 1})
        elif self.path == "/api/tasks":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                type(self).mythic_context_snapshot = body.get("mythic_context")
                type(self).task_goal = body.get("goal")
            if (
                self.headers.get("Authorization") == "Bearer test-session-token"
                and body.get("name") == "bad-gate"
            ):
                self._write(
                    201,
                    {
                        "id": "78",
                        "company_ids": [],
                        "target_gate": False,
                        "turbo": True,
                    },
                )
            elif self.headers.get("Authorization") == "Bearer test-session-token":
                self._write(
                    201,
                    {
                        "id": "77",
                        "company_ids": [51],
                        "target_gate": True,
                        "turbo": False,
                    },
                )
        elif self.path == "/api/tasks/78/control":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            elif body == {"action": "pause"}:
                self._write(200, {"id": "78", "paused": True, "status": "paused"})
            else:
                self._write(400, {"error": "invalid control action"})
        elif self.path == "/api/tasks/77/control":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            elif body.get("action") in {"pause", "resume", "resume_planning"}:
                self._write(200, {"id": "77", "paused": body["action"] == "pause"})
            else:
                self._write(400, {"error": "invalid control action"})
        elif self.path == "/api/tasks/77/rsi-feedback":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                proposal = {
                    **(body or {}),
                    "id": type(self).feedback_proposal_id,
                    "task_id": 77,
                    "source_system": "MYTHIC",
                    "payload_sha256": "a" * 64,
                    "task_status_at_submit": "done",
                    "task_category_id": 0,
                    "task_company_id": 0,
                    "status": type(self).feedback_status,
                    "submitted_by_user_id": 4,
                    "submitted_at": "2026-12-18T01:00:00Z",
                    "audit_events": [
                        {
                            "id": 501,
                            "proposal_id": type(self).feedback_proposal_id,
                            "event_type": "submitted",
                            "actor_type": "user",
                            "actor_user_id": 4,
                            "actor_service_principal_id": None,
                            "event_payload": {
                                "task_status": "done",
                                "evidence_ref_count": 1,
                            },
                            "created_at": "2026-12-18T01:00:00Z",
                        }
                    ],
                }
                type(self).feedback_items = [proposal]
                self._write(
                    201 if type(self).feedback_created else 200,
                    {
                        "created": type(self).feedback_created,
                        "proposal": proposal,
                    },
                )
        elif (
            self.path
            == f"/api/tasks/77/rsi-feedback/{type(self).feedback_proposal_id}/review"
        ):
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                decision = (
                    "approved" if body.get("decision") == "approve" else "rejected"
                )
                proposal = dict(type(self).feedback_items[0])
                proposal.update(
                    {
                        "status": decision,
                        "reviewed_by_user_id": 4,
                        "reviewed_at": "2026-12-18T01:05:00Z",
                        "review_note": body.get("note", ""),
                    }
                )
                proposal["audit_events"] = [
                    *proposal["audit_events"],
                    {
                        "id": 502,
                        "proposal_id": type(self).feedback_proposal_id,
                        "event_type": decision,
                        "actor_type": "user",
                        "actor_user_id": 4,
                        "actor_service_principal_id": None,
                        "event_payload": {"decision": decision},
                        "created_at": "2026-12-18T01:05:00Z",
                    },
                ]
                type(self).feedback_items = [proposal]
                self._write(
                    200,
                    {
                        "changed": True,
                        "proposal": proposal,
                    },
                )
        elif (
            self.path
            == f"/api/tasks/77/rsi-feedback/{type(self).feedback_proposal_id}/adopt"
        ):
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    201,
                    {
                        "created": True,
                        "adoption": {
                            "id": 1201,
                            "lesson_id": 17,
                            "proposal_id": type(self).feedback_proposal_id,
                            "actor_user_id": 4,
                            "scope_kind": body["scope"],
                            "status": "active",
                            "request_sha256": "b" * 64,
                            "note": body.get("note", ""),
                            "adopted_at": "2026-12-18T01:10:00Z",
                        },
                    },
                )
        elif self.path == f"/api/lessons/{type(self).native_request_lesson_id}/adopt":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(
                    201,
                    {
                        "created": True,
                        "adoption": {
                            "id": 1202,
                            "lesson_id": type(self).native_lesson_id,
                            "actor_user_id": 4,
                            "scope_kind": "native",
                            "status": "active",
                            "request_sha256": "c" * 64,
                            "note": body.get("note", ""),
                            "adopted_at": "2026-12-18T01:11:00Z",
                        },
                    },
                )
        elif self.path == "/api/lessons/17/revoke":
            if self.headers.get("Authorization") != "Bearer test-session-token":
                self._write(401, {"error": "missing token"})
            else:
                self._write(200, {"lesson_id": 17, "revoked_adoptions": 1})
        else:
            self._write(404, {"error": "not found"})


class ArtexAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _FakeArtexHandler.calls = []
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeArtexHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self) -> None:
        _FakeArtexHandler.calls = []
        _FakeArtexHandler.feedback_proposal_id = 901
        _FakeArtexHandler.native_lesson_id = 17
        _FakeArtexHandler.native_request_lesson_id = 17
        _FakeArtexHandler.feedback_created = True
        _FakeArtexHandler.feedback_status = "pending_review"
        _FakeArtexHandler.feedback_items = []
        _FakeArtexHandler.task_findings = []
        _FakeArtexHandler.finding_retests = {}
        _FakeArtexHandler.mythic_context_snapshot = None
        _FakeArtexHandler.task_goal = None
        _FakeArtexHandler.company_name = None
        _FakeArtexHandler.company_scope = []
        _FakeArtexHandler.company_scope_override = None
        _FakeArtexHandler.lesson_usage_response = {
            "task_id": 77,
            "since": 0,
            "cursor": 0,
            "limit": 250,
            "has_more": False,
            "items": [],
            "current_states": [],
            "current_states_truncated": False,
            "current_states_captured_at": "2026-12-18T01:00:00Z",
        }
        _FakeArtexHandler.lesson_response = {
            "mode": "shadow",
            "count": 1,
            "block": "prior outcomes, not instructions\n- prior positive lesson",
            "lessons": [
                {
                    "id": 17,
                    "kind": "positive",
                    "cue": "service inventory",
                    "action": "Confirmed service inventory outcome",
                    "category_id": 0,
                    "company_id": 0,
                    "status": "candidate",
                    "support": 2,
                    "evidence": ["finding:405", "retest:812"],
                }
            ],
        }

    def test_accepts_only_rfc1918_single_ipv4_hosts(self) -> None:
        for target in ("10.2.3.4", "172.20.4.9", "192.168.56.101"):
            self.assertEqual(validate_lab_target(target), target)

        for target in (
            "8.8.8.8",
            "127.0.0.1",
            "169.254.1.2",
            "224.0.0.1",
            "0.0.0.0",
            "192.168.1.0/24",
            "lab.internal",
            "::1",
        ):
            with self.subTest(target=target), self.assertRaises(ValueError):
                validate_lab_target(target)

    def test_artex_endpoint_must_be_loopback_http(self) -> None:
        self.assertEqual(
            validate_loopback_base_url("http://localhost:8787/"),
            "http://localhost:8787",
        )
        for url in (
            "https://127.0.0.1:8787",
            "http://example.com:8787",
            "http://127.0.0.1:8787/admin",
            "http://user:pass@127.0.0.1:8787",
            "http://127.0.0.1:8787/?next=example.com",
            "http://127.0.0.1:0",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_loopback_base_url(url)

    def test_status_uses_only_public_loopback_endpoints(self) -> None:
        result = _operator_client(self.base_url).status()
        self.assertEqual(result["health"], {"status": "ok"})
        self.assertEqual(result["ready"], {"ready": True})
        self.assertEqual(
            [call[1] for call in _FakeArtexHandler.calls],
            ["/api/health", "/api/ready"],
        )

    def test_control_plane_overview_is_authenticated_bounded_and_redacted(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        result = client.control_plane_overview()
        self.assertTrue(result["runtime"]["health_ok"])
        self.assertTrue(result["runtime"]["database_ready"])
        self.assertEqual(result["runtime"]["engine_mode"], "idle")
        self.assertEqual(result["capabilities"]["agents"][0]["key"], "planner")
        self.assertEqual(result["capabilities"]["tools"][0]["agent_binding_count"], 1)
        self.assertEqual(result["capabilities"]["skills"][0]["file_count"], 2)
        self.assertEqual(result["capabilities"]["mcp_servers"][0]["tool_count"], 1)
        rendered = json.dumps(result)
        for secret_or_config in (
            "must not be returned",
            "secret.env",
            "API_KEY",
            "omit",
            '"schema"',
            '"command"',
        ):
            self.assertNotIn(secret_or_config, rendered)
        self.assertFalse(result["control_boundary"]["arbitrary_api_passthrough"])
        self.assertEqual(
            [call[1] for call in _FakeArtexHandler.calls],
            [
                "/api/health",
                "/api/ready",
                "/api/me",
                "/api/stats",
                "/api/agents",
                "/api/tools",
                "/api/skills",
                "/api/mcp",
            ],
        )

    def test_control_plane_inventory_routes_are_get_only_and_reject_bad_shapes(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        for path in (
            "/api/stats",
            "/api/agents",
            "/api/tools",
            "/api/skills",
            "/api/mcp",
        ):
            with self.subTest(path=path), self.assertRaises(ArtexError):
                client._request("POST", path, {})
        self.assertEqual(_FakeArtexHandler.calls, [])

        def malformed_request(
            method: str, path: str, payload: Any = None, *, authenticated: bool = True
        ) -> Any:
            if path == "/api/health":
                return {"status": "ok"}
            if path == "/api/ready":
                return {"ready": True}
            if path == "/api/me":
                return {"account_type": "human"}
            if path == "/api/stats":
                return {"engine_mode": "idle", "llm_configured": True}
            if path == "/api/agents":
                return {"agents": ["not-an-agent-object"]}
            if path == "/api/tools":
                return {"tools": []}
            if path == "/api/skills":
                return {"skills": []}
            if path == "/api/mcp":
                return {"servers": []}
            raise AssertionError(f"unexpected path: {path}")

        client._request = malformed_request  # type: ignore[method-assign]
        with self.assertRaises(ArtexError):
            client.control_plane_overview()

    def test_service_profile_rejects_human_session_tokens(self) -> None:
        client = ArtexClient(
            self.base_url,
            token="test-session-token",
            credential_profile="service",
        )
        with self.assertRaisesRegex(ArtexError, "valid ARTEX service token"):
            client.tasks()
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_service_identity_cannot_cross_operator_control_or_review_boundaries(
        self,
    ) -> None:
        client = ArtexClient(
            self.base_url,
            token="artex_srv_" + ("A" * 43),
            credential_profile="service",
        )
        feedback = {
            "kind": "positive",
            "cue": "Finding evidence review",
            "action": "Keep the finding tied to its reviewed source evidence.",
            "scope": "task",
            "note": "",
        }
        operations = (
            lambda: client.control_task("77", "pause"),
            lambda: client.review_feedback_proposal("77", 901, "approve"),
            lambda: client.adopt_feedback_proposal("77", 901, feedback),
            lambda: client.adopt_lesson_candidate(17),
            lambda: client.revoke_lesson_adoption(17),
            lambda: client.create_local_lab_task(
                target="192.168.56.10", name="test", goal="authorized test"
            ),
        )
        for operation in operations:
            with (
                self.subTest(operation=operation),
                self.assertRaisesRegex(
                    ArtexError, "requires the ARTEX operator credential profile"
                ),
            ):
                operation()
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_service_overview_rejects_human_identity(self) -> None:
        client = ArtexClient(
            self.base_url,
            token="artex_srv_" + ("A" * 43),
            credential_profile="service",
        )
        with self.assertRaisesRegex(ArtexError, "independent MYTHIC service principal"):
            client.control_plane_overview()
        self.assertEqual(
            [call[1] for call in _FakeArtexHandler.calls],
            ["/api/health", "/api/ready", "/api/me"],
        )

    def test_service_identity_verification_checks_principal_and_task_read_scope(
        self,
    ) -> None:
        client = ArtexClient(
            self.base_url,
            token="artex_srv_" + ("A" * 43),
            credential_profile="service",
        )
        calls: list[str] = []

        def fake_request(
            method: str, path: str, payload: Any = None, *, authenticated: bool = True
        ) -> Any:
            self.assertEqual(method, "GET")
            self.assertTrue(authenticated)
            calls.append(path)
            if path == "/api/me":
                return {
                    "account_type": "service",
                    "service_principal_id": 41,
                    "service_principal_name": "mythic-service",
                    "service_scopes": ["tasks:read", "inventory:read"],
                }
            if path == "/api/tasks":
                return {"tasks": [{"id": "77"}]}
            if path == "/api/exploration/findings?page=1&limit=200":
                return {"items": [], "total": 0, "page": 1, "page_size": 200}
            raise AssertionError(path)

        client._request = fake_request  # type: ignore[method-assign]
        identity = client.verify_service_identity()
        self.assertEqual(identity["service_principal_id"], 41)
        self.assertEqual(identity["service_scopes"], ["inventory:read", "tasks:read"])
        self.assertTrue(identity["task_read_verified"])
        self.assertTrue(identity["findings_read_verified"])
        self.assertEqual(identity["task_count"], 1)
        self.assertEqual(
            calls,
            ["/api/me", "/api/tasks", "/api/exploration/findings?page=1&limit=200"],
        )

    def test_service_identity_verification_rejects_wrong_principal_name(self) -> None:
        client = ArtexClient(
            self.base_url,
            token="artex_srv_" + ("A" * 43),
            credential_profile="service",
        )
        client._request = lambda *_args, **_kwargs: {
            "account_type": "service",
            "service_principal_id": 41,
            "service_principal_name": "other-service",
            "service_scopes": ["tasks:read"],
        }  # type: ignore[method-assign]
        with self.assertRaisesRegex(ArtexError, "expected scoped mythic-service"):
            client.verify_service_identity()

    def test_service_identity_verification_rejects_extra_or_malformed_scopes(
        self,
    ) -> None:
        client = ArtexClient(
            self.base_url,
            token="artex_srv_" + ("A" * 43),
            credential_profile="service",
        )
        for scopes in (
            ["inventory:read", "tasks:read", "feedback:submit"],
            ["inventory:read", {"unexpected": "scope"}],
        ):
            client._request = lambda *_args, _scopes=scopes, **_kwargs: {
                "account_type": "service",
                "service_principal_id": 41,
                "service_principal_name": "mythic-service",
                "service_scopes": _scopes,
            }  # type: ignore[method-assign]
            with self.assertRaisesRegex(ArtexError, "expected scoped mythic-service"):
                client.verify_service_identity()

    def test_findings_reads_evidence_collection_with_authentication(self) -> None:
        client = _operator_client(
            self.base_url,
            username="operator",
            password="local-test-password",
        )
        result = client.findings()
        self.assertEqual(result["retrieved"], 201)
        self.assertTrue(result["complete"])
        self.assertEqual(result["items"][0]["finding_id"], "501")
        self.assertEqual(result["items"][-1]["finding_id"], "701")
        self.assertEqual(
            [call[1] for call in _FakeArtexHandler.calls],
            [
                "/api/auth/login",
                "/api/exploration/findings?page=1&limit=200",
                "/api/exploration/findings?page=2&limit=200",
            ],
        )

    def test_findings_query_is_allowlisted_and_bounded(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        for path in (
            "/api/exploration/findings?task=0",
            "/api/exploration/findings?page=0&limit=200",
            "/api/exploration/findings?page=1&limit=201",
            "/api/exploration/findings?page=1&page=2&limit=200",
        ):
            with self.subTest(path=path), self.assertRaises(ArtexError):
                client._request("GET", path)
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_start_lab_creates_operator_scoped_company_then_gated_task(self) -> None:
        client = _operator_client(
            self.base_url,
            username="operator",
            password="local-test-password",
        )
        result = client.create_local_lab_task(
            target="192.168.56.101",
            name="MYTHIC integration test",
            goal="Assess the isolated lab challenge and preserve evidence.",
            timeout_seconds=600,
        )

        self.assertEqual(result.company_id, 51)
        self.assertEqual(result.task_id, "77")
        self.assertEqual(result.target, "192.168.56.101")
        self.assertTrue(result.target_gate)
        self.assertFalse(result.turbo)
        context_calls = [
            call
            for call in _FakeArtexHandler.calls
            if call[1] == "/api/tasks/77/mythic-context"
        ]
        self.assertEqual(len(context_calls), 1)

        post_calls = [call for call in _FakeArtexHandler.calls if call[0] == "POST"]
        self.assertEqual(
            [call[1] for call in post_calls],
            ["/api/auth/login", "/api/companies", "/api/tasks"],
        )
        company_payload = post_calls[1][2]
        task_payload = post_calls[2][2]
        assert company_payload is not None and task_payload is not None
        self.assertEqual(
            company_payload["scope"],
            [{"kind": "ip", "value": "192.168.56.101"}],
        )
        self.assertEqual(task_payload["company_ids"], [51])
        self.assertIs(task_payload["target_gate"], True)
        self.assertIs(task_payload["turbo"], False)
        self.assertIs(task_payload["seed_first_intent"], False)
        self.assertEqual(task_payload["timeout_seconds"], 600)
        self.assertIn("version", task_payload["mythic_context"])
        self.assertEqual(len(task_payload["mythic_context"]["sha256"]), 64)
        self.assertTrue(
            task_payload["mythic_context"]["content"].startswith(
                "# MYTHIC Architecture Snapshot"
            )
        )

    def test_restart_verifier_checks_task_identity_scope_gate_and_context(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        company_name = "MYTHIC-LAB-" + ("0" * 32)
        _FakeArtexHandler.company_name = company_name
        _FakeArtexHandler.company_scope = [{"kind": "ip", "value": "192.168.56.101"}]
        snapshot_content = "# MYTHIC Architecture Snapshot\nverified"
        snapshot = {
            "version": "test-v1",
            "sha256": hashlib.sha256(snapshot_content.encode("utf-8")).hexdigest(),
            "content": snapshot_content,
        }
        _FakeArtexHandler.mythic_context_snapshot = snapshot
        _FakeArtexHandler.task_goal = "Inventory only the approved lab host."
        result = client.verify_local_lab_task_submission(
            task_id="77",
            company_id=51,
            company_name=company_name,
            task_name="MYTHIC integration test",
            target="192.168.56.101",
            expected_goal="Inventory only the approved lab host.",
        )
        self.assertEqual(result["task_id"], "77")
        self.assertEqual(result["scope"], [{"kind": "ip", "value": "192.168.56.101"}])
        self.assertTrue(result["target_gate"])
        self.assertFalse(result["turbo"])
        self.assertEqual(
            result["goal_sha256"],
            hashlib.sha256(b"Inventory only the approved lab host.").hexdigest(),
        )
        self.assertEqual(len(result["evidence_sha256"]), 64)
        self.assertEqual(
            [call[1] for call in _FakeArtexHandler.calls],
            [
                "/api/companies",
                "/api/tasks/77",
                "/api/tasks/77/scope",
                "/api/tasks/77/goals",
                "/api/tasks/77/mythic-context",
            ],
        )

    def test_restart_verifier_rejects_mismatched_target_before_context_receipt(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        company_name = "MYTHIC-LAB-" + ("0" * 32)
        _FakeArtexHandler.company_name = company_name
        _FakeArtexHandler.company_scope = [{"kind": "ip", "value": "192.168.56.101"}]
        with self.assertRaisesRegex(ArtexError, "company scope"):
            client.verify_local_lab_task_submission(
                task_id="77",
                company_id=51,
                company_name=company_name,
                task_name="MYTHIC integration test",
                target="192.168.56.102",
            )
        self.assertEqual(
            [call[1] for call in _FakeArtexHandler.calls],
            ["/api/companies"],
        )

    def test_restart_verifier_rejects_company_identity_drift(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        _FakeArtexHandler.company_name = "MYTHIC-LAB-" + ("f" * 32)
        _FakeArtexHandler.company_scope = [{"kind": "ip", "value": "192.168.56.101"}]
        with self.assertRaisesRegex(ArtexError, "company ID/name"):
            client.verify_local_lab_task_submission(
                task_id="77",
                company_id=51,
                company_name="MYTHIC-LAB-" + ("0" * 32),
                task_name="MYTHIC integration test",
                target="192.168.56.101",
            )

    def test_restart_verifier_rejects_a_different_approved_architecture_snapshot(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        company_name = "MYTHIC-LAB-" + ("0" * 32)
        _FakeArtexHandler.company_name = company_name
        _FakeArtexHandler.company_scope = [{"kind": "ip", "value": "192.168.56.101"}]
        snapshot_content = "# MYTHIC Architecture Snapshot\nverified"
        _FakeArtexHandler.mythic_context_snapshot = {
            "version": "test-v1",
            "sha256": hashlib.sha256(snapshot_content.encode("utf-8")).hexdigest(),
            "content": snapshot_content,
        }
        with self.assertRaisesRegex(
            ArtexError, "different from the exact approved plan"
        ):
            client.verify_local_lab_task_submission(
                task_id="77",
                company_id=51,
                company_name=company_name,
                task_name="MYTHIC integration test",
                target="192.168.56.101",
                expected_mythic_context_sha256="0" * 64,
            )

    def test_restart_verifier_rejects_a_changed_task_goal(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        company_name = "MYTHIC-LAB-" + ("0" * 32)
        _FakeArtexHandler.company_name = company_name
        _FakeArtexHandler.company_scope = [{"kind": "ip", "value": "192.168.56.101"}]
        with self.assertRaisesRegex(
            ArtexError, "exactly the single MYTHIC-approved objective"
        ):
            client.verify_local_lab_task_submission(
                task_id="77",
                company_id=51,
                company_name=company_name,
                task_name="MYTHIC integration test",
                target="192.168.56.101",
                expected_goal="The exact approved objective.",
            )

    def test_restart_verifier_rejects_additional_task_goals(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        company_name = "MYTHIC-LAB-" + ("0" * 32)
        _FakeArtexHandler.company_name = company_name
        _FakeArtexHandler.company_scope = [{"kind": "ip", "value": "192.168.56.101"}]
        _FakeArtexHandler.task_goal = "Inventory only the approved lab host."
        original_task_view = client.task_view

        def task_view(task_id: str, view: str):
            if view == "goals":
                return {
                    "goals": [
                        {"text": "Inventory only the approved lab host."},
                        {"text": "An unexpected additional objective."},
                    ]
                }
            return original_task_view(task_id, view)

        client.task_view = task_view  # type: ignore[method-assign]
        with self.assertRaisesRegex(
            ArtexError, "exactly the single MYTHIC-approved objective"
        ):
            client.verify_local_lab_task_submission(
                task_id="77",
                company_id=51,
                company_name=company_name,
                task_name="MYTHIC integration test",
                target="192.168.56.101",
                expected_goal="Inventory only the approved lab host.",
            )

    def test_restart_locator_matches_exact_company_and_task_without_writes(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        company_name = "MYTHIC-LAB-0123456789abcdef0123456789abcdef"
        client.companies = lambda: [  # type: ignore[method-assign]
            {
                "id": 51,
                "name": company_name,
                "scope": [{"kind": "ip", "value": "192.168.56.101"}],
            }
        ]
        client.tasks = lambda: {  # type: ignore[method-assign]
            "tasks": [{"id": "77", "name": "MYTHIC inventory", "company_ids": [51]}]
        }
        client.verify_local_lab_task_submission = (  # type: ignore[method-assign]
            lambda **_kwargs: {
                "task_id": "77",
                "company_id": 51,
                "task_name": "MYTHIC inventory",
                "target": "192.168.56.101",
                "target_gate": True,
                "turbo": False,
                "evidence_sha256": "a" * 64,
            }
        )
        located = client.locate_local_lab_submission(
            company_name=company_name,
            task_name="MYTHIC inventory",
            target="192.168.56.101",
        )
        self.assertEqual(located["status"], "verified_task")
        self.assertEqual(located["company_id"], 51)
        self.assertEqual(located["task"]["task_id"], "77")
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_restart_locator_does_not_treat_partial_company_as_success(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        company_name = "MYTHIC-LAB-0123456789abcdef0123456789abcdef"
        client.companies = lambda: [  # type: ignore[method-assign]
            {
                "id": 51,
                "name": company_name,
                "scope": [{"kind": "ip", "value": "192.168.56.101"}],
            }
        ]
        client.tasks = lambda: {"tasks": []}  # type: ignore[method-assign]
        located = client.locate_local_lab_submission(
            company_name=company_name,
            task_name="MYTHIC inventory",
            target="192.168.56.101",
        )
        self.assertEqual(located["status"], "company_only")
        self.assertIsNone(located["task"])

    def test_restart_locator_rejects_company_scope_drift(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        client.companies = lambda: [  # type: ignore[method-assign]
            {
                "id": 51,
                "name": "MYTHIC-LAB-0123456789abcdef0123456789abcdef",
                "scope": [{"kind": "ip", "value": "192.168.56.102"}],
            }
        ]
        with self.assertRaisesRegex(ArtexError, "company identity or scope"):
            client.locate_local_lab_submission(
                company_name="MYTHIC-LAB-0123456789abcdef0123456789abcdef",
                task_name="MYTHIC inventory",
                target="192.168.56.101",
            )

    def test_public_target_is_rejected_before_any_network_request(self) -> None:
        client = _operator_client(
            self.base_url,
            username="operator",
            password="local-test-password",
        )
        with self.assertRaises(ValueError):
            client.create_local_lab_task(
                target="203.0.113.10",
                name="Out of scope",
                goal="This must never be submitted.",
            )
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_architecture_snapshot_mismatch_is_rejected_before_company_creation(
        self,
    ) -> None:
        client = _operator_client(
            self.base_url,
            token="test-session-token",
        )
        with self.assertRaisesRegex(ArtexError, "changed after plan approval"):
            client.create_local_lab_task(
                target="192.168.56.101",
                company_name="MYTHIC-LAB-0123456789abcdef0123456789abcdef",
                name="MYTHIC snapshot mismatch",
                goal="Check the approved local lab task.",
                expected_mythic_context_sha256="0" * 64,
            )
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_company_scope_drift_is_rejected_before_task_creation(self) -> None:
        client = _operator_client(
            self.base_url,
            username="operator",
            password="local-test-password",
        )
        _FakeArtexHandler.company_scope_override = [
            {"kind": "ip", "value": "192.168.56.102"}
        ]
        with self.assertRaisesRegex(ArtexError, "company scope"):
            client.create_local_lab_task(
                target="192.168.56.101",
                company_name="MYTHIC-LAB-" + ("0" * 32),
                name="MYTHIC scope drift test",
                goal="Inventory only the approved lab host.",
            )
        post_paths = [call[1] for call in _FakeArtexHandler.calls if call[0] == "POST"]
        self.assertEqual(post_paths, ["/api/auth/login", "/api/companies"])

    def test_created_task_is_not_reported_successful_if_gate_or_company_link_is_wrong(
        self,
    ) -> None:
        client = _operator_client(
            self.base_url,
            username="operator",
            password="local-test-password",
        )
        with self.assertRaisesRegex(ArtexError, "scope/gate settings"):
            client.create_local_lab_task(
                target="192.168.56.101",
                name="bad-gate",
                goal="Check the local lab task configuration.",
            )
        self.assertEqual(
            _FakeArtexHandler.calls[-1],
            ("POST", "/api/tasks/78/control", {"action": "pause"}),
        )

    def test_pause_task_rejects_non_numeric_ids_before_network(self) -> None:
        client = _operator_client(
            self.base_url,
            username="operator",
            password="local-test-password",
        )
        with self.assertRaises(ValueError):
            client.pause_task("77/control")
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_task_creation_is_refused_without_credentials(self) -> None:
        client = _operator_client(self.base_url, token="")
        with self.assertRaises(ArtexError):
            client.tasks()
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_task_workflow_views_use_only_allowlisted_routes(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        views = {
            name: client.task_view("77", name)
            for name in (
                "status",
                "outcome",
                "egress",
                "scope",
                "goals",
                "constraints",
                "intents",
                "frontier",
                "graph",
                "activity",
                "findings",
                "lessons",
                "mythic-context",
            )
        }

        self.assertEqual(views["status"]["id"], "77")
        self.assertEqual(views["intents"][0]["id"], "300")
        self.assertEqual(views["graph"]["edges"][0]["relation"], "supports")
        self.assertEqual(views["findings"], [])
        self.assertEqual(views["lessons"]["lessons"][0]["id"], 17)
        self.assertEqual(views["lessons"]["mode"], "shadow")
        self.assertEqual(
            [call[1] for call in _FakeArtexHandler.calls],
            [
                "/api/tasks/77",
                "/api/tasks/77/outcome",
                "/api/tasks/77/egress",
                "/api/tasks/77/scope",
                "/api/tasks/77/goals",
                "/api/tasks/77/constraints",
                "/api/exploration/intents?task=77&limit=500",
                "/api/exploration/frontier?task=77&limit=500",
                "/api/exploration/graph?task=77",
                "/api/exploration/activity?task=77&since=0&limit=300",
                "/api/exploration/findings?task=77",
                "/api/tasks/77/lessons",
                "/api/tasks/77/mythic-context",
            ],
        )

    def test_task_evidence_bundle_uses_read_only_allowlisted_get_routes(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        result = client.task_evidence_bundle("77", activity_since=19, activity_limit=23)

        self.assertEqual(result["task_id"], "77")
        self.assertEqual(result["outcome"]["status"], "done")
        self.assertEqual(result["scope"]["scope"][0]["value"], "192.168.56.101")
        self.assertEqual(result["intents"][0]["id"], "300")
        self.assertEqual(result["graph"]["nodes"][0]["id"], "301")
        self.assertEqual(result["activity"]["since"], 19)
        self.assertEqual(result["activity"]["cursor"], 20)
        self.assertEqual(result["activity"]["limit"], 23)
        self.assertFalse(result["completeness"]["activity"]["may_have_more"])
        self.assertEqual(result["completeness"]["intents"]["limit"], 500)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["retests"], [])
        self.assertEqual(result["completeness"]["retests"]["finding_ids_checked"], [])
        self.assertEqual(result["lessons"][0]["id"], 17)
        self.assertEqual(result["lesson_mode"], "shadow")
        self.assertEqual(result["completeness"]["lessons"]["limit"], 50)
        self.assertFalse(result["completeness"]["lessons"]["may_be_truncated"])
        self.assertEqual(result["egress"]["entries"][0]["action"], "blocked")
        self.assertTrue(all(call[0] == "GET" for call in _FakeArtexHandler.calls))

    def test_task_evidence_bundle_imports_only_completed_retests_for_owned_stable_finding_ids(
        self,
    ) -> None:
        _FakeArtexHandler.task_findings = [
            {"id": "903", "finding_id": "501", "task_id": "77"},
            {
                "id": "904",
                "finding_id": "777",
                "task_id": "88",
                "inherited": True,
                "source_task_id": 88,
            },
        ]
        _FakeArtexHandler.finding_retests = {
            501: [
                {
                    "id": 812,
                    "finding_id": 501,
                    "status": "completed",
                    "verdict": "reproduced",
                    "summary": "Retest result",
                    "evidence": "Recorded result evidence",
                    "notes": "",
                    "error": "",
                },
                {
                    "id": 813,
                    "finding_id": 501,
                    "status": "running",
                    "verdict": "",
                    "summary": "",
                    "evidence": "",
                    "notes": "",
                    "error": "",
                },
            ]
        }
        client = _operator_client(self.base_url, token="test-session-token")
        result = client.task_evidence_bundle("77")
        self.assertEqual([item["id"] for item in result["retests"]], [812])
        self.assertEqual(result["retests"][0]["task_id"], "77")
        self.assertEqual(result["completeness"]["retests"]["non_terminal_ignored"], 1)
        self.assertEqual(
            result["completeness"]["retests"]["finding_ids_checked"], [501]
        )
        self.assertIn(
            ("GET", "/api/exploration/findings/501/retests", None),
            _FakeArtexHandler.calls,
        )
        self.assertNotIn(
            ("GET", "/api/exploration/findings/777/retests", None),
            _FakeArtexHandler.calls,
        )

    def test_finding_retest_endpoint_is_get_only_and_strictly_validated(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        _FakeArtexHandler.finding_retests = {
            501: [
                {
                    "id": 812,
                    "finding_id": 501,
                    "status": "completed",
                    "verdict": "fixed",
                    "summary": "Verified state",
                    "evidence": "Retest evidence",
                }
            ]
        }
        self.assertEqual(client.finding_retests(501)[0]["id"], 812)
        with self.assertRaisesRegex(ArtexError, "unrecognized ARTEX API path"):
            client._request("POST", "/api/exploration/findings/501/retests", {})
        _FakeArtexHandler.finding_retests[501][0]["finding_id"] = 502
        with self.assertRaisesRegex(
            ArtexError, "violates its ID, state, or size contract"
        ):
            client.finding_retests(501)

    def test_native_lesson_view_rejects_malformed_or_oversized_records(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        invalid_responses = (
            {"mode": "shadow", "count": 1, "block": "", "lessons": [{"id": 0}]},
            {
                "mode": "shadow",
                "count": 1,
                "block": "",
                "lessons": [
                    {**_FakeArtexHandler.lesson_response["lessons"][0], "support": True}
                ],
            },
            {
                "mode": "unknown",
                "count": 1,
                "block": "",
                "lessons": _FakeArtexHandler.lesson_response["lessons"],
            },
            {
                "mode": "shadow",
                "count": 51,
                "block": "",
                "lessons": [_FakeArtexHandler.lesson_response["lessons"][0]] * 51,
            },
        )
        for invalid in invalid_responses:
            with self.subTest(invalid=invalid), self.assertRaises(ArtexError):
                _FakeArtexHandler.lesson_response = invalid
                client.task_view("77", "lessons")

    def test_native_lesson_view_preserves_many_evidence_references(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        lesson = dict(_FakeArtexHandler.lesson_response["lessons"][0])
        lesson["evidence"] = [f"finding:{index}" for index in range(101)]
        lesson["support"] = len(lesson["evidence"])
        _FakeArtexHandler.lesson_response = {
            "mode": "shadow",
            "count": 1,
            "block": "",
            "lessons": [lesson],
        }
        result = client.task_view("77", "lessons")
        self.assertEqual(len(result["lessons"][0]["evidence"]), 101)

    def test_evidence_bundle_marks_exact_lesson_limit_as_potentially_truncated(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        lessons = [
            {
                "id": index,
                "kind": "positive",
                "cue": f"cue {index}",
                "action": f"action {index}",
                "category_id": 0,
                "company_id": 0,
                "status": "candidate",
                "support": 1,
                "evidence": [f"finding:{index}"],
            }
            for index in range(1, 51)
        ]
        _FakeArtexHandler.lesson_response = {
            "mode": "shadow",
            "count": 50,
            "block": "",
            "lessons": lessons,
        }
        result = client.task_evidence_bundle("77")
        completeness = result["completeness"]["lessons"]
        self.assertTrue(completeness["may_be_truncated"])
        self.assertEqual(completeness["lesson_ids"], list(range(1, 51)))

    def test_task_rsi_usage_reads_bounded_authenticated_page(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        task_context = {
            "category_id": 2,
            "company_ids": [5],
            "llm_profile_id": 3,
            "active_llm_profile_id": 3,
            "llm_profile_ids": [3],
            "llm_chain_revision": 1,
            "llm_rotate": False,
            "task_mode": "standard",
            "profile_chain": [
                {
                    "profile_id": 3,
                    "position": 0,
                    "status": "ready",
                    "profile_sha256": "d" * 64,
                    "profile_context_complete": True,
                }
            ],
            "coverage_enabled": True,
            "coverage_profile": "",
            "coverage_risk_classes": [],
            "turbo": False,
            "timeout_seconds": 0,
            "profile_context_complete": True,
            "task_objective_sha256": "e" * 64,
            "task_scope_shape_sha256": "f" * 64,
        }
        model_profile_input = {
            "profile_chain": task_context["profile_chain"],
            "legacy_profile_id": 3,
            "active_profile_id": 3,
            "llm_rotate": False,
            "task_mode": "standard",
            "profile_context_complete": True,
        }
        task_context["model_profile_sha256"] = hashlib.sha256(
            json.dumps(
                model_profile_input,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode()
        ).hexdigest()
        task_context["task_context_sha256"] = hashlib.sha256(
            json.dumps(
                task_context, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode()
        ).hexdigest()
        selection = {
            "id": 11,
            "task_id": 77,
            "event_type": "selected",
            "mode": "inject",
            "task_context": task_context,
            "lesson_snapshot": [
                {
                    "lesson_id": 17,
                    "kind": "positive",
                    "cue": "Evidence review",
                    "action": "Keep evidence attached to its finding.",
                    "category_id": 2,
                    "company_id": 5,
                    "origin_task_id": 0,
                    "scope_kind": "company",
                    "status": "adopted",
                    "adoption_id": 101,
                    "evidence_support": 2,
                    "lesson_sha256": "a" * 64,
                }
            ],
            "created_at": "2026-12-18T01:00:00Z",
        }
        prompt = {
            "id": 12,
            "task_id": 77,
            "event_type": "prompt_included",
            "mode": "inject",
            "consumer_role": "planner",
            "selection_event_id": 11,
            "task_context": selection["task_context"],
            "lesson_snapshot": selection["lesson_snapshot"],
            "prompt_block_sha256": "b" * 64,
            "prompt_block_chars": 640,
            "created_at": "2026-12-18T01:00:01Z",
        }
        _FakeArtexHandler.lesson_usage_response = {
            "task_id": 77,
            "since": 0,
            "cursor": 12,
            "limit": 250,
            "has_more": False,
            "items": [selection, prompt],
            "current_states": [
                {
                    "adoption_id": 101,
                    "lesson_id": 17,
                    "adoption_status": "active",
                    "adopted_at": "2026-12-18T00:00:00Z",
                    "lesson_status": "adopted",
                    "current_lesson_sha256": "a" * 64,
                    "kind": "positive",
                    "scope_kind": "company",
                    "category_id": 2,
                    "company_id": 5,
                    "origin_task_id": 0,
                }
            ],
            "current_states_truncated": False,
            "current_states_captured_at": "2026-12-18T01:00:02Z",
        }
        result = client.task_rsi_usage("77", after_id=0, limit=250)
        self.assertEqual(result["cursor"], 12)
        self.assertEqual(
            [item["event_type"] for item in result["items"]],
            ["selected", "prompt_included"],
        )
        self.assertEqual(result["current_states"][0]["adoption_status"], "active")
        self.assertEqual(
            _FakeArtexHandler.calls[-1][1],
            "/api/tasks/77/rsi-usage?after_id=0&limit=250",
        )
        tampered = json.loads(json.dumps(_FakeArtexHandler.lesson_usage_response))
        tampered["items"][0]["task_context"]["llm_rotate"] = True
        _FakeArtexHandler.lesson_usage_response = tampered
        with self.assertRaises(ArtexError):
            client.task_rsi_usage("77", after_id=0, limit=250)

    def test_task_rsi_usage_rejects_invalid_pagination_and_event_shapes(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        for after_id, limit in ((True, 250), (-1, 250), (0, 0), (0, 1001)):
            with (
                self.subTest(after_id=after_id, limit=limit),
                self.assertRaises(ValueError),
            ):
                client.task_rsi_usage("77", after_id=after_id, limit=limit)

        base = dict(_FakeArtexHandler.lesson_usage_response)
        invalid = []
        invalid.append({**base, "cursor": 1})
        invalid.append(
            {
                **base,
                "items": [
                    {
                        "id": 1,
                        "task_id": 77,
                        "event_type": "selected",
                        "mode": "inject",
                        "lesson_snapshot": [{"lesson_id": 0}],
                        "created_at": "2026-12-18T01:00:00Z",
                    }
                ],
                "cursor": 1,
            }
        )
        invalid.append(
            {
                **base,
                "current_states_truncated": True,
                "current_states": [
                    {
                        "adoption_id": 1,
                        "lesson_id": 17,
                        "adoption_status": "revoked",
                        "lesson_status": "retired",
                        "current_lesson_sha256": "not-a-hash",
                        "scope_kind": "native",
                    }
                ],
            }
        )
        for payload in invalid:
            with self.subTest(payload=payload):
                _FakeArtexHandler.lesson_usage_response = payload
                with self.assertRaises(ArtexError):
                    client.task_rsi_usage("77")

        for path in (
            "/api/tasks/77/rsi-usage?after_id=-1",
            "/api/tasks/77/rsi-usage?after_id=1&after_id=2",
            "/api/tasks/77/rsi-usage?after_id=1&unknown=2",
            "/api/tasks/77/rsi-usage?limit=1001",
        ):
            with self.subTest(path=path), self.assertRaises(ArtexError):
                client._request("GET", path)

    def test_adapter_does_not_expose_artEx_lesson_write_endpoint(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        with self.assertRaisesRegex(ArtexError, "unrecognized ARTEX API path"):
            client._request("POST", "/api/tasks/77/lessons/extract")
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_reviewed_feedback_write_is_authenticated_allowlisted_and_task_bound(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        payload = {
            "source_origin": "MYTHIC-local",
            "source_analysis_id": "analysis-0123456789abcdef0123456789abcdef",
            "idempotency_key": str(uuid.uuid4()),
            "category": "evidence_quality",
            "cue": "Finding evidence review",
            "recommendation": "Compare the finding disposition with its recorded evidence.",
            "rationale": "A task outcome is more reliable when its evidence and disposition agree.",
            "evidence_refs": [{"kind": "finding", "id": 501}],
        }
        created = client.create_feedback_proposal("77", payload)
        self.assertTrue(created["created"])
        self.assertEqual(created["proposal"]["id"], 901)
        call = _FakeArtexHandler.calls[-1]
        self.assertEqual(call[0], "POST")
        self.assertEqual(call[1], "/api/tasks/77/rsi-feedback")
        self.assertEqual(call[2], payload)

        listed = client.task_feedback("77")
        self.assertEqual(listed["task_id"], 77)
        reviewed = client.review_feedback_proposal(
            "77", 901, "approve", "Operator reviewed the referenced finding."
        )
        self.assertEqual(reviewed["proposal"]["status"], "approved")
        self.assertEqual(
            _FakeArtexHandler.calls[-1][1], "/api/tasks/77/rsi-feedback/901/review"
        )

    def test_controlled_lesson_adoption_routes_are_typed_and_task_bound(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        payload = {
            "kind": "positive",
            "cue": "Finding evidence review",
            "action": "Keep the finding tied to its reviewed source evidence.",
            "scope": "task",
            "note": "Explicitly adopted after review.",
        }
        feedback = client.adopt_feedback_proposal("77", 901, payload)
        self.assertTrue(feedback["created"])
        self.assertEqual(feedback["adoption"]["status"], "active")
        self.assertEqual(
            _FakeArtexHandler.calls[-1],
            ("POST", "/api/tasks/77/rsi-feedback/901/adopt", payload),
        )

        native = client.adopt_lesson_candidate(
            17, "Reviewed native candidate evidence."
        )
        self.assertEqual(native["adoption"]["scope_kind"], "native")
        self.assertEqual(
            _FakeArtexHandler.calls[-1][1],
            "/api/lessons/17/adopt",
        )

        revoked = client.revoke_lesson_adoption(17, "No longer applicable.")
        self.assertEqual(revoked["revoked_adoptions"], 1)
        self.assertEqual(
            _FakeArtexHandler.calls[-1][1],
            "/api/lessons/17/revoke",
        )
        self.assertTrue(all(call[0] == "POST" for call in _FakeArtexHandler.calls))

    def test_controlled_lesson_adoption_rejects_bad_scope_and_unbounded_paths(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        valid = {
            "kind": "positive",
            "cue": "Finding evidence review",
            "action": "Keep the finding tied to its reviewed source evidence.",
            "scope": "task",
            "note": "",
        }
        for changes in (
            {"scope": "global"},
            {"scope": []},
            {"kind": "instruction"},
            {"kind": []},
            {"action": "Use https://example.invalid"},
            {"cue": ""},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                client.adopt_feedback_proposal("77", 901, {**valid, **changes})
        with self.assertRaises(ArtexError):
            client._request("POST", "/api/lessons/17/delete", {})
        with self.assertRaises(ArtexError):
            client._request("GET", "/api/lessons/17/adopt")
        with self.assertRaises(ValueError):
            client.adopt_feedback_proposal("77/other", 901, valid)
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_native_lesson_adoption_rejects_boolean_lesson_id_receipt(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        _FakeArtexHandler.native_request_lesson_id = 1
        _FakeArtexHandler.native_lesson_id = True
        with self.assertRaises(ArtexError):
            client.adopt_lesson_candidate(1, "Reviewed native candidate evidence.")

    def test_feedback_adoption_rejects_malformed_proposal_id_receipt(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        payload = {
            "kind": "positive",
            "cue": "Evidence review",
            "action": "Keep the result tied to its source evidence.",
            "scope": "task",
            "note": "",
        }
        response = {
            "created": True,
            "adoption": {
                "id": 1,
                "lesson_id": 17,
                "proposal_id": [],
                "status": "active",
                "scope_kind": "task",
            },
        }
        with (
            patch.object(client, "_request", return_value=response),
            self.assertRaises(ArtexError),
        ):
            client.adopt_feedback_proposal("77", 901, payload)

    def test_feedback_adapter_rejects_bad_payload_and_unapproved_write_paths(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        with self.assertRaises(ValueError):
            client.create_feedback_proposal("77", {"arbitrary": "payload"})
        with self.assertRaises(ValueError):
            client.review_feedback_proposal("77", 901, "delete")
        with self.assertRaises(ArtexError):
            client._request("POST", "/api/tasks/77/rsi-feedback/901/activate", {})
        with self.assertRaises(ArtexError):
            client._request("DELETE", "/api/tasks/77/rsi-feedback")
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_feedback_review_adapter_rejects_receipt_for_another_task(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        # The route's response is task-stamped by ARTEX. A malformed cross-task
        # receipt must never be accepted as a successful local reconciliation.
        _FakeArtexHandler.feedback_proposal_id = 902
        with self.assertRaises(ArtexError):
            client.review_feedback_proposal("78", 902, "approve")

    def test_company_list_requires_authentication_and_uses_fixed_route(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        result = client.companies()
        self.assertEqual(result, [])
        self.assertEqual(_FakeArtexHandler.calls, [("GET", "/api/companies", None)])

    def test_task_control_supports_pause_resume_and_planner_recovery(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        for action in ("pause", "resume", "resume_planning"):
            with self.subTest(action=action):
                self.assertEqual(client.control_task("77", action)["id"], "77")
        self.assertEqual(
            [call[1:] for call in _FakeArtexHandler.calls],
            [
                ("/api/tasks/77/control", {"action": "pause"}),
                ("/api/tasks/77/control", {"action": "resume"}),
                ("/api/tasks/77/control", {"action": "resume_planning"}),
            ],
        )

    def test_task_control_rejects_unknown_actions_and_bad_ids_before_network(
        self,
    ) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        for task_id, action in (
            ("77/other", "pause"),
            ("0", "pause"),
            ("77", "delete"),
        ):
            with (
                self.subTest(task_id=task_id, action=action),
                self.assertRaises(ValueError),
            ):
                client.control_task(task_id, action)
        self.assertEqual(_FakeArtexHandler.calls, [])

    def test_exploration_query_is_bound_to_one_task_and_bounded(self) -> None:
        client = _operator_client(self.base_url, token="test-session-token")
        for path in (
            "/api/exploration/intents?task=77&limit=501",
            "/api/exploration/graph?task=77&limit=10",
            "/api/exploration/activity?task=77&since=-1",
            "/api/exploration/activity?task=77&since=0&unknown=1",
            "/api/exploration/intents?task=0",
        ):
            with self.subTest(path=path), self.assertRaises(ArtexError):
                client._request("GET", path)
        self.assertEqual(_FakeArtexHandler.calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
