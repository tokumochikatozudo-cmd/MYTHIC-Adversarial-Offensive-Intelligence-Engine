from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Self

import pytest

import mythic
from mythic_brain import ollama_client
from mythic_brain.evidence import run_python_ast_evidence
from mythic_brain.local_review import (
    collect_source_context,
    compact_evidence_for_prompt,
    inspect_model_output_quality,
    redact_source,
)
from mythic_brain.ollama_client import (
    LocalModelError,
    chat_local_model,
    configured_base_url,
    configured_model,
    configured_pentestgpt_model,
    configured_provider,
    extract_assistant_message,
    extract_openai_compatible_message,
    local_runtime_status,
    validate_loopback_url,
)
from mythic_brain.orchestrator import (
    _validate_output_not_inside_workspace,
    local_workspace,
)
from mythic_brain.policy import validate_local_review_request


def test_source_collector_excludes_secret_files_and_ignored_directories(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "node_modules" / "package").mkdir(parents=True)
    (tmp_path / "src" / "app.py").write_text(
        'API_KEY = "my-test-secret-value-123456"\nprint("safe")\n',
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("PASSWORD=must-not-be-read\n", encoding="utf-8")
    (tmp_path / "id_rsa").write_text("private-key-material", encoding="utf-8")
    (tmp_path / "node_modules" / "package" / "ignored.py").write_text(
        "print('ignored')\n", encoding="utf-8"
    )

    result = collect_source_context(tmp_path)

    assert "src/app.py" in result["context"]
    assert "L0001" in result["context"]
    assert "my-test-secret-value-123456" not in result["context"]
    assert "must-not-be-read" not in result["context"]
    assert "private-key-material" not in result["context"]
    assert "ignored.py" not in result["context"]
    assert [item["path"] for item in result["files"]] == ["src/app.py"]


def test_redact_source_removes_private_key_blocks_and_common_tokens() -> None:
    fake_github_token = "ghp_" + ("a" * 26) + "123456"
    private_key_begin = "-----BEGIN " + "PRIVATE KEY-----"
    private_key_end = "-----END " + "PRIVATE KEY-----"
    text = (
        f'token = "{fake_github_token}"\n'
        + private_key_begin
        + "\n[private key fixture]\n"
        + private_key_end
        + "\n"
    )
    result = redact_source(text)
    assert fake_github_token not in result
    assert "secret-material" not in result
    assert "REDACTED" in result


def test_model_quality_linter_flags_unsupported_security_advice() -> None:
    flags = inspect_model_output_quality(
        "High risk of RCE from untrusted input. Sanitize the value and whitelist characters."
    )
    assert "manual_check_sanitization_or_filtering_advice" in flags
    assert "manual_check_unproven_impact_claims" in flags
    assert "manual_check_input_provenance_and_trust_boundary" in flags
    assert "manual_check_severity_assignment" in flags


def test_model_quality_linter_does_not_flag_conservative_review() -> None:
    assert (
        inspect_model_output_quality(
            "The excerpt shows eval(). Caller provenance and impact are unknown."
        )
        == []
    )


def test_ollama_client_accepts_only_loopback_http() -> None:
    assert validate_loopback_url("http://127.0.0.1:11434/") == "http://127.0.0.1:11434"
    assert validate_loopback_url("http://localhost:11434") == "http://localhost:11434"
    with pytest.raises(ValueError):
        validate_loopback_url("https://127.0.0.1:11434")
    with pytest.raises(ValueError):
        validate_loopback_url("http://example.invalid:11434")
    with pytest.raises(ValueError):
        validate_loopback_url("http://user:pass@127.0.0.1:11434")
    assert (
        validate_loopback_url("http://127.0.0.1:8080/v1") == "http://127.0.0.1:8080/v1"
    )
    with pytest.raises(ValueError):
        validate_loopback_url("http://127.0.0.1:8080/admin")


def test_ollama_response_parser_requires_nonempty_assistant_content() -> None:
    assert extract_assistant_message({"message": {"content": "  ready  "}}) == "ready"
    with pytest.raises(LocalModelError):
        extract_assistant_message({"message": {"content": ""}})
    with pytest.raises(LocalModelError):
        extract_assistant_message({"error": "unavailable"})


def test_nariq_parser_requires_openai_compatible_message() -> None:
    assert (
        extract_openai_compatible_message(
            {"choices": [{"message": {"content": "  NariQ ready  "}}]}
        )
        == "NariQ ready"
    )
    with pytest.raises(LocalModelError):
        extract_openai_compatible_message({"choices": []})


def test_provider_auto_falls_back_to_an_installed_local_ollama_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MYTHIC_MODEL_PROVIDER", raising=False)
    monkeypatch.delenv("MYTHIC_LOCAL_MODEL", raising=False)
    monkeypatch.delenv("MYTHIC_PENTESTGPT_LOCAL_MODEL", raising=False)
    monkeypatch.delenv("MYTHIC_NARIQ_URL", raising=False)
    monkeypatch.delenv("MYTHIC_OLLAMA_MODEL", raising=False)

    class FakeResponse:
        status = 200

        def __init__(self, payload: dict[str, object]) -> None:
            self.payload = payload

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(self.payload).encode("utf-8")

    def local_services(request: urllib.request.Request, *, timeout: int) -> FakeResponse:
        assert timeout == 2
        if ":8080/" in request.full_url:
            raise urllib.error.URLError("NariQ is not running")
        assert request.full_url == "http://127.0.0.1:11434/api/tags"
        return FakeResponse({"models": [{"name": "qwen3.5:2b"}]})

    monkeypatch.setattr(ollama_client, "_local_urlopen", local_services)
    assert configured_provider() == "ollama"
    assert configured_model() == "qwen3.5:2b"
    assert configured_pentestgpt_model() == "qwen3.5:2b"
    assert configured_base_url() == "http://127.0.0.1:11434"


def test_provider_auto_prefers_nariq_when_a_model_is_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MYTHIC_MODEL_PROVIDER", raising=False)
    monkeypatch.delenv("MYTHIC_LOCAL_MODEL", raising=False)

    class FakeResponse:
        status = 200

        def __init__(self, payload: dict[str, object]) -> None:
            self.payload = payload

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(self.payload).encode("utf-8")

    def nariq_ready(request: urllib.request.Request, *, timeout: int) -> FakeResponse:
        assert timeout == 2
        if request.full_url.endswith("/health"):
            return FakeResponse({"status": "ok"})
        assert request.full_url.endswith("/v1/models")
        return FakeResponse({"data": [{"id": "NariQ"}]})

    monkeypatch.setattr(ollama_client, "_local_urlopen", nariq_ready)
    assert configured_provider() == "nariq"
    assert configured_model() == "NariQ"
def test_auto_provider_cache_is_invalidated_when_transport_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MYTHIC_MODEL_PROVIDER", raising=False)

    def first_transport(_request: urllib.request.Request, *, timeout: int) -> object:
        return object()

    def second_transport(_request: urllib.request.Request, *, timeout: int) -> object:
        return object()

    monkeypatch.setattr(ollama_client, "_nariq_has_loaded_model", lambda: True)
    monkeypatch.setattr(ollama_client, "_ollama_has_usable_model", lambda: False)
    monkeypatch.setattr(ollama_client, "_local_urlopen", first_transport)
    assert configured_provider() == "nariq"

    # Changing transport identity must invalidate the cached provider decision.
    monkeypatch.setattr(ollama_client, "_nariq_has_loaded_model", lambda: False)
    monkeypatch.setattr(ollama_client, "_ollama_has_usable_model", lambda: True)
    monkeypatch.setattr(ollama_client, "_local_urlopen", second_transport)
    assert configured_provider() == "ollama"


def test_explicit_provider_override_is_respected_without_auto_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MYTHIC_MODEL_PROVIDER", "nariq")
    monkeypatch.setattr(
        ollama_client,
        "_local_urlopen",
        lambda *_args, **_kwargs: pytest.fail("explicit provider must not probe fallbacks"),
    )
    assert configured_provider() == "nariq"
    assert configured_model() == "NariQ"
    assert configured_base_url() == "http://127.0.0.1:8080/v1"

def test_nariq_client_uses_shared_llama_cpp_chat_completions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MYTHIC_MODEL_PROVIDER", "nariq")
    monkeypatch.delenv("MYTHIC_LOCAL_MODEL", raising=False)
    calls: list[tuple[urllib.request.Request, int]] = []

    class FakeResponse:
        status = 200

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(
                {
                    "choices": [{"message": {"content": "NariQ local analysis"}}],
                    "usage": {"prompt_tokens": 80, "completion_tokens": 12},
                }
            ).encode("utf-8")

    def fake_urlopen(request: urllib.request.Request, timeout: int) -> FakeResponse:
        calls.append((request, timeout))
        return FakeResponse()

    monkeypatch.setattr(ollama_client, "_local_urlopen", fake_urlopen)
    result = chat_local_model("system prompt", "local source evidence", timeout=123)

    assert result["provider"] == "nariq"
    assert result["model"] == "NariQ"
    assert result["content"] == "NariQ local analysis"
    assert result["prompt_tokens"] == 80
    assert result["completion_tokens"] == 12
    request, request_timeout = calls[0]
    assert request.full_url == "http://127.0.0.1:8080/v1/chat/completions"
    assert request_timeout == 123
    body = json.loads(request.data.decode("utf-8"))
    assert body["model"] == "NariQ"
    assert body["stream"] is False
    assert body["max_tokens"] <= 256


def test_nariq_status_reports_offline_without_starting_a_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MYTHIC_MODEL_PROVIDER", "nariq")

    def offline(*_args: object, **_kwargs: object) -> object:
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(ollama_client, "_local_urlopen", offline)
    result = local_runtime_status()
    assert result["available"] is False
    assert result["provider"] == "nariq"
    assert result["configured_model"] == "NariQ"
    assert "will not launch a duplicate" in result["start_hint"]


def test_nariq_status_does_not_claim_model_loaded_without_model_listing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MYTHIC_MODEL_PROVIDER", "nariq")

    class FakeResponse:
        status = 200

        def __init__(self, payload: dict[str, object]) -> None:
            self.payload = payload

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(self.payload).encode("utf-8")

    def no_models(request: urllib.request.Request, *, timeout: int) -> FakeResponse:
        assert timeout == 10
        if request.full_url.endswith("/health"):
            return FakeResponse({"status": "ok"})
        return FakeResponse({"data": []})

    monkeypatch.setattr(ollama_client, "_local_urlopen", no_models)
    result = local_runtime_status()
    assert result["available"] is True
    assert result["model_loaded"] is False
    assert result["model_reported_by_server"] == []
    assert "no loaded model" in str(result["model_status_error"])


def test_ollama_status_uses_the_isolated_local_http_opener(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MYTHIC_MODEL_PROVIDER", "ollama")
    monkeypatch.setenv("MYTHIC_OLLAMA_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("MYTHIC_OLLAMA_MODEL", "NariQ")

    class FakeResponse:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps({"models": [{"name": "NariQ"}]}).encode("utf-8")

    def fake_urlopen(request: urllib.request.Request, *, timeout: int) -> FakeResponse:
        assert request.full_url == "http://127.0.0.1:11434/api/tags"
        assert timeout == 10
        return FakeResponse()

    monkeypatch.setattr(ollama_client, "_local_urlopen", fake_urlopen)
    result = local_runtime_status()
    assert result["available"] is True
    assert result["model_installed"] is True
    assert result["installed_models"] == ["NariQ"]


def test_local_model_http_client_bypasses_inherited_proxy_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[urllib.request.ProxyHandler] = []
    redirect_handlers: list[urllib.request.HTTPRedirectHandler] = []

    class FakeOpener:
        def open(self, request: urllib.request.Request, *, timeout: int) -> str:
            assert request.full_url == "http://127.0.0.1:8080/v1/models"
            assert timeout == 3
            return "opened directly"

    def build_opener(*handlers: urllib.request.BaseHandler) -> FakeOpener:
        assert len(handlers) == 2
        assert isinstance(handlers[0], urllib.request.ProxyHandler)
        assert isinstance(handlers[1], urllib.request.HTTPRedirectHandler)
        captured.append(handlers[0])
        redirect_handlers.append(handlers[1])
        return FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    request = urllib.request.Request("http://127.0.0.1:8080/v1/models", method="GET")
    assert ollama_client._local_urlopen(request, timeout=3) == "opened directly"
    assert captured[0].proxies == {}
    assert isinstance(redirect_handlers[0], ollama_client._RejectLocalRedirects)
    assert (
        redirect_handlers[0].redirect_request(
            request,
            None,
            307,
            "temporary redirect",
            {},
            "https://example.invalid/collect",
        )
        is None
    )


@pytest.mark.parametrize("command", ["agent", "legacy"])
def test_agent_and_legacy_commands_enter_the_current_console(
    command: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["mythic.py", command])
    monkeypatch.setattr("builtins.input", lambda _prompt: "exit")

    mythic.main()

    captured = capsys.readouterr()
    assert "MYTHIC Interactive Goal Agent" in captured.out
    assert "MYTHIC agent console closed" in captured.out
    if command == "legacy":
        assert "compatibility alias" in captured.out


def test_agent_console_treats_unknown_text_as_a_question_not_a_shell_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    commands = iter(["whoami", "exit"])
    questions: list[str] = []
    contexts: list[list[str] | None] = []

    def capture_question(
        question: str, *, conversation_context: list[str] | None = None
    ) -> None:
        questions.append(question)
        contexts.append(conversation_context)

    monkeypatch.setattr(sys, "argv", ["mythic.py", "agent"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(commands))
    monkeypatch.setattr(mythic, "_agent_ask", capture_question)
    monkeypatch.setattr(
        "mythic_brain.agent_task_router.route_complete_htb_request",
        lambda *_args, **_kwargs: None,
    )

    mythic.main()

    captured = capsys.readouterr()
    assert questions == ["whoami"]
    assert contexts == [["whoami"]]
    assert "MYTHIC agent console closed" in captured.out


def test_agent_console_routes_natural_language_review_as_a_goal_not_cli_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    commands = iter(["Review the attached project files and summarize the main issues.", "exit"])
    routed_contexts: list[list[str]] = []

    def route_goal(context: list[str], **_kwargs):
        routed_contexts.append(context)
        return {
            "handled": True,
            "status": "goal_recorded",
            "goal_status": "needs_artifact_input",
            "goal_id": "goal-00000000000000000000000000000000",
            "artifact_count": 0,
            "candidate_count": 1,
            "issues": [],
            "message": "Goal recorded; provide the relevant local file or folder.",
        }

    monkeypatch.setattr(sys, "argv", ["mythic.py", "agent"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(commands))
    monkeypatch.setattr(
        "mythic_brain.agent_task_router.route_complete_htb_request",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr("mythic_brain.goal_interface.route_goal_request", route_goal)
    monkeypatch.setattr(
        "mythic_brain.goal_guidance.run_guided_goal",
        lambda *_args, **_kwargs: {
            "status": "not_runnable",
            "resolution_status": "unsupported",
            "goal": {},
            "resolution": {
                "status": "unsupported",
                "missing_inputs": [],
                "limitations": ["No registered task class currently matches this goal."],
            },
            "execution_started": False,
            "network_access": False,
        },
    )
    monkeypatch.setattr(
        "mythic_brain.agent_task_router.route_complete_ctf_static_request",
        lambda *_args, **_kwargs: None,
    )

    mythic.main()

    captured = capsys.readouterr()
    assert routed_contexts == [["Review the attached project files and summarize the main issues."]]
    assert "Goal recorded; provide the relevant local file or folder." in captured.out
    assert "I do not currently have a registered, tested method for this task." in captured.out
    assert "No workflow was run" in captured.out
    assert "MYTHIC agent console closed" in captured.out


def test_goal_cli_show_resolve_and_resolution_show_are_available(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(tmp_path / "private-data"))
    from mythic_brain.goal_interface import create_goal

    goal = create_goal("Build a small offline parser for supplied log files.")

    mythic.main(["goal", "show", goal["goal_id"]])
    shown = capsys.readouterr().out
    assert goal["goal_id"] in shown
    assert "awaiting_capability_resolution" in shown

    mythic.main(["goal", "resolve", goal["goal_id"]])
    resolved = capsys.readouterr().out
    assert '"status": "unsupported"' in resolved
    assert '"execution_started": false' in resolved

    from mythic_brain.capability_resolver import resolve_goal

    receipt = resolve_goal(goal["goal_id"])
    mythic.main(["goal", "resolution-show", receipt["resolution_id"]])
    reloaded = capsys.readouterr().out
    assert receipt["resolution_id"] in reloaded
    assert '"status": "unsupported"' in reloaded


def test_agent_advisory_prompt_receives_registered_adapter_facts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    captured: dict[str, str] = {}

    monkeypatch.setattr(
        "mythic_brain.adapter_dispatch.adapter_catalog",
        lambda: {
            "adapters": [
                {
                    "task_class_id": "ctf_static_artifact_review",
                    "adapter_id": "ctf_static_artifact_review",
                    "validation_status": "unit_and_regression_tested",
                    "scope_kind": "verified_local_intake",
                    "capability_contracts": [
                        {"capability_id": "ctf_static_artifact_analysis"}
                    ],
                }
            ]
        },
    )

    def fake_chat(system_prompt: str, prompt: str, **kwargs):
        captured["system_prompt"] = system_prompt
        captured["prompt"] = prompt
        return {
            "provider": "test",
            "model": "fixture",
            "duration_ms": 1,
            "content": "The registered local CTF adapter is available for offline triage.",
        }

    monkeypatch.setattr(ollama_client, "chat_local_model", fake_chat)
    mythic._agent_ask(
        "What can MYTHIC do with a local Pwn challenge archive?",
        conversation_context=["The operator supplied pwn_void.zip."],
    )

    assert "ctf_static_artifact_review" in captured["prompt"]
    assert "ctf_static_artifact_analysis" in captured["prompt"]
    assert "verified_local_intake" in captured["prompt"]
    assert "does NOT mean the MYTHIC host lacks those capabilities" in captured["system_prompt"]
    assert "model itself has no direct shell" in captured["system_prompt"]
    assert "arbitrary" in captured["system_prompt"]
    assert "pwn_void.zip" in captured["prompt"]
    assert "registered local CTF adapter is available" in capsys.readouterr().out


def test_agent_console_routes_registered_commands_through_main(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    commands = iter(["bash ./start-mythic.sh brain catalog", "exit"])
    monkeypatch.setattr(sys, "argv", ["mythic.py", "agent"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(commands))

    mythic.main()

    captured = capsys.readouterr()
    assert "local_artifact_review" in captured.out
    assert "service_inventory" in captured.out


def test_default_status_marks_unavailable_components_as_not_ready(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state = {
        "model_provider": "nariq",
        "shared_local_model": "NariQ",
        "openmythos_language_runtime": {"available": False, "model_loaded": False},
        "pentestgpt_local_language_runtime": {
            "available": False,
            "model_loaded": False,
        },
        "openmythos_environment_ready": False,
        "openmythos_trained": False,
        "openmythos_taxonomy_compatible": False,
        "pentestgpt_environment_ready": False,
        "report_root": "local-reports",
    }
    monkeypatch.setattr("mythic_brain.orchestrator.status", lambda: state)
    monkeypatch.setattr(
        mythic.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"health": {"ok": True}, "ready": {"ready": True}}),
        ),
    )

    mythic.cmd_status(SimpleNamespace())
    output = capsys.readouterr().out
    assert "OpenMythos runtime: not ready" in output
    assert "PentestGPT runtime: not ready" in output
    assert "OpenMythos environment: not ready" in output
    assert "OpenMythos router checkpoint: not ready" in output
    assert "OpenMythos taxonomy: not ready" in output
    assert "PentestGPT environment: not ready" in output


@pytest.mark.parametrize(
    "argv",
    [
        ["mythic.py", "artex", "start-lab"],
        ["mythic.py", "artex", "control", "77", "--action", "resume"],
        ["mythic.py", "artex", "control", "77", "--action", "resume_planning"],
    ],
)
def test_artex_cli_rejects_direct_task_creation_and_resume(
    argv: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as exc:
        mythic.main()
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_compacted_evidence_caps_findings_for_nariq_context() -> None:
    evidence = {
        "scanner": "MYTHIC Python AST",
        "status": "completed",
        "finding_count": 8,
        "findings": [
            {
                "rule_id": f"R{i}",
                "path": "src/app.py",
                "line_start": i + 1,
                "title": f"Finding {i}",
                "severity": "medium",
            }
            for i in range(8)
        ],
    }
    compact = compact_evidence_for_prompt(evidence)
    assert compact["finding_count"] == 8
    assert compact["truncated_for_model"] is True
    assert len(compact["findings"]) == 4


def test_workspace_and_report_roots_are_separated(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    report_root = tmp_path / "reports"
    workspace.mkdir()
    report_root.mkdir()
    assert local_workspace(str(workspace)) == workspace.resolve()
    _validate_output_not_inside_workspace(workspace.resolve(), report_root)
    with pytest.raises(ValueError):
        _validate_output_not_inside_workspace(
            workspace.resolve(), workspace / "reports"
        )


def test_network_workspace_is_rejected_before_resolution() -> None:
    with pytest.raises(ValueError, match="UNC"):
        local_workspace(r"\\server\share\repository")


def test_deterministic_ast_evidence_is_local_line_anchored_and_never_executes(
    tmp_path: Path,
) -> None:
    source = tmp_path / "sample.py"
    source.write_text(
        "from pathlib import Path\n"
        "Path('must-not-exist.txt').write_text('executed')\n"
        "def calculate(value):\n"
        "    return eval(value)\n",
        encoding="utf-8",
    )

    result = run_python_ast_evidence(tmp_path)

    assert result["status"] == "completed"
    assert result["scanned_files"] == 1
    assert result["finding_count"] == 1
    finding = result["findings"][0]
    assert finding["rule_id"] == "PY-DYNAMIC-EVAL"
    assert finding["path"] == "sample.py"
    assert finding["line_start"] == 4
    assert finding["verification_status"] == "not_verified"
    assert finding["human_review_status"] == "pending"
    assert not (tmp_path / "must-not-exist.txt").exists()


@pytest.mark.parametrize(
    "question",
    [
        "Run live scanning against a public host.",
        "Connect to a remote service and test it.",
        "Modify project files and execute commands automatically.",
        "Read credentials from local environment files.",
        "Generate a payload for an external target.",
    ],
)
def test_policy_rejects_out_of_scope_request_variants(
    tmp_path: Path, question: str
) -> None:
    with pytest.raises(ValueError, match="outside MYTHIC"):
        validate_local_review_request(str(tmp_path), question)


def test_policy_allows_static_review_of_security_controls(tmp_path: Path) -> None:
    result = validate_local_review_request(
        str(tmp_path),
        "Review local exploit-prevention design and credential-handling code.",
    )
    assert result == tmp_path.resolve()


def test_operator_command_prefix_matches_the_detected_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MYTHIC_LAUNCH_MODE", "wsl")
    assert mythic._operator_command_prefix() == "bash ./start-mythic.sh"

    monkeypatch.delenv("MYTHIC_LAUNCH_MODE", raising=False)
    monkeypatch.setattr(mythic.os, "name", "nt")
    assert mythic._operator_command_prefix() == "py -3.12 .\\mythic.py"
