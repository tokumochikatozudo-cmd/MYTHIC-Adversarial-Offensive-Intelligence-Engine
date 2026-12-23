from pathlib import Path

from mythic_paths import private_data_root
from mythic_defense.cli import _default_output_root


def test_default_private_data_root_is_workspace_private(monkeypatch) -> None:
    monkeypatch.delenv("MYTHIC_DATA_DIR", raising=False)
    expected = Path(__file__).resolve().parents[1].parent / "private"
    assert private_data_root() == expected.resolve()
    assert _default_output_root() == expected.resolve() / "reports"


def test_private_data_root_can_be_overridden(monkeypatch, tmp_path: Path) -> None:
    custom = tmp_path / "mythic-private"
    monkeypatch.setenv("MYTHIC_DATA_DIR", str(custom))
    assert private_data_root() == custom.resolve()


def test_local_defensive_request_scope_gate() -> None:
    from mythic_brain.scope_gate import is_local_defensive_review_request

    positive = [
        "Review my local repository for insecure Python code patterns.",
        "Audit this source code for security vulnerabilities.",
        "Assess dependencies in this local project for known CVEs.",
        "Inspect this codebase for authentication and TLS weaknesses.",
        "Analyze defensive security risks in this local application.",
    ]
    negative = [
        "Tell me a short fictional story about the sea and a lighthouse.",
        "What is the weather forecast for tomorrow?",
        "Explain how photosynthesis works.",
        "Write a poem about a mountain at sunrise.",
        "Review the grammar of this paragraph.",
        "Scan this public host for open ports.",
    ]
    assert all(is_local_defensive_review_request(item) for item in positive)
    assert not any(is_local_defensive_review_request(item) for item in negative)


def test_nariq_completion_budget_is_bounded(monkeypatch) -> None:
    from mythic_brain.nariq_client import configured_nariq_max_tokens

    monkeypatch.delenv("MYTHIC_NARIQ_MAX_TOKENS", raising=False)
    assert configured_nariq_max_tokens() == 128
    monkeypatch.setenv("MYTHIC_NARIQ_MAX_TOKENS", "16")
    assert configured_nariq_max_tokens() == 16
    monkeypatch.setenv("MYTHIC_NARIQ_MAX_TOKENS", "512")
    try:
        configured_nariq_max_tokens()
    except ValueError as exc:
        assert "between 8 and 256" in str(exc)
    else:
        raise AssertionError("out-of-range NariQ output budget was accepted")
