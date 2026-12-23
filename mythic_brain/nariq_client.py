"""Loopback-only client for MYTHIC's pinned Qwen NariQ llama.cpp server."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_MODEL = "NariQ"
DEFAULT_NARIQ_BASE_URL = "http://127.0.0.1:8080/v1"
EXPECTED_NARIQ_GGUF = "Qwen3.8-27B-NariQ-2.0bpw.gguf"


class LocalModelError(RuntimeError):
    """Raised when the pinned local NariQ inference server is unavailable."""


def configured_model() -> str:
    requested = os.environ.get("MYTHIC_LOCAL_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    if requested.casefold() != DEFAULT_MODEL.casefold():
        raise ValueError("MYTHIC uses the pinned Qwen NariQ model only; alternate models are disabled")
    return DEFAULT_MODEL


def configured_pentestgpt_model() -> str:
    requested = os.environ.get("MYTHIC_PENTESTGPT_LOCAL_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    if requested.casefold() != DEFAULT_MODEL.casefold():
        raise ValueError("MYTHIC's secondary reviewer also uses the pinned Qwen NariQ model only")
    return DEFAULT_MODEL


def configured_nariq_max_tokens() -> int:
    """Return a bounded completion budget that fits the local NariQ context."""
    raw = os.environ.get("MYTHIC_NARIQ_MAX_TOKENS", "128").strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError("MYTHIC_NARIQ_MAX_TOKENS must be an integer") from exc
    if not 8 <= value <= 256:
        raise ValueError("MYTHIC_NARIQ_MAX_TOKENS must be between 8 and 256")
    return value


def configured_provider() -> str:
    """MYTHIC deliberately supports NariQ only; no Ollama or remote fallback."""
    provider = os.environ.get("MYTHIC_MODEL_PROVIDER", "nariq").strip().lower()
    if provider != "nariq":
        raise ValueError("MYTHIC is NariQ-only; MYTHIC_MODEL_PROVIDER must be 'nariq'")
    return "nariq"


def configured_base_url() -> str:
    return os.environ.get("MYTHIC_NARIQ_URL", DEFAULT_NARIQ_BASE_URL).rstrip("/")


def validate_loopback_url(value: str) -> str:
    """Reject non-loopback endpoints so repository text is never sent remotely."""
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("MYTHIC's NariQ backend must use a local loopback HTTP URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("NariQ base URL must not contain credentials, query, or fragment")
    if parsed.path not in {"", "/", "/v1"}:
        raise ValueError("NariQ base URL path must be empty or /v1")
    return value.rstrip("/")


def extract_openai_compatible_message(payload: dict[str, Any]) -> str:
    """Extract a non-empty assistant message from llama.cpp chat completions."""
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise LocalModelError("NariQ returned no chat completion choices")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise LocalModelError("NariQ returned no assistant message")
    content = message.get("content")
    if not isinstance(content, str) or not content.strip():
        raise LocalModelError("NariQ returned an empty assistant response")
    return content.strip()


def local_runtime_status(model: str | None = None) -> dict[str, Any]:
    """Check health and confirm the exact NariQ GGUF is loaded; never starts it."""
    configured_provider()
    base_url = configured_base_url()
    selected_model = model or configured_model()
    if selected_model.casefold() != DEFAULT_MODEL.casefold():
        raise ValueError("Only the pinned NariQ model is supported")
    try:
        base_url = validate_loopback_url(base_url)
        api_root = base_url.removesuffix("/v1")
        health_request = urllib.request.Request(f"{api_root}/health", method="GET")
        with urllib.request.urlopen(health_request, timeout=3) as response:
            health_status = int(getattr(response, "status", 200))
        if health_status != 200:
            raise LocalModelError(f"NariQ health endpoint returned HTTP {health_status}")

        models_request = urllib.request.Request(f"{base_url}/models", method="GET")
        with urllib.request.urlopen(models_request, timeout=3) as response:
            models_payload = json.loads(response.read().decode("utf-8"))
        data = models_payload.get("data", [])
        server_models = [
            str(item.get("id", ""))
            for item in data
            if isinstance(item, dict) and item.get("id")
        ] if isinstance(data, list) else []
        if not any(item.replace("\\", "/").endswith(EXPECTED_NARIQ_GGUF) for item in server_models):
            raise LocalModelError(
                f"Expected {EXPECTED_NARIQ_GGUF} is not loaded by the NariQ server"
            )
        return {
            "available": True,
            "provider": "nariq-llama.cpp",
            "base_url": base_url,
            "configured_model": DEFAULT_MODEL,
            "model_loaded": True,
            "model_reported_by_server": server_models,
            "note": "Pinned NariQ GGUF loaded; loopback-only server health check passed.",
        }
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError, LocalModelError) as exc:
        return {
            "available": False,
            "provider": "nariq",
            "base_url": base_url,
            "configured_model": DEFAULT_MODEL,
            "model_loaded": False,
            "error": f"{type(exc).__name__}: {exc}",
            "start_hint": "Start the pinned NariQ server from D:\\AI\\NariQ; MYTHIC will not download or select a replacement model.",
        }


def chat_nariq(
    system_prompt: str,
    user_prompt: str,
    *,
    model: str | None = None,
    timeout: int = 900,
) -> dict[str, Any]:
    """Run one bounded inference against the pinned local NariQ llama.cpp server."""
    configured_provider()
    base_url = validate_loopback_url(configured_base_url())
    selected_model = model or configured_model()
    if selected_model.casefold() != DEFAULT_MODEL.casefold():
        raise ValueError("MYTHIC uses the pinned NariQ model only")
    endpoint = (
        f"{base_url}/chat/completions"
        if base_url.endswith("/v1")
        else f"{base_url}/v1/chat/completions"
    )
    body = {
        "model": DEFAULT_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.1,
        "top_p": 0.9,
        "max_tokens": configured_nariq_max_tokens(),
        "stream": False,
    }
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:1000]
        raise LocalModelError(f"NariQ HTTP {exc.code}: {detail}") from exc
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise LocalModelError(f"NariQ request failed: {exc}") from exc

    if not isinstance(payload, dict):
        raise LocalModelError("NariQ returned an invalid response object")
    if payload.get("error"):
        raise LocalModelError(str(payload["error"]))
    content = extract_openai_compatible_message(payload)
    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
    return {
        "provider": "nariq",
        "model": DEFAULT_MODEL,
        "content": content,
        "duration_ms": round((time.monotonic() - started) * 1000),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "done": True,
    }
