"""Loopback-only clients for the shared NariQ llama.cpp or explicit Ollama backend."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from threading import Lock
from typing import Any

from .execution_telemetry import record_boundary_event

DEFAULT_MODEL = "NariQ"
DEFAULT_OLLAMA_MODEL = "qwen3.5:2b"
DEFAULT_PENTESTGPT_MODEL = "NariQ"
DEFAULT_NARIQ_BASE_URL = "http://127.0.0.1:8080/v1"
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
SUPPORTED_PROVIDERS = {"auto", "nariq", "ollama"}
_AUTO_PROVIDER_CACHE: tuple[tuple[object, ...], str, float] | None = None
_AUTO_PROVIDER_LOCK = Lock()
_AUTO_PROVIDER_TTL_SECONDS = 10.0


class LocalModelError(RuntimeError):
    """Raised when the configured local model runtime cannot complete a request."""


class _RejectLocalRedirects(urllib.request.HTTPRedirectHandler):
    """Do not allow a loopback inference endpoint to redirect prompts elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def _local_urlopen(request: urllib.request.Request, *, timeout: int) -> Any:
    """Open loopback requests directly and reject redirects to other origins."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _RejectLocalRedirects()
    )
    return opener.open(request, timeout=timeout)


def configured_model() -> str:
    override = os.environ.get("MYTHIC_LOCAL_MODEL", "").strip()
    if override:
        return override
    if configured_provider() == "ollama":
        return (
            os.environ.get("MYTHIC_OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip()
            or DEFAULT_OLLAMA_MODEL
        )
    return DEFAULT_MODEL


def configured_pentestgpt_model() -> str:
    return (
        os.environ.get("MYTHIC_PENTESTGPT_LOCAL_MODEL", "").strip()
        or configured_model()
    )

def configured_base_url() -> str:
    provider = configured_provider()
    if provider == "nariq":
        value = os.environ.get("MYTHIC_NARIQ_URL", DEFAULT_NARIQ_BASE_URL)
    else:
        value = os.environ.get("MYTHIC_OLLAMA_URL", DEFAULT_OLLAMA_BASE_URL)
    return value.rstrip("/")


def configured_provider() -> str:
    """Select the available local provider; honor an explicit operator override."""
    provider = os.environ.get("MYTHIC_MODEL_PROVIDER", "auto").strip().lower()
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(
            f"Unsupported MYTHIC_MODEL_PROVIDER {provider!r}; choose auto, nariq or ollama"
        )
    if provider != "auto":
        return provider

    # Cache the short local health/model discovery so status, model and URL
    # resolution share one consistent provider decision. The opener identity
    # is retained in the key so tests and transport overrides stay isolated;
    # retaining the object also prevents a recycled Python id from hitting stale cache.
    global _AUTO_PROVIDER_CACHE
    key = (
        os.environ.get("MYTHIC_NARIQ_URL", DEFAULT_NARIQ_BASE_URL),
        os.environ.get("MYTHIC_OLLAMA_URL", DEFAULT_OLLAMA_BASE_URL),
        os.environ.get("MYTHIC_LOCAL_MODEL", ""),
        os.environ.get("MYTHIC_OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL),
        _local_urlopen,
    )
    now = time.monotonic()
    with _AUTO_PROVIDER_LOCK:
        if _AUTO_PROVIDER_CACHE is not None:
            cached_key, cached_provider, expires_at = _AUTO_PROVIDER_CACHE
            if cached_key == key and now < expires_at:
                return cached_provider

        # Prefer NariQ when it is actually serving a model. Otherwise use an
        # already-installed Ollama model. Discovery never downloads a model or
        # starts another service. A missing local runtime remains visible.
        if _nariq_has_loaded_model():
            selected = "nariq"
        elif _ollama_has_usable_model():
            selected = "ollama"
        else:
            selected = "nariq"
        _AUTO_PROVIDER_CACHE = (
            key,
            selected,
            time.monotonic() + _AUTO_PROVIDER_TTL_SECONDS,
        )
        return selected


def _nariq_has_loaded_model() -> bool:
    """Return true only when the configured NariQ endpoint reports a model."""
    base_url = os.environ.get("MYTHIC_NARIQ_URL", DEFAULT_NARIQ_BASE_URL).rstrip("/")
    api_root = base_url.removesuffix("/v1")
    try:
        health_request = urllib.request.Request(f"{api_root}/health", method="GET")
        with _local_urlopen(health_request, timeout=2) as response:
            if int(getattr(response, "status", 200)) != 200:
                return False
        models_request = urllib.request.Request(f"{base_url}/models", method="GET")
        with _local_urlopen(models_request, timeout=2) as response:
            payload = json.loads(response.read().decode("utf-8"))
        data = payload.get("data", []) if isinstance(payload, dict) else []
        return isinstance(data, list) and any(
            isinstance(item, dict) and item.get("id") for item in data
        )
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        return False


def _ollama_has_usable_model() -> bool:
    """Return true when Ollama is reachable and the selected fallback is installed."""
    base_url = os.environ.get("MYTHIC_OLLAMA_URL", DEFAULT_OLLAMA_BASE_URL).rstrip("/")
    model = (
        os.environ.get("MYTHIC_LOCAL_MODEL", "").strip()
        or os.environ.get("MYTHIC_OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip()
        or DEFAULT_OLLAMA_MODEL
    )
    try:
        request = urllib.request.Request(f"{base_url}/api/tags", method="GET")
        with _local_urlopen(request, timeout=2) as response:
            payload = json.loads(response.read().decode("utf-8"))
        models = payload.get("models", []) if isinstance(payload, dict) else []
        names = {
            str(item.get("name", ""))
            for item in models
            if isinstance(item, dict) and item.get("name")
        }
        return model in names or f"{model}:latest" in names
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        return False
def validate_loopback_url(value: str) -> str:
    """Reject non-loopback endpoints so repository text is never sent remotely."""
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme != "http" or parsed.hostname not in {
        "127.0.0.1",
        "localhost",
        "::1",
    }:
        raise ValueError("MYTHIC's language backend must use a local loopback HTTP URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError(
            "Ollama base URL must not contain credentials, query, or fragment"
        )
    if parsed.path not in {"", "/", "/v1"}:
        raise ValueError("Local model base URL path must be empty or /v1")
    return value.rstrip("/")


def extract_assistant_message(payload: dict[str, Any]) -> str:
    message = payload.get("message")
    if not isinstance(message, dict):
        raise LocalModelError("Ollama returned no assistant message")
    content = message.get("content")
    if not isinstance(content, str) or not content.strip():
        raise LocalModelError("Ollama returned an empty assistant response")
    return content.strip()


def extract_openai_compatible_message(payload: dict[str, Any]) -> str:
    """Extract a message from llama.cpp's OpenAI-compatible chat-completions shape."""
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
    """Inspect the selected local inference server without starting or loading a model."""
    base_url = configured_base_url()
    model = model or configured_model()
    try:
        base_url = validate_loopback_url(base_url)
        provider = configured_provider()
        if provider == "nariq":
            api_root = base_url.removesuffix("/v1")
            health_request = urllib.request.Request(f"{api_root}/health", method="GET")
            with _local_urlopen(health_request, timeout=10) as health_response:
                health_status = int(getattr(health_response, "status", 200))
            if health_status != 200:
                raise LocalModelError(
                    f"NariQ health endpoint returned HTTP {health_status}"
                )

            server_models: list[str] = []
            model_status_error: str | None = None
            try:
                models_request = urllib.request.Request(
                    f"{base_url}/models", method="GET"
                )
                with _local_urlopen(models_request, timeout=10) as models_response:
                    models_payload = json.loads(models_response.read().decode("utf-8"))
                if not isinstance(models_payload, dict):
                    raise LocalModelError("NariQ model listing is not a JSON object")
                data = models_payload.get("data", [])
                if not isinstance(data, list):
                    raise LocalModelError(
                        "NariQ model listing has an invalid data field"
                    )
                server_models = [
                    str(item.get("id", ""))
                    for item in data
                    if isinstance(item, dict) and item.get("id")
                ]
                if not server_models:
                    model_status_error = (
                        "NariQ health passed, but the server reports no loaded model"
                    )
            except (
                OSError,
                urllib.error.URLError,
                json.JSONDecodeError,
                ValueError,
                LocalModelError,
            ) as exc:
                model_status_error = f"{type(exc).__name__}: {exc}"
            return {
                "available": True,
                "provider": "nariq-llama.cpp",
                "base_url": base_url,
                "configured_model": model,
                "model_loaded": bool(server_models),
                "model_reported_by_server": server_models,
                "model_status_error": model_status_error,
                "note": "Server health and model listing are checked independently.",
            }

        request = urllib.request.Request(f"{base_url}/api/tags", method="GET")
        with _local_urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
        models = payload.get("models", [])
        names = [str(item.get("name", "")) for item in models if isinstance(item, dict)]
        return {
            "available": True,
            "provider": "ollama",
            "base_url": base_url,
            "configured_model": model,
            "model_installed": model in names,
            "installed_models": names,
        }
    except (
        OSError,
        urllib.error.URLError,
        json.JSONDecodeError,
        ValueError,
        LocalModelError,
    ) as exc:
        return {
            "available": False,
            "provider": os.environ.get("MYTHIC_MODEL_PROVIDER", "nariq")
            .strip()
            .lower(),
            "base_url": base_url,
            "configured_model": model,
            "model_loaded": False,
            "error": f"{type(exc).__name__}: {exc}",
            "start_hint": "Start the existing NariQ shared service on 127.0.0.1:8080; MYTHIC will not launch a duplicate server.",
        }


def chat_local_model(
    system_prompt: str,
    user_prompt: str,
    *,
    model: str | None = None,
    timeout: int = 900,
    max_tokens: int = 256,
) -> dict[str, Any]:
    """Run one bounded, non-streaming inference against the selected loopback model server."""
    if not 1 <= timeout <= 1800:
        raise ValueError("local model timeout must be between 1 and 1800 seconds")
    if not 16 <= max_tokens <= 4096:
        raise ValueError("local model max_tokens must be between 16 and 4096")
    base_url = validate_loopback_url(configured_base_url())
    selected_model = model or configured_model()
    provider = configured_provider()
    telemetry_boundary = (
        "nariq_inference" if provider == "nariq" else "local_model_inference"
    )
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    if provider == "nariq":
        endpoint = (
            f"{base_url}/chat/completions"
            if base_url.endswith("/v1")
            else f"{base_url}/v1/chat/completions"
        )
        body = {
            "model": selected_model,
            "messages": messages,
            "temperature": 0.1,
            "top_p": 0.9,
            "max_tokens": max_tokens,
            "stream": False,
        }
    else:
        endpoint = f"{base_url}/api/chat"
        body = {
            "model": selected_model,
            "messages": messages,
            "stream": False,
            "think": False,
            "options": {
                "temperature": 0.1,
                "top_p": 0.9,
                "num_ctx": 8192,
                "num_predict": max_tokens,
            },
        }
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.monotonic()
    request_bytes = len(request.data or b"")
    response_bytes = 0
    http_status = None
    try:
        with _local_urlopen(request, timeout=timeout) as response:
            raw = response.read()
            response_bytes = len(raw)
            http_status = int(getattr(response, "status", 200))
            payload = json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:1000]
        record_boundary_event(
            boundary=telemetry_boundary, provider=provider, operation="chat_completion",
            outcome="error", duration_ms=round((time.monotonic() - started) * 1000),
            request_bytes=request_bytes, response_bytes=len(detail.encode("utf-8")),
            http_status=exc.code,
        )
        raise LocalModelError(f"Local {provider} HTTP {exc.code}: {detail}") from exc
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        record_boundary_event(
            boundary=telemetry_boundary, provider=provider, operation="chat_completion",
            outcome="error", duration_ms=round((time.monotonic() - started) * 1000),
            request_bytes=request_bytes,
        )
        raise LocalModelError(f"Local {provider} request failed: {exc}") from exc

    try:
        if not isinstance(payload, dict):
            raise LocalModelError("Local model returned an invalid response object")
        if payload.get("error"):
            raise LocalModelError("Local model returned an error response")
        content = (
            extract_openai_compatible_message(payload)
            if provider == "nariq"
            else extract_assistant_message(payload)
        )
    except LocalModelError:
        record_boundary_event(
            boundary=telemetry_boundary, provider=provider, operation="chat_completion",
            outcome="error", duration_ms=round((time.monotonic() - started) * 1000),
            request_bytes=request_bytes, response_bytes=response_bytes, http_status=http_status,
        )
        raise
    duration_ms = round((time.monotonic() - started) * 1000)
    usage = payload.get("usage", {}) if isinstance(payload.get("usage"), dict) else {}
    prompt_tokens = usage.get("prompt_tokens") if provider == "nariq" else payload.get("prompt_eval_count")
    completion_tokens = usage.get("completion_tokens") if provider == "nariq" else payload.get("eval_count")
    record_boundary_event(
        boundary=telemetry_boundary, provider=provider, operation="chat_completion",
        outcome="success", duration_ms=duration_ms, request_bytes=request_bytes,
        response_bytes=response_bytes,
        prompt_tokens=prompt_tokens if type(prompt_tokens) is int and prompt_tokens >= 0 else None,
        completion_tokens=completion_tokens if type(completion_tokens) is int and completion_tokens >= 0 else None,
        http_status=http_status,
    )
    return {
        "provider": provider,
        "model": selected_model,
        "content": content,
        "duration_ms": duration_ms,
        "prompt_tokens": (
            payload.get("usage", {}).get("prompt_tokens")
            if provider == "nariq" and isinstance(payload.get("usage"), dict)
            else payload.get("prompt_eval_count")
        ),
        "completion_tokens": (
            payload.get("usage", {}).get("completion_tokens")
            if provider == "nariq" and isinstance(payload.get("usage"), dict)
            else payload.get("eval_count")
        ),
        "done": bool(payload.get("done", True)),
    }
