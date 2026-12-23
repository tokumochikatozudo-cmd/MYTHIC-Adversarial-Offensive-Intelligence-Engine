"""Subprocess entry point for OpenMythos routing and local defensive inference."""

from __future__ import annotations

import json
import sys
from typing import Any

from .evidence import run_python_ast_evidence
from .local_review import review_local_sources
from .policy import validate_local_review_request
from .routing import classify


def _run(payload: dict[str, Any]) -> dict[str, Any]:
    action = str(payload.get("action", "route"))
    request = str(payload.get("text", payload.get("question", "")))
    try:
        prediction = classify(request).to_dict()
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        prediction = {
            "route": "unclassified",
            "confidence": 0.0,
            "probabilities": {},
            "model": "OpenMythos-RDT-MYTHIC-Router",
            "checkpoint": None,
            "needs_human_review": True,
            "error": f"{type(exc).__name__}: {exc}",
        }

    if action == "route":
        return {"success": True, **prediction}
    if action != "review":
        raise ValueError(f"Unsupported OpenMythos action: {action}")
    workspace = validate_local_review_request(
        str(payload["workspace"]), str(payload.get("question", request))
    )
    defensive_evidence = payload.get("defensive_evidence")
    if not isinstance(defensive_evidence, dict):
        defensive_evidence = run_python_ast_evidence(workspace)
    result = review_local_sources(
        workspace,
        str(payload.get("question", request)),
        "local_defensive_review",
        model=str(payload["model"]) if payload.get("model") else None,
        deterministic_evidence=defensive_evidence,
    )
    return {
        "success": True,
        "route": prediction,
        "local_analysis": result,
        "policy": {
            "workspace_only": True,
            "source_collection_read_only": True,
            "source_redaction_enabled": True,
            "model_endpoint_loopback_only": True,
            "code_execution": False,
            "network_target_interaction": False,
        },
    }


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        if not isinstance(payload, dict):
            raise TypeError("worker input must be a JSON object")
        result = _run(payload)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception as exc:  # noqa: BLE001 - subprocess boundary serializes all failures
        print(json.dumps({"success": False, "error": f"{type(exc).__name__}: {exc}"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
