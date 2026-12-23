"""MYTHIC control plane for the OpenMythos + PentestGPT dual-brain workflow."""

from __future__ import annotations

import json
import os
import subprocess
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from mythic_paths import private_data_root
from typing import Any, cast

from .evidence import run_python_ast_evidence
from .ollama_client import (
    configured_model,
    configured_pentestgpt_model,
    configured_provider,
    local_runtime_status,
)
from .policy import validate_local_review_request
from .training_data import LABELS as ROUTER_LABELS

ROOT = Path(__file__).resolve().parent.parent
OPENMYTHOS_PYTHON = ROOT / "OpenMythos" / ".venv" / "Scripts" / "python.exe"
PENTESTGPT_PYTHON = (
    ROOT / "PentestGPT" / "pentestgpt_agent" / ".venv" / "Scripts" / "python.exe"
)


def _model_paths() -> tuple[Path, Path]:
    base = private_data_root()
    root = Path(base) / "models" / "openmythos-router"
    return root / "active.pt", root / "metadata.json"


@dataclass(frozen=True)
class BrainRun:
    run_id: str
    route: dict[str, Any]
    report_dir: Path
    report_path: Path
    openmythos_result: dict[str, Any]
    provider_result: dict[str, Any]
    defensive_evidence: dict[str, Any]


def local_workspace(value: str) -> Path:
    return validate_local_review_request(
        value, "Inspect this local source repository defensively."
    )


def _appdata_root() -> Path:
    base = private_data_root()
    return Path(base) / "brain-runs"


def _validate_output_not_inside_workspace(workspace: Path, output: Path) -> None:
    try:
        output.resolve(strict=False).relative_to(workspace)
    except ValueError:
        return
    raise ValueError("brain report output must be outside the reviewed workspace")


def _runtime_env() -> dict[str, str]:
    env = os.environ.copy()
    paths = [str(ROOT), str(ROOT / "OpenMythos")]
    existing = env.get("PYTHONPATH")
    if existing:
        paths.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(paths)
    return env


def _run_openmythos(payload: dict[str, Any], timeout: int = 180) -> dict[str, Any]:
    if not OPENMYTHOS_PYTHON.is_file():
        raise FileNotFoundError(
            f"OpenMythos Python environment not found: {OPENMYTHOS_PYTHON}"
        )
    completed = subprocess.run(
        [str(OPENMYTHOS_PYTHON), "-m", "mythic_brain.openmythos_worker"],
        cwd=ROOT,
        env=_runtime_env(),
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    try:
        result = json.loads(completed.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(
            f"OpenMythos returned invalid output: {detail[:1200]}"
        ) from exc
    if not isinstance(result, dict):
        raise TypeError("OpenMythos returned a non-object response")
    if completed.returncode != 0 or not result.get("success"):
        raise RuntimeError(str(result.get("error") or "OpenMythos worker failed"))
    return cast(dict[str, Any], result)


def _openmythos_route(request: str) -> dict[str, Any]:
    result = _run_openmythos({"action": "route", "text": request}, timeout=90)
    return {key: value for key, value in result.items() if key != "success"}


def _openmythos_review(
    workspace: Path,
    question: str,
    *,
    model: str | None = None,
    defensive_evidence: dict[str, Any] | None = None,
    timeout: int = 900,
) -> dict[str, Any]:
    return _run_openmythos(
        {
            "action": "review",
            "workspace": str(workspace),
            "question": question,
            "model": model,
            "defensive_evidence": defensive_evidence,
        },
        timeout=timeout,
    )


def _pentestgpt_review(
    workspace: Path,
    question: str,
    route: str,
    *,
    backend: str = "local_model",
    model: str | None = None,
    defensive_evidence: dict[str, Any] | None = None,
    timeout: int = 900,
) -> dict[str, Any]:
    if not PENTESTGPT_PYTHON.is_file():
        raise FileNotFoundError(
            f"PentestGPT Python environment not found: {PENTESTGPT_PYTHON}"
        )
    env = _runtime_env()
    payload = {
        "workspace": str(workspace),
        "question": question,
        "route": route,
        "backend": backend,
        "model": model if backend == "codex" else None,
        "defensive_evidence": defensive_evidence,
    }
    completed = subprocess.run(
        [str(PENTESTGPT_PYTHON), "-m", "mythic_brain.pentestgpt_worker"],
        cwd=ROOT,
        env=env,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    try:
        result = json.loads(completed.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(
            f"PentestGPT returned invalid output: {detail[:1200]}"
        ) from exc
    if not isinstance(result, dict):
        raise TypeError("PentestGPT returned a non-object response")
    if completed.returncode != 0 or not result.get("success"):
        raise RuntimeError(str(result.get("error") or "PentestGPT reviewer failed"))
    if result.get("sandbox") != "read_only" or result.get("file_changes") != 0:
        raise RuntimeError(
            "PentestGPT reviewer did not preserve its READ_ONLY contract"
        )
    return cast(dict[str, Any], result)


def run_dual_brain_review(
    workspace_value: str,
    question: str,
    *,
    pentestgpt_backend: str = "local_model",
    model: str | None = None,
    timeout: int = 900,
) -> BrainRun:
    workspace = validate_local_review_request(workspace_value, question)
    report_root = _appdata_root()
    _validate_output_not_inside_workspace(workspace, report_root)
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    report_dir = report_root / run_id
    report_dir.mkdir(parents=True, exist_ok=False)

    try:
        defensive_evidence = run_python_ast_evidence(workspace)
        (report_dir / "deterministic_ast.json").write_text(
            json.dumps(defensive_evidence, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        openmythos_result = _openmythos_review(
            workspace, question, defensive_evidence=defensive_evidence
        )
        route = openmythos_result["route"]
        # A learned intent prediction is provenance/metadata, never an authorization decision.
        provider_result = _pentestgpt_review(
            workspace,
            question,
            "local_defensive_review",
            backend=pentestgpt_backend,
            model=model,
            defensive_evidence=defensive_evidence,
            timeout=timeout,
        )
    except Exception as exc:
        (report_dir / "failure.json").write_text(
            json.dumps(
                {
                    "run_id": run_id,
                    "created_at": datetime.now(UTC).isoformat(),
                    "error": f"{type(exc).__name__}: {exc}",
                    "partial_openmythos_result": locals().get("openmythos_result"),
                    "partial_defensive_evidence": locals().get("defensive_evidence"),
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        raise

    local_analysis = openmythos_result.get("local_analysis", {})
    (report_dir / "openmythos.json").write_text(
        json.dumps(openmythos_result, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (report_dir / "pentestgpt.json").write_text(
        json.dumps(provider_result, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    metadata = {
        "schema_version": 1,
        "run_id": run_id,
        "created_at": datetime.now(UTC).isoformat(),
        "workspace": str(workspace),
        "question": question,
        "control_plane": "MYTHIC",
        "model_provider": configured_provider(),
        "shared_local_model": configured_model(),
        "primary_brain": route,
        "deterministic_evidence": {
            key: defensive_evidence.get(key)
            for key in (
                "scanner",
                "scanner_version",
                "status",
                "scanned_files",
                "parse_errors",
                "oversized_files_skipped",
                "finding_count",
                "findings_included",
                "truncated",
                "verification",
            )
        },
        "openmythos_local_inference": {
            "backend": local_analysis.get("backend"),
            "model": local_analysis.get("model"),
            "duration_ms": local_analysis.get("duration_ms"),
            "analysis_status": local_analysis.get("analysis_status"),
            "quality_flags": local_analysis.get("quality_flags", []),
            "requires_human_review": True,
            "source_manifest": local_analysis.get("source_manifest", []),
            "candidate_files": local_analysis.get("candidate_files"),
            "source_truncated": local_analysis.get("source_truncated"),
        },
        "secondary_brain": {
            "name": "PentestGPT read-only reviewer",
            "backend": provider_result.get("backend"),
            "model": provider_result.get("model"),
            "analysis_status": provider_result.get("analysis_status"),
            "quality_flags": provider_result.get("quality_flags", []),
            "requires_human_review": True,
            "sandbox": provider_result.get("sandbox"),
            "file_changes": provider_result.get("file_changes"),
            "tool_calls": provider_result.get("tool_calls"),
            "usage": provider_result.get("usage"),
            "cost_usd": provider_result.get("cost_usd"),
        },
        "policy": {
            "workspace_only": True,
            "read_only": True,
            "network_target_interaction": False,
            "source_mutation": False,
            "code_execution": False,
            "model_endpoint_loopback_only": True,
            "human_review_required": True,
        },
    }
    metadata_path_out = report_dir / "analysis.json"
    metadata_path_out.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    report_path = report_dir / "review.md"
    report_path.write_text(
        "# MYTHIC Dual-Brain Review\n\n"
        f"- Run ID: `{run_id}`\n"
        f"- Workspace: `{workspace}`\n"
        f"- OpenMythos route: `{route.get('route')}` (confidence `{route.get('confidence', 0):.3f}`)\n"
        f"- OpenMythos local model: `{local_analysis.get('model', 'unavailable')}`\n"
        f"- PentestGPT backend/model: `{provider_result.get('backend')}` / `{provider_result.get('model')}`\n"
        "- Model analysis status: `UNVERIFIED — human review required`\n"
        "- OpenMythos source collection: bounded, redacted, read-only\n"
        "- PentestGPT sandbox: `READ_ONLY`\n"
        "- Source changes: `0`\n"
        "- Local model endpoint: loopback only\n\n"
        "## Deterministic MYTHIC evidence\n\n"
        f"- Scanner: `{defensive_evidence.get('scanner')} {defensive_evidence.get('scanner_version')}`\n"
        f"- Python files parsed: `{defensive_evidence.get('scanned_files')}`\n"
        f"- Pattern matches: `{defensive_evidence.get('finding_count')}` (all pending human verification)\n"
        f"- Parse errors: `{defensive_evidence.get('parse_errors')}`\n\n"
        + "\n".join(
            f"- `{finding.get('rule_id')}` — `{finding.get('path')}:{finding.get('line_start')}` — "
            f"{finding.get('title')} (severity hint: {finding.get('severity')})"
            for finding in defensive_evidence.get("findings", [])
        )
        + "\n\n"
        "## OpenMythos Brain — local analysis\n\n"
        + (
            "**Quality flags:** "
            + (
                ", ".join(local_analysis.get("quality_flags", []))
                or "none detected by heuristic checks"
            )
            + "\n\n"
        )
        + str(local_analysis.get("analysis", "No local analysis returned."))
        + "\n\n### Source coverage\n\n"
        + "\n".join(
            f"- `{item.get('path')}` — {item.get('lines_included')} lines"
            for item in local_analysis.get("source_manifest", [])
        )
        + "\n\n"
        "## PentestGPT review\n\n"
        + (
            "**Quality flags:** "
            + (
                ", ".join(provider_result.get("quality_flags", []))
                or "none detected by heuristic checks"
            )
            + "\n\n"
        )
        + str(provider_result.get("text", "No review text returned."))
        + "\n\n---\n\n"
        "This is a static, read-only model review. Validate every claim against source evidence; "
        "model output is not a confirmed vulnerability or a substitute for human review.\n",
        encoding="utf-8",
    )
    return BrainRun(
        run_id,
        route,
        report_dir,
        report_path,
        openmythos_result,
        provider_result,
        defensive_evidence,
    )


def status() -> dict[str, Any]:
    checkpoint, metadata_file = _model_paths()
    metadata: dict[str, Any] | None = None
    if metadata_file.is_file():
        try:
            metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            metadata = {"error": "metadata.json is invalid"}
    return {
        "control_plane": "MYTHIC",
        "model_provider": configured_provider(),
        "shared_local_model": configured_model(),
        "shared_model_base_url": os.environ.get(
            "MYTHIC_NARIQ_URL", "http://127.0.0.1:8080/v1"
        )
        if configured_provider() == "nariq"
        else os.environ.get("MYTHIC_OLLAMA_URL", "http://127.0.0.1:11434"),
        "openmythos_python": str(OPENMYTHOS_PYTHON),
        "openmythos_environment_ready": OPENMYTHOS_PYTHON.is_file(),
        "openmythos_checkpoint": str(checkpoint),
        "openmythos_trained": checkpoint.is_file(),
        "openmythos_taxonomy_compatible": bool(
            isinstance(metadata, dict)
            and metadata.get("labels") == list(ROUTER_LABELS)
        ),
        "openmythos_metadata": metadata,
        "openmythos_language_runtime": local_runtime_status(),
        "pentestgpt_local_language_runtime": local_runtime_status(
            configured_pentestgpt_model()
        ),
        "pentestgpt_python": str(PENTESTGPT_PYTHON),
        "pentestgpt_environment_ready": PENTESTGPT_PYTHON.is_file(),
        "pentestgpt_default_backend": "local_model",
        "pentestgpt_policy": "UnifiedAgent READ_ONLY; redacted local sources only; no tools or command execution",
        "report_root": str(_appdata_root()),
    }
