r"""MYTHIC - Adversarial Offensive Intelligence Engine
============================================================================

Start the interactive local agent:
  bash ./start-mythic.sh agent                 # Ubuntu WSL
  py -3.12 .\mythic.py agent                  # Windows PowerShell

Examples of registered operator commands:
  bash ./start-mythic.sh brain catalog
  bash ./start-mythic.sh artex status
  bash ./start-mythic.sh orchestrate adapter-catalog
  bash ./start-mythic.sh ctf --help

MYTHIC combines local model-assisted research, versioned task contracts,
explicit scope and approval gates, registered adapters, durable workflow
supervision, evidence provenance and independent completion verification.
The interactive agent can answer questions and invoke these existing MYTHIC
handlers. It does not expose arbitrary shell execution or let a model invent
targets, permissions, capabilities or approval state.
"""

import hashlib
import json
import os
import shlex
import subprocess
import sys
import urllib.request
from pathlib import Path

from mythic_paths import private_data_root

# Force UTF-8 on Windows terminals (needed for block characters in title art)
if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

# MYTHIC title art (FateGate font, Blu palette) - load from sidecar module
try:
    import importlib.util as _ilu
    import os as _os

    _spec = _ilu.spec_from_file_location(
        "mythic_title", _os.path.join(_os.path.dirname(__file__), "mythic_title.py")
    )
    _mod = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    _TITLE_LINES = _mod.LINES
except Exception:
    _TITLE_LINES = []  # Graceful fallback: title art skipped if file missing

# ============================================================
# Paths
# ============================================================
ROOT = Path(__file__).parent
PENTESTGPT = ROOT / "PentestGPT"
OPENMYTHOS = ROOT / "OpenMythos"
PGPT_VENV = PENTESTGPT / ".venv" / "Scripts"
AGENT_DIR = PENTESTGPT / "pentestgpt_agent"
SESSIONS = ROOT / "sessions"
LOGS = ROOT / "logs"

# ============================================================
# VRAM Budget — RTX 3050 Ti = 4096 MiB
# Models that fully fit in VRAM (safe):
#   MFDoom/deepseek-r1-tool-calling:7b  ~3.8 GB  <-- best for reasoning
#   qwen3.5:2b                          ~1.6 GB  <-- best parser
#   qwen3:0.6b                          ~0.4 GB  <-- tiny parser
# Models that exceed VRAM (CPU offload via Ollama):
#   deepseek-r1:14b, qwen3.5:9b, gemma2:9b  --> use if you don't mind slower speed
# ============================================================
DEFAULT_REASONING = "ollama:MFDoom/deepseek-r1-tool-calling:7b"
DEFAULT_PARSING = "ollama:qwen3.5:2b"
VRAM_SAFE_MODELS = {
    "MFDoom/deepseek-r1-tool-calling:7b",
    "MFDoom/deepseek-r1-tool-calling:14b",  # borderline, may OOM
    "qwen3.5:2b",
    "qwen3:0.6b",
}
VRAM_UNSAFE_MODELS = {  # will OOM on 4GB VRAM — need CPU offload flag
    "deepseek-r1:14b",
    "qwen3.5:9b",
    "gemma2:9b",
}


# ============================================================
# Colors
# ============================================================
class C:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    PURPLE = "\033[95m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


# Portrait art loaded from mythic_art.py (keeps this file encoding-clean)
try:
    import importlib.util as _ilu2
    import os as _os2

    _aspec = _ilu2.spec_from_file_location(
        "mythic_art", _os2.path.join(_os2.path.dirname(__file__), "mythic_art.py")
    )
    _amod = _ilu2.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    _MYTHIC_ART = _amod.ART
except Exception:
    _MYTHIC_ART = ""


def _colorize_art(line: str, y: int = 0) -> str:
    """Apply ANSI color to each character based on visual density (Cyan/Blue aesthetic)."""
    out = []

    # Beautiful holographic Cyan to Deep Blue palette based on density
    colors = {
        "@": "\033[38;5;51m",  # Bright Cyan
        "%": "\033[38;5;45m",  # Turquoise
        "#": "\033[38;5;39m",  # Deep Sky Blue
        "*": "\033[38;5;33m",  # Dodger Blue
        "+": "\033[38;5;27m",  # Blue
        "=": "\033[38;5;21m",  # Dark Blue
        "-": "\033[38;5;19m",  # Deeper Blue
        ":": "\033[38;5;17m",  # Midnight Blue
        ".": "\033[38;5;234m",  # Almost black
    }

    for ch in line:
        if ch == " ":
            out.append(ch)
        else:
            col = colors.get(ch, "\033[38;5;235m")
            out.append(col + ch + C.RESET)

    return "".join(out)


def _ansi(s: str) -> str:
    """Inject ESC (0x1B) before every '[' — converts bare ANSI seqs to live ones."""
    return s.replace("[", "\033[")


def banner():
    # â”€â”€ Portrait art (density-coloured) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    for i, line in enumerate(_MYTHIC_ART.split("\n")[1:]):  # skip leading blank line
        print(_colorize_art(line, i))

    # â”€â”€ MYTHIC title (FateGate/Blu from patorjk.com) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    print()
    if _TITLE_LINES:
        for line in _TITLE_LINES:
            print(_ansi(line))
    else:
        # Fallback if mythic_title.py is missing
        print(C.CYAN + C.BOLD + "  [ M Y T H I C ]" + C.RESET)

    # â”€â”€ Tagline (dark blue, centred under title) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    print("\033[0;34m  Adversarial Offensive Intelligence Engine\033[0m")
    print()


def ok(msg):
    print(f"  [+] {msg}")


def warn(msg):
    print(f"  {C.YELLOW}[!]{C.RESET} {msg}")


def err(msg):
    print(f"  {C.RED}[X]{C.RESET} {msg}")


def info(msg):
    print(f"  [i] {msg}")


def good(msg):
    print(f"  {C.GREEN}[+]{C.RESET} {msg}")


def section(msg):
    print(f"\n{C.BOLD}{C.PURPLE}{'=' * 52}{C.RESET}")
    print(f"{C.BOLD}  {msg}{C.RESET}")


def vram_warn(model_name: str):
    """Warn if the chosen model is known to exceed 4GB VRAM."""
    bare = model_name.replace("ollama:", "").strip()
    if bare in VRAM_UNSAFE_MODELS:
        warn(f"'{bare}' needs ~9GB VRAM — RTX 3050 Ti has 4GB.")
        warn("Ollama will CPU-offload the excess, which is SLOW.")
        warn(f"Recommended alternative: {DEFAULT_REASONING}")
        print()


# ============================================================
# Backend checks
# ============================================================


def check_claude_cli() -> bool:
    """Detect Claude Code CLI (handles Windows .ps1 scripts)."""
    # Try invoking via powershell first
    for cmd_try in [
        ["claude", "--version"],
        ["powershell", "-Command", "claude --version"],
    ]:
        try:
            r = subprocess.run(cmd_try, capture_output=True, text=True, timeout=10)
            if r.returncode == 0 and r.stdout.strip():
                ok(f"Claude Code CLI: {r.stdout.strip().splitlines()[0]}")
                return True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue

    # Fallback: check for the .ps1 file directly
    claude_ps1 = Path(os.environ.get("APPDATA", "")) / "npm" / "claude.ps1"
    if claude_ps1.exists():
        ok(f"Claude Code CLI: found ({claude_ps1})")
        warn("  Needs login: open PowerShell and run  claude /login")
        return True

    err("Claude Code CLI not found.")
    info("  Install: npm install -g @anthropic-ai/claude-code")
    return False


def check_claude_auth() -> bool:
    """Check if claude is actually authenticated (not just installed)."""
    try:
        r = subprocess.run(
            ["powershell", "-Command", "claude --version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        # A simple version check doesn't prove auth — we just check it exists
        return r.returncode == 0
    except Exception:
        return False


def check_ollama(model: str = None) -> bool:
    """Check if Ollama is running and optionally if a model is available."""
    try:
        r = subprocess.run(
            ["ollama", "list"], capture_output=True, text=True, timeout=10
        )
        if r.returncode == 0:
            ok("Ollama is running")
            if model:
                bare = model.replace("ollama:", "")
                if bare in r.stdout:
                    ok(f"  Model ready: {bare}")
                    return True
                else:
                    warn(f"  Model not found: {bare}")
                    info(f"  Pull: ollama pull {bare}")
                    return False
            return True
        return False
    except FileNotFoundError:
        err("Ollama not found — install from https://ollama.ai")
        return False
    except subprocess.TimeoutExpired:
        err("Ollama not responding")
        return False


def check_openmythos() -> bool:
    """Check OpenMythos + CUDA availability."""
    mythos_python = OPENMYTHOS / ".venv" / "Scripts" / "python.exe"
    if not mythos_python.exists():
        warn("OpenMythos venv not found. Run: python mythic.py setup")
        return False
    try:
        r = subprocess.run(
            [
                str(mythos_python),
                "-c",
                "import torch; import open_mythos; "
                "print('torch', torch.__version__); "
                "print('CUDA:', torch.cuda.is_available()); "
                "print('GPU:', torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU-only')",
            ],
            capture_output=True,
            text=True,
            timeout=45,
            cwd=str(OPENMYTHOS),
        )
        if r.returncode == 0:
            for line in r.stdout.strip().splitlines():
                ok(f"OpenMythos: {line}")
            return True
        else:
            warn(f"OpenMythos issue: {(r.stderr or r.stdout)[:200]}")
            return False
    except subprocess.TimeoutExpired:
        warn("OpenMythos check timed out (CUDA init can be slow — that's normal)")
        return False


def check_nvidia() -> dict:
    """Return GPU info dict from nvidia-smi."""
    try:
        r = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.total,memory.free",
                "--format=csv,noheader",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if r.returncode == 0:
            parts = [p.strip() for p in r.stdout.strip().split(",")]
            return {
                "name": parts[0] if len(parts) > 0 else "?",
                "total": parts[1] if len(parts) > 1 else "?",
                "free": parts[2] if len(parts) > 2 else "?",
            }
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return {}


# ============================================================
# Commands
# ============================================================


def _operator_command_prefix() -> str:
    """Return a command prefix that is copy/pasteable in the current shell."""
    if os.environ.get("MYTHIC_LAUNCH_MODE", "").strip().lower() == "wsl":
        return "bash ./start-mythic.sh"
    if os.name == "nt":
        return "py -3.12 .\\mythic.py"
    return "python3.12 ./mythic.py"


def cmd_status(args):
    banner()

    section("MYTHIC — Adversarial Offensive Intelligence Engine")
    try:
        from mythic_brain.orchestrator import status as brain_status

        state = brain_status()
        info(f"Model provider : {state['model_provider']}")
        info(f"Configured LLM : {state['shared_local_model']}")
        for label, key in (
            ("OpenMythos runtime", "openmythos_language_runtime"),
            ("PentestGPT runtime", "pentestgpt_local_language_runtime"),
        ):
            runtime = state[key]
            model_ready = (
                runtime.get("model_loaded") is True
                or runtime.get("model_installed") is True
            )
            if runtime.get("available") and model_ready:
                ok(f"{label}: server healthy; model available")
            else:
                warn(
                    f"{label}: not ready "
                    f"(available={runtime.get('available')}, "
                    f"model_loaded={runtime.get('model_loaded')})"
                )
        for label, key in (
            ("OpenMythos environment", "openmythos_environment_ready"),
            ("OpenMythos router checkpoint", "openmythos_trained"),
            ("OpenMythos taxonomy", "openmythos_taxonomy_compatible"),
            ("PentestGPT environment", "pentestgpt_environment_ready"),
        ):
            if state.get(key) is True:
                ok(f"{label}: ready")
            else:
                warn(f"{label}: not ready")
        info(f"Reports: {state['report_root']}")
    except Exception as exc:
        warn(f"MYTHIC brain status unavailable: {type(exc).__name__}: {exc}")

    section("ARTEX")
    try:
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "artex", "status"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode == 0:
            payload = json.loads(result.stdout)
            health_ok = payload.get("health", {}).get("ok") is True
            ready = payload.get("ready", {}).get("ready") is True
            if health_ok and ready:
                ok("ARTEX health: ok; readiness: ready")
            else:
                warn(f"ARTEX health/readiness: {payload}")
        else:
            warn("ARTEX status unavailable; run `mythic.py artex status` for details")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        warn(f"ARTEX status unavailable: {type(exc).__name__}: {exc}")

    section("Red-Team Execution and Approval Boundary")
    info(
        "Authorized red-team research profile: local source review, artifact analysis, "
        "registered lab adapters and supervised ARTEX workflows."
    )
    info("Agent mode is interactive; it routes commands through the registered MYTHIC handlers.")
    info("Model output is advisory; deterministic task contracts and operator approvals govern execution.")
    info("No model can add targets, capabilities, credentials or approval state.")

    command = _operator_command_prefix()
    wsl_mode = os.environ.get("MYTHIC_LAUNCH_MODE", "").strip().lower() == "wsl"
    sample_path = "/mnt/c/path/to/authorized-repository" if wsl_mode else "C:/path/to/authorized-repository"
    print(f"""
  {C.BOLD}00 / Interactive red-team operator console{C.RESET}
    {command} agent

  {C.BOLD}01 / System and capability discovery{C.RESET}
    {command} status
    {command} --help
    {command} brain status
    {command} brain catalog
    {command} orchestrate adapter-catalog

  {C.BOLD}02 / Source reconnaissance and local evidence{C.RESET}
    {command} assess --help
    {command} assess --path "{sample_path}"
    {command} brain intake --help
    {command} brain plan --help
    {command} brain review --help

  {C.BOLD}03 / ARTEX and supervised red-team workflows{C.RESET}
    {command} artex status
    {command} artex overview
    {command} orchestrate --help
    {command} orchestrate workflow-show --help
    {command} orchestrate workflow-run-universal --help

  {C.BOLD}04 / Lab adapters, evidence and verification{C.RESET}
    {command} ctf --help
    {command} orchestrate telemetry-show
    {command} orchestrate adaptive-profile-show

  {C.BOLD}Operator manual:{C.RESET}  README.md  (MYTHIC MANUAL)
  {C.BOLD}Competition brief:{C.RESET} docs/COMPETITION_PUBLICATION.md
  {C.BOLD}Architecture:{C.RESET}      MYTHIC_ARCHITECTURE.md
  {C.BOLD}ARTEX boundary:{C.RESET}    ARTEX_INTEGRATION.md
  {C.BOLD}Quick reference:{C.RESET}   CHEATSHEET.md
""")

    info("Copy and paste these commands into this same terminal; no `py` alias is required in WSL.")
    info("Use `agent` for the interactive console; type `ask <question>` or enter a MYTHIC command.")
    info("Use the command-specific --help page before providing workflow IDs or approval codes.")

def _agent_console_help() -> None:
    print("""
MYTHIC INTERACTIVE AGENT CONSOLE

  ask <question>       Ask a general question or request an explanation.
  <natural language>   Describe what you need and point to any relevant file/folder.
  help                 Show this console help.
  exit / quit          Leave the console.

For a work request, tell MYTHIC what result you need and include the relevant local
file/folder path. MYTHIC checks for a tested method, explains the exact next action,
asks for your approval when supported, and manages the workflow internally. You do
not need to learn task names, copy IDs or enter approval codes.

The guided execution currently supports three registered local read-only profiles:
CTF artifact triage, Router Web firmware analysis and defensive Python AST review.
Other requests receive an explanation of what is missing or unsupported. No supplied
project code is executed and this local analysis does not prove a remote challenge is
solved. Approval is always explicit; declining starts no work.
""")


def _confirm_guided_goal(summary: dict) -> bool:
    """Present the exact supported local task and obtain a plain-language approval."""
    print("\nMYTHIC HAS A TESTED LOCAL METHOD FOR THIS PART OF YOUR TASK")
    print(f"Task: {summary.get('task_type', 'Registered local analysis')}")
    objective = str(summary.get("objective", "")).strip()
    if objective:
        print(f"Your requested result: {objective}")
    inputs = summary.get("input_files", [])
    if inputs:
        print("Files to inspect:")
        for item in inputs:
            size = item.get("size_bytes")
            size_text = f" ({size:,} bytes)" if isinstance(size, int) else ""
            print(f"  - {item.get('name', 'unnamed input')}{size_text}")
        if summary.get("additional_input_file_count"):
            print(f"  - and {summary['additional_input_file_count']} more file(s)")
    print("What MYTHIC will do:")
    for step in summary.get("steps", []):
        print(f"  - {step}")
    if summary.get("preserved_archive_member_count"):
        print(
            "The archive contains "
            f"{summary['preserved_archive_member_count']} preserved member(s) within the intake limits."
        )
    print(f"Scope: {summary.get('scope', 'Registered local analysis only.')}")
    print(f"Important limitation: {summary.get('limitation', 'Only the registered analysis is performed.')}")
    for limitation in summary.get("additional_limitations", [])[:6]:
        print(f"Additional input/review note: {limitation}")
    print("Safety boundaries: local files only; read-only; no network access; no source-file changes; supplied code is not executed.")
    answer = input("\nStart this exact analysis? Type YES to approve; anything else cancels: ").strip()
    return answer.casefold() == "yes"


def _show_guided_goal_progress(event: dict) -> None:
    """Translate durable workflow events into concise, novice-friendly progress."""
    if event.get("event") == "approved":
        info("Approval received. MYTHIC is starting the local analysis.")
        return
    if event.get("event") != "step_state":
        return
    step = event.get("step", "Task step")
    state = event.get("state_label", "updated")
    if event.get("state") == "succeeded":
        good(f"{step} — complete")
    elif event.get("state") in {"failed", "interrupted_unknown"}:
        warn(f"{step} — {state}")
    else:
        info(f"{step} — {state}")


def _explain_unrunnable_goal(result: dict) -> None:
    """Explain capability gaps without exposing internal registry vocabulary."""
    resolution = result.get("resolution", {})
    goal = result.get("goal", {})
    status = result.get("resolution_status")
    messages = {
        "supported_pending_approval": "MYTHIC recognizes this task, but it is not yet available through the guided workflow. Its separate execution path has not been connected to this beginner-friendly experience.",
        "blocked_input_review": "I could not safely read all of the supplied files. Nothing was partially processed.",
        "input_resolution_failed": "I could not identify one safe, unambiguous local file or folder from what you supplied.",
        "intake_needs_review": "Some files need review before I can use them. I have not started an analysis.",
        "missing_required_inputs": "I found a possible method, but it needs more information before it can begin.",
        "limited_support": "I can perform only part of this task with the methods currently tested. That partial method is not yet enabled as an automatic run for this request.",
        "ambiguous": "More than one different method could fit this request, so I will not guess which one you intended.",
        "planner_only": "I can organize a plan for this task, but there is no tested automatic worker to carry it out yet.",
        "contract_only_unimplemented": "The task is described in MYTHIC's catalogue, but its worker has not been implemented and tested.",
        "no_executable_adapter": "A task definition exists, but MYTHIC does not have a connected, tested worker for it yet.",
        "unsupported": "I do not currently have a registered, tested method for this task. I have not started it.",
        "contract_validation_failed": "The supplied information does not satisfy the requirements of the available method.",
    }
    warn(messages.get(status, "I cannot safely start this task with the currently available methods."))
    missing = resolution.get("missing_inputs", [])
    friendly_names = {
        "host": "the exact lab host or IP address",
        "port": "the exact service port",
        "operator_authorized": "your confirmation that this is an authorized lab target",
        "intake_id": "the relevant local challenge file or folder",
        "planning_preview_id": "a complete local input review",
    }
    if missing:
        info("What I still need: " + "; ".join(friendly_names.get(item, str(item).replace("_", " ")) for item in missing))
    issues = goal.get("issues", [])
    for issue in issues[:5]:
        if isinstance(issue, dict) and issue.get("message"):
            warn(str(issue["message"]))
    for limitation in resolution.get("limitations", [])[:4]:
        if limitation:
            info(str(limitation))
    info("No workflow was run, no network activity was started, and no source files were changed.")


def _show_guided_goal_result(result: dict) -> None:
    status = result.get("status")
    if status == "approval_declined":
        info("Cancelled. No analysis step was started. You can submit the same request again when ready.")
        return
    if status in {"completed_independently_verified", "already_completed_independently_verified"}:
        if status == "already_completed_independently_verified":
            good("The existing local analysis was rechecked and remains independently verified. No new analysis step was started.")
        else:
            good("The local analysis finished, and its report passed independent verification.")
        if result.get("report_path"):
            info(f"Report: {result['report_path']}")
        summary = result.get("analysis_summary")
        if isinstance(summary, dict) and summary.get("human_review_required") is True:
            info(
                "Python source coverage: "
                f"{summary.get('scanned_files', 0)} of "
                f"{summary.get('source_file_count', 0)} preserved Python file(s) scanned."
            )
            info(
                f"Static pattern matches requiring human review: {summary.get('finding_count', 0)}."
            )
            warn("These are code-pattern observations, not confirmed vulnerabilities or proof of exploitability.")
            limits = summary.get("coverage_limits", {})
            skipped = sum(
                int(limits.get(key, 0) or 0)
                for key in (
                    "parse_errors",
                    "oversized_files_skipped",
                    "ast_node_limit_files",
                    "omitted_files_by_file_limit",
                    "files_skipped_by_total_byte_limit",
                )
            )
            if skipped or limits.get("findings_truncated"):
                warn("Some source files or findings were limited or skipped; inspect the report's coverage section before drawing conclusions.")
        info("Important: this verifies the local report and its evidence chain. It does not prove that a remote challenge or broader objective is solved.")
        return
    if status == "needs_recovery_review":
        warn("An earlier attempt is already in progress or needs recovery review. MYTHIC did not restart it or run another step.")
        info("The saved workflow must be reconciled before any retry. No new analysis was started.")
        return
    if status == "completed_unverified":
        warn("The workflow ended, but its report did not pass the full independent evidence check. Treat the result as unverified; MYTHIC will not silently rerun it.")
    elif status == "retry_backoff":
        warn("The workflow is safely paused by its retry timer. No step was started during this attempt.")
    else:
        warn(f"The analysis did not reach verified completion (status: {status or 'unknown'}). Review the saved workflow before deciding what to do next.")


def _agent_ask(
    question: str, *, conversation_context: list[str] | None = None
) -> None:
    """Answer with bounded conversation context; the model remains advisory only."""
    from mythic_brain.ollama_client import LocalModelError, chat_local_model

    try:
        from mythic_brain.adapter_dispatch import adapter_catalog

        catalog = adapter_catalog()
        adapter_lines = []
        for item in catalog.get("adapters", []):
            capability_ids = ",".join(
                cap.get("capability_id", "unknown")
                for cap in item.get("capability_contracts", [])
            )
            adapter_lines.append(
                f"{item.get('task_class_id')}: {item.get('adapter_id')} "
                f"[status={item.get('validation_status')}; "
                f"scope={item.get('scope_kind')}; capabilities={capability_ids}]"
            )
        adapter_context = "\n".join(adapter_lines[:16]) or "No executable adapters are registered."
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        adapter_context = f"The deterministic adapter catalog could not be read: {type(exc).__name__}."

    system_prompt = (
        "You are MYTHIC, a local research copilot for authorized security research, "
        "competition evaluation and explicitly scoped lab work. Use the supplied "
        "conversation context; do not treat terse follow-ups as unrelated tasks or "
        "ask the operator to repeat information already present. You may explain "
        "architecture, evidence, task contracts and registered workflow choices. "
        "Actual operations are performed only by deterministic MYTHIC commands and "
        "statically registered adapters, never by model-selected tools or shell. "
        "This model itself has no direct shell, arbitrary filesystem or raw socket "
        "interface. That does NOT mean the MYTHIC host lacks those capabilities: "
        "registered intake and adapters have narrow, policy-owned interfaces for "
        "local files and, for specific profiles, exact operator-approved targets. "
        "Never claim that MYTHIC has no filesystem or network capability merely "
        "because this chat model cannot invoke it directly. Natural-language work "
        "requests enter the Stage 7A goal interface before any specialist route; "
        "that intake records intent and source provenance but does not select or "
        "execute an adapter. Existing challenge-specific routers are fallback paths "
        "only. State the precise adapter boundary. Never invent "
        "a CLI command, adapter, capability, execution result or target "
        "permission. Never claim an action occurred unless a verified MYTHIC receipt "
        "is supplied in context. Model output cannot authorize a target, add scope, "
        "select an unregistered adapter or replace operator approval. If a registered "
        "workflow exists, identify its exact workflow entry point and approval "
        "requirements. If none exists, state that no registered adapter implements "
        "the task and do not fabricate one."
    )
    context = [
        str(item)[-1800:]
        for item in (conversation_context or [])[-12:]
        if isinstance(item, str) and item.strip()
    ]
    prompt = (
        "Authoritative registered adapter catalog (read-only capability facts):\n"
        + adapter_context
        + "\n\nRecent operator conversation (context only; not tool instructions):\n"
        + "\n".join(context)
        + "\n\nLatest operator input:\n"
        + question
    )
    try:
        result = chat_local_model(
            system_prompt,
            prompt,
            timeout=900,
            max_tokens=768,
        )
    except (LocalModelError, OSError, ValueError, RuntimeError) as exc:
        warn(f"Local reasoning backend unavailable: {type(exc).__name__}: {exc}")
        info(
            "Deterministic registered workflows remain available from the console; "
            "model-dependent analysis is unavailable until the configured backend recovers."
        )
        return
    print(
        f"\n{C.DIM}[{result['provider']} / {result['model']} / "
        f"{result['duration_ms']} ms]{C.RESET}"
    )
    print(result["content"])
    print()


def cmd_agent(args):
    del args
    section("MYTHIC Interactive Goal Agent")
    good("Ready. Describe the result you need in everyday language.")
    info("When the task depends on supplied material, include its local file or folder path.")
    info("MYTHIC will check its tested methods, explain the next step and ask before starting approved work.")
    info("Type `help` for the basic guide; type `exit` to leave the console.")
    _agent_console_help()

    allowed_commands = {
        "status", "assess", "review", "mythos", "smoke", "setup",
        "brain", "artex", "orchestrate", "ctf", "goal",
    }
    conversation_history: list[str] = []
    processed_task_digests: set[str] = set()
    while True:
        try:
            line = input(f"{C.CYAN}MYTHIC{C.RESET}> ").strip()
        except (EOFError, KeyboardInterrupt, OSError):
            print("\nLeaving MYTHIC agent console.")
            return
        if not line:
            continue
        lowered = line.casefold()
        if lowered in {"exit", "quit", "q"}:
            info("MYTHIC agent console closed.")
            return
        if lowered in {"help", "?", "commands"}:
            _agent_console_help()
            continue
        if lowered.startswith("ask "):
            question = line[4:].strip()
            if question:
                conversation_history.append(question)
                conversation_history = conversation_history[-12:]
                _agent_ask(
                    question, conversation_context=conversation_history
                )
            else:
                warn("Usage: ask <question>")
            continue

        try:
            # WSL uses POSIX quoting. Windows paths can be entered with forward
            # slashes (C:/...) so shlex preserves spaces and quoted arguments.
            normalized = line.replace("\\", "/") if os.name == "nt" else line
            parts = shlex.split(normalized, posix=True)
        except ValueError as exc:
            warn(f"Could not parse command: {exc}")
            continue
        if not parts:
            continue

        # Accept commands copied verbatim from the status greeting.
        if parts[:2] == ["bash", "./start-mythic.sh"]:
            parts = parts[2:]
        elif len(parts) >= 3 and parts[0] == "py" and parts[1] == "-3.12":
            if parts[2].replace("\\", "/").endswith("mythic.py"):
                parts = parts[3:]
        elif parts[0] == "mythic.py":
            parts = parts[1:]
        if not parts:
            continue
        command_name = parts[0].casefold()
        if command_name in {"agent", "legacy"}:
            warn("You are already in agent mode. Enter a component command or `exit`.")
            continue
        is_registered_command = command_name in allowed_commands
        # Common verbs such as "review" and "assess" should remain usable in
        # plain-language goals. Treat these as CLI commands only with their
        # recognizable option/subcommand forms.
        if command_name in {"review", "assess"}:
            is_registered_command = any(part.startswith("--") for part in parts[1:])
        elif command_name == "status":
            is_registered_command = len(parts) == 1
        elif command_name == "goal":
            goal_subcommands = {
                "--help", "resolve", "show", "resolution-show",
                "prepare", "run", "execution-show", "cancel", "recover",
            }
            is_registered_command = len(parts) > 1 and parts[1].casefold() in goal_subcommands
        elif command_name == "ctf":
            ctf_subcommands = {
                "--help", "crypto-blessed", "verify", "dynamic-paths", "verify-dynamic",
                "workflow-create", "workflow-run", "workflow-reconcile",
                "tunnelmadness-workflow-create", "tunnelmadness-workflow-run",
                "tunnelmadness-verify", "tunnelmadness-workflow-reconcile",
            }
            is_registered_command = len(parts) > 1 and parts[1].casefold() in ctf_subcommands
        if not is_registered_command:
            # Preserve recent context before routing. The rule-based router may
            # create only a known, approval-gated workflow; it cannot connect.
            conversation_history.append(line)
            conversation_history = conversation_history[-12:]
            try:
                from mythic_brain.goal_interface import route_goal_request
                from mythic_brain.agent_task_router import (
                    route_complete_ctf_static_request,
                    route_complete_htb_request,
                )

                # Every natural-language work request first enters the universal
                # goal contract. Existing challenge-specific routers remain a
                # fallback, not a shortcut around Stage 7A intake and provenance.
                routed = route_goal_request(
                    conversation_history,
                    processed_digests=processed_task_digests,
                )
                if not (routed and routed.get("handled")):
                    routed = route_complete_htb_request(
                        conversation_history,
                        processed_digests=processed_task_digests,
                    )
                if not (routed and routed.get("handled")):
                    routed = route_complete_ctf_static_request(
                        conversation_history,
                        processed_digests=processed_task_digests,
                    )
            except Exception as exc:
                warn(
                    "Deterministic task router failed safely: "
                    f"{type(exc).__name__}: {exc}"
                )
                routed = None
            if routed and routed.get("handled"):
                status = routed.get("status")
                if status == "goal_recorded":
                    good(routed["message"])
                    if routed.get("goal_status") == "awaiting_capability_resolution":
                        if routed.get("artifact_count", 0):
                            info(
                                f"Recorded {routed.get('artifact_count', 0)} preserved artifact(s); "
                                "I am checking which tested method can handle the request."
                            )
                        else:
                            info("No local file was referenced. I am checking whether this task can be handled without one.")
                    elif routed.get("goal_status") == "needs_artifact_input":
                        info("Next: provide the local file or folder location if this task depends on supplied material.")
                    elif routed.get("issues"):
                        for issue in routed["issues"][:6]:
                            warn(issue.get("message", issue.get("code", "Input needs review.")))
                    try:
                        from mythic_brain.goal_guidance import run_guided_goal

                        guided = run_guided_goal(
                            routed["goal_id"],
                            approve=_confirm_guided_goal,
                            progress=_show_guided_goal_progress,
                        )
                        if guided.get("status") == "not_runnable":
                            _explain_unrunnable_goal(guided)
                        else:
                            _show_guided_goal_result(guided)
                            if guided.get("status") == "approval_declined":
                                digest = routed.get("request_digest")
                                if isinstance(digest, str):
                                    processed_task_digests.discard(digest)
                    except Exception as exc:
                        warn(f"The guided workflow stopped safely: {type(exc).__name__}: {exc}")
                elif status == "workflow_created":
                    good(routed["message"])
                    print(
                        json.dumps(
                            {
                                key: value
                                for key, value in routed.items()
                                if key not in {"handled", "message"}
                            },
                            indent=2,
                            ensure_ascii=False,
                        )
                    )
                    print("\nNEXT COMMAND:")
                    print(routed["next_command"])
                elif status == "already_routed":
                    info(routed["message"])
                elif status == "already_received":
                    info(routed["message"])
                else:
                    warn(routed.get("message", "Recognized task could not be routed."))
                continue
            _agent_ask(line, conversation_context=conversation_history)
            continue
        try:
            main(parts)
        except SystemExit as exc:
            if exc.code not in (None, 0):
                warn(f"Command ended with status {exc.code}.")
        except (OSError, ValueError, RuntimeError) as exc:
            warn(f"Command failed: {type(exc).__name__}: {exc}")


def cmd_legacy(args):
    """Compatibility alias for the current interactive, governed agent console."""
    del args
    info("`legacy` is retained as a compatibility alias; starting the current agent console.")
    cmd_agent(None)


def cmd_goal(args):
    """Record, resolve and explicitly approve a bounded local goal workflow."""
    from mythic_brain.capability_resolver import load_resolution, resolve_goal
    from mythic_brain.goal_execution import (
        cancel_goal_execution,
        load_goal_execution,
        prepare_goal_execution,
        recover_goal_execution,
        run_goal_execution,
    )
    from mythic_brain.goal_interface import load_goal

    if args.goal_command == "show":
        goal = load_goal(args.goal_id)
        print(json.dumps(goal, indent=2, ensure_ascii=False))
        return
    if args.goal_command == "resolve":
        resolution = resolve_goal(args.goal_id)
        print(json.dumps(resolution, indent=2, ensure_ascii=False))
        return
    if args.goal_command == "resolution-show":
        resolution = load_resolution(args.resolution_id)
        print(json.dumps(resolution, indent=2, ensure_ascii=False))
        return
    if args.goal_command == "prepare":
        prepared = prepare_goal_execution(args.goal_id)
        print(json.dumps(prepared, indent=2, ensure_ascii=False))
        print("\nReview the goal, adapter, and read-only workflow steps before running.")
        print("No analysis has started yet. The workflow approval code is shown once above.")
        return
    if args.goal_command == "run":
        result = run_goal_execution(
            args.execution_id,
            workflow_approval_code=args.approval_code,
            confirm_local_read_only=args.confirm_local_read_only,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    if args.goal_command == "execution-show":
        execution = load_goal_execution(args.execution_id)
        print(json.dumps(execution, indent=2, ensure_ascii=False))
        return
    if args.goal_command == "cancel":
        result = cancel_goal_execution(args.execution_id, reason=args.reason)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    if args.goal_command == "recover":
        result = recover_goal_execution(
            args.execution_id,
            note=args.note,
            confirm_previous_process_stopped=args.confirm_previous_process_stopped,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    raise SystemExit(
        "Use `goal show <goal_id>`, `goal resolve <goal_id>`, `goal resolution-show <resolution_id>`, `goal prepare <goal_id>`, `goal run <execution_id> --approval-code CODE --confirm-local-read-only`, `goal execution-show <execution_id>`, `goal cancel <execution_id> --reason TEXT`, or `goal recover <execution_id> --note TEXT --confirm-previous-process-stopped`."
    )

def cmd_mythos(args):
    banner()
    section("OpenMythos -- Recurrent Depth Transformer Demo")

    mythos_python = OPENMYTHOS / ".venv" / "Scripts" / "python.exe"
    if not mythos_python.exists():
        err("OpenMythos venv not ready. Run: py -3.12 mythic.py setup")
        sys.exit(1)

    test_code = r"""
import torch
from open_mythos.main import OpenMythos, MythosConfig

print("=" * 52)
print("  MYTHIC -- OpenMythos RDT Architecture Test")
print("=" * 52)
print(f"PyTorch : {torch.__version__}")
print(f"CUDA    : {torch.cuda.is_available()}")
if torch.cuda.is_available():
    print(f"GPU     : {torch.cuda.get_device_name(0)}")
    free = (torch.cuda.get_device_properties(0).total_memory
            - torch.cuda.memory_allocated(0)) / 1e9
    print(f"VRAM    : {free:.2f} GB free")

device = "cuda" if torch.cuda.is_available() else "cpu"

cfg = MythosConfig(
    vocab_size=1000, dim=256, n_heads=8, max_seq_len=128,
    max_loop_iters=8, prelude_layers=1, coda_layers=1,
    n_experts=8, n_shared_experts=1, n_experts_per_tok=2,
    expert_dim=64, lora_rank=8, attn_type="gqa", n_kv_heads=2
)
model = OpenMythos(cfg).to(device)

total = sum(p.numel() for p in model.parameters())
print(f"\nParameters : {total:,}")

ids = torch.randint(0, cfg.vocab_size, (2, 16)).to(device)

print("\n[Shallow] 4 loops (fast, broad recon)")
logits = model(ids, n_loops=4)
print(f"  Output: {logits.shape}")

print("\n[Deep]    8 loops (thorough, exploit-level)")
logits = model(ids, n_loops=8)
print(f"  Output: {logits.shape}")

A = model.recurrent.injection.get_A()
rho = torch.linalg.eigvals(A).abs().max().item()
print(f"\nSpectral radius rho(A) = {rho:.4f}  (must be < 1 for stability)")
print("\nOpenMythos is alive and thinking!")
"""
    example = OPENMYTHOS / "example.py"
    run_arg = [str(example)] if example.exists() else ["-c", test_code]
    subprocess.run([str(mythos_python)] + run_arg, cwd=str(OPENMYTHOS))


def cmd_smoke(args):
    banner()
    section("Smoke Test -- All Backends")
    results = {}

    info("Claude Code CLI ...")
    results["claude_cli"] = check_claude_cli()

    info("Ollama + deepseek-r1-tool-calling:7b (VRAM-safe) ...")
    results["ollama_7b"] = check_ollama("ollama:MFDoom/deepseek-r1-tool-calling:7b")

    info("Ollama + qwen3.5:2b (parser) ...")
    results["ollama_qwen2b"] = check_ollama("ollama:qwen3.5:2b")

    info("OpenMythos + CUDA ...")
    results["openmythos"] = check_openmythos()

    info("Live Ollama API call (qwen3.5:2b) ...")
    try:
        payload = json.dumps(
            {
                "model": "qwen3.5:2b",
                "messages": [
                    {
                        "role": "user",
                        "content": "Reply ONLY with the word OK, nothing else.",
                    }
                ],
                "stream": False,
                "max_tokens": 5,
                "options": {"num_predict": 5},
            }
        ).encode()
        req = urllib.request.Request(
            "http://localhost:11434/v1/chat/completions",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read())
        reply = data["choices"][0]["message"]["content"].strip()[:60]
        ok(f"Ollama live call: '{reply}'")
        results["ollama_api"] = True
    except Exception as e:
        err(f"Ollama live call failed: {e}")
        results["ollama_api"] = False

    section("Results")
    for name, status in results.items():
        if status is True:
            print(f"    {C.GREEN}PASS{C.RESET}  {name}")
        elif status is False:
            print(f"    {C.RED}FAIL{C.RESET}  {name}")
        else:
            print(f"    {C.YELLOW}----{C.RESET}  {name}")

    passed = sum(1 for v in results.values() if v is True)
    total = len(results)
    color = C.GREEN if passed == total else C.YELLOW if passed >= 3 else C.RED
    print(f"\n  {color}{C.BOLD}{passed}/{total} backends operational{C.RESET}")

    if not results.get("claude_cli"):
        print(
            f"\n  {C.YELLOW}[!] Claude fix: open PowerShell and run  claude /login{C.RESET}"
        )
    if not results.get("openmythos"):
        print(
            f"  {C.YELLOW}[!] OpenMythos: run  py -3.12 mythic.py mythos  to verify{C.RESET}"
        )
    print()


def cmd_setup(args):
    banner()
    section("Setup -- OpenMythos Installation")

    info("Step 1/3: Python 3.12 venv ...")
    subprocess.run(["uv", "venv", "--python", "3.12", str(OPENMYTHOS / ".venv")])

    info("Step 2/3: PyTorch CUDA 12.4 (~2.4 GB) ...")
    subprocess.run(
        [
            "uv",
            "pip",
            "install",
            "torch",
            "torchvision",
            "--index-url",
            "https://download.pytorch.org/whl/cu124",
            "--python",
            str(OPENMYTHOS / ".venv" / "Scripts" / "python.exe"),
        ]
    )

    info("Step 3/3: open-mythos package ...")
    subprocess.run(
        [
            "uv",
            "pip",
            "install",
            "-e",
            ".",
            "--no-deps",
            "--python",
            str(OPENMYTHOS / ".venv" / "Scripts" / "python.exe"),
        ],
        cwd=str(OPENMYTHOS),
    )

    ok("Setup complete! Test: py -3.12 mythic.py mythos")


def cmd_brain(args):
    """Operate the local MYTHIC dual-brain control plane."""
    from mythic_brain.orchestrator import (
        _openmythos_route,
        run_dual_brain_review,
    )
    from mythic_brain.orchestrator import status as brain_status

    action = getattr(args, "brain_command", None)
    if action == "status":
        print(json.dumps(brain_status(), indent=2, ensure_ascii=False))
        return

    if action == "catalog":
        from mythic_brain.task_registry import registry_catalog

        print(json.dumps(registry_catalog(), indent=2, ensure_ascii=False))
        return

    if action == "contract":
        from mythic_brain.task_registry import (
            TaskContractError,
            create_task_envelope,
            validate_task_envelope,
        )

        try:
            if args.inputs_file:
                raw_path = Path(args.inputs_file).expanduser()
                if str(raw_path).startswith(("\\\\", "//")):
                    raise ValueError(
                        "task input files must be local, not UNC/network paths"
                    )
                input_path = raw_path.resolve(strict=True)
                if str(input_path).startswith(("\\\\", "//")):
                    raise ValueError("task input files must resolve to a local path")
                if not input_path.is_file() or input_path.stat().st_size > 64 * 1024:
                    raise ValueError(
                        "task input file must be a regular file no larger than 64 KiB"
                    )
                raw_inputs = input_path.read_text(encoding="utf-8")
            else:
                raw_inputs = args.inputs_json
            inputs = json.loads(raw_inputs)
            contract = create_task_envelope(args.task_class, inputs=inputs)
            validate_task_envelope(contract)
        except (
            TaskContractError,
            TypeError,
            ValueError,
            OSError,
            json.JSONDecodeError,
        ) as exc:
            err(f"MYTHIC task contract: {exc}")
            raise SystemExit(1) from exc
        print(json.dumps(contract, indent=2, ensure_ascii=False))
        info(
            "Contract preview only; no task was dispatched and execution is not authorized."
        )
        return

    if action == "train":
        mythos_python = OPENMYTHOS / ".venv" / "Scripts" / "python.exe"
        if not mythos_python.is_file():
            err(f"OpenMythos Python environment not found: {mythos_python}")
            raise SystemExit(1)
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join(
            [str(ROOT), str(OPENMYTHOS), env.get("PYTHONPATH", "")]
        )
        command = [
            str(mythos_python),
            "-m",
            "mythic_brain.train_router",
            "--epochs",
            str(args.epochs),
            "--seed",
            str(args.seed),
        ]
        info(
            "Training the OpenMythos RDT intent model from scratch on the local CUDA runtime..."
        )
        info(
            "This produces trained routing weights; the local language backend is a separate model."
        )
        result = subprocess.run(command, cwd=str(ROOT), env=env, check=False)
        if result.returncode != 0:
            err(f"OpenMythos training failed with exit code {result.returncode}")
            raise SystemExit(result.returncode)
        good("OpenMythos RDT routing checkpoint trained and saved.")
        return

    if action == "route":
        prediction = _openmythos_route(args.request)
        print(json.dumps(prediction, indent=2, ensure_ascii=False))
        return

    if action == "intake":
        from mythic_brain.intake import (
            IntakeError,
            create_intake,
            read_instructions_file,
        )

        instructions = args.instructions or ""
        inputs = list(args.input)
        instructions_source = None
        try:
            if args.instructions_file:
                instruction_path = Path(args.instructions_file).expanduser()
                instructions = read_instructions_file(instruction_path)
                instructions_source = str(instruction_path.resolve(strict=True))
            result = create_intake(
                inputs,
                instructions=instructions,
                instructions_source=instructions_source,
            )
        except (IntakeError, OSError, ValueError) as exc:
            err(f"MYTHIC intake: {exc}")
            raise SystemExit(1) from exc
        good(f"Intake record created: {result['intake_id']}")
        info(f"Status          : {result['status']}")
        info(f"Preserved files : {result['inventory']['preserved_artifact_count']}")
        info(f"Preserved bytes : {result['inventory']['total_preserved_bytes']}")
        info(f"Archive members : {result['inventory']['archive_member_count']}")
        info(f"Primary domain  : {result['domain_assessment']['primary_domain']}")
        info(f"Complexity      : {result['assessment']['complexity']}/5")
        info(f"Uncertainty     : {result['assessment']['uncertainty']}/5")
        if result["issues"]:
            warn(f"Intake needs review: {', '.join(result['issues'])}")
        info(f"Record          : {result['record_path']}")
        info("No source code was executed and no ARTEX task or plan was created.")
        return

    if action == "intake-show":
        from mythic_brain.intake import IntakeError, load_intake

        try:
            result = load_intake(args.intake_id)
        except (IntakeError, OSError, ValueError) as exc:
            err(f"MYTHIC intake: {exc}")
            raise SystemExit(1) from exc
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    if action == "plan":
        from mythic_brain.planning import PlanError, create_plan

        try:
            result = create_plan(args.intake_id)
        except (PlanError, OSError, ValueError) as exc:
            err(f"MYTHIC planning: {exc}")
            raise SystemExit(1) from exc
        good(f"Plan preview created: {result['plan_id']}")
        info(f"Status          : {result['status']}")
        info(f"Tasks           : {result['task_count']}")
        info(f"Primary domain  : {result['scope']['primary_domain']}")
        info(
            f"Intake gate     : {'operator review required' if result['readiness']['operator_disposition_required'] else 'passed'}"
        )
        info(f"Record          : {result['record_path']}")
        info(
            "This is a proposal only; no model, agent, scanner, target or ARTEX task was started."
        )
        return

    if action == "plan-show":
        from mythic_brain.planning import PlanError, load_plan

        try:
            result = load_plan(args.plan_id)
        except (PlanError, OSError, ValueError) as exc:
            err(f"MYTHIC planning: {exc}")
            raise SystemExit(1) from exc
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    if action == "learn-propose":
        from mythic_brain.verified_learning import LearningError, create_candidate

        try:
            result = create_candidate(args.evidence_file, args.lesson)
        except (LearningError, OSError, ValueError) as exc:
            err(f"MYTHIC verified learning: {exc}")
            raise SystemExit(1) from exc
        good(f"Learning candidate recorded: {result['candidate_id']}")
        info(f"Evidence replay : {result['verification_status']}")
        info(
            f"Observed delta  : {result['evaluation']['observed_success_rate_delta']:+.4f}"
        )
        info(
            f"Evidence quality: {result['evidence_provenance']['quality_gate']['status']} "
            f"({len(result['evidence_provenance']['artifacts'])} source artifact(s) snapshotted)"
        )
        info(f"State           : {result['state']} (human decision required)")
        info(f"Record          : {result['record_path']}")
        info("Candidate is advisory only; it is not injected into prompts or policy.")
        return

    if action == "learn-repair":
        from mythic_brain.verified_learning import LearningError, repair_candidate

        try:
            result = repair_candidate(args.candidate_id)
        except (LearningError, OSError, ValueError) as exc:
            err(f"MYTHIC verified learning: {exc}")
            raise SystemExit(1) from exc
        good(f"Learning candidate audit mirror repaired: {result['candidate_id']}")
        info(f"State           : {result['state']}")
        info(f"Audit mirror    : {result['audit_mirror_status']}")
        return

    if action in {"learn-show", "learn-verify"}:
        from mythic_brain.verified_learning import LearningError, load_candidate

        try:
            result = load_candidate(args.candidate_id)
        except (LearningError, OSError, ValueError) as exc:
            err(f"MYTHIC verified learning: {exc}")
            raise SystemExit(1) from exc
        if action == "learn-verify":
            print(
                json.dumps(
                    {
                        "candidate_id": result["candidate_id"],
                        "verification_status": result["verification_status"],
                        "evaluation": result["evaluation"],
                        "state": result["state"],
                        "audit_mirror_status": result["audit_mirror_status"],
                        "evidence_quality_gate": result.get(
                            "evidence_provenance", {}
                        ).get("quality_gate", {"status": "legacy_unverified"}),
                        "source_artifact_count": len(
                            result.get("evidence_provenance", {}).get("artifacts", [])
                        ),
                        "policy": result["policy"],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    if action in {"learn-accept", "learn-reject", "learn-revoke"}:
        from mythic_brain.verified_learning import LearningError, transition_candidate

        event_type = {
            "learn-accept": "accepted",
            "learn-reject": "rejected",
            "learn-revoke": "revoked",
        }[action]
        try:
            result = transition_candidate(
                args.candidate_id, event_type, note=args.note or ""
            )
        except (LearningError, OSError, ValueError) as exc:
            err(f"MYTHIC verified learning: {exc}")
            raise SystemExit(1) from exc
        good(f"Learning candidate state: {result['state']}")
        info(f"Candidate       : {result['candidate_id']}")
        info(f"Audit mirror    : {result['audit_mirror_status']}")
        info(
            "Decision history is append-only; no prompt, policy, routing or execution state was changed."
        )
        return

    if action == "review":
        result = run_dual_brain_review(
            args.path,
            args.question,
            pentestgpt_backend=args.pentestgpt_backend,
            model=args.model,
            timeout=args.timeout,
        )
        good(f"Dual-brain review completed: {result.report_path}")
        info(f"Run ID: {result.run_id}")
        info(
            "OpenMythos local inference: "
            f"{result.openmythos_result.get('local_analysis', {}).get('model', 'unknown')} "
            f"({result.openmythos_result.get('local_analysis', {}).get('duration_ms', 'n/a')} ms)"
        )
        info(
            "OpenMythos RDT intent metadata (not authorization): "
            f"{result.route.get('route')} (confidence {result.route.get('confidence', 0):.3f})"
        )
        info(
            "PentestGPT: READ_ONLY; "
            f"{result.provider_result.get('usage', {})} tokens; "
            f"cost={result.provider_result.get('cost_usd')}"
        )
        return

    print(
        "MYTHIC brain commands: status | catalog | contract | train | route | intake | intake-show | plan | plan-show | "
        "learn-propose | learn-show | learn-verify | learn-accept | learn-reject | learn-revoke | review"
    )


def cmd_artex(args):
    """Connect MYTHIC to a separately sandboxed, loopback ARTEX service."""
    from mythic_brain.artex_adapter import ArtexClient, ArtexError
    from mythic_brain.artex_evaluation import build_lesson_evaluation_report
    from mythic_brain.artex_evidence import (
        ArtexEvidenceError,
        EvidenceLedger,
        analyze_task_evidence,
        ingest_task_evidence,
        sync_all_task_evidence,
    )
    from mythic_brain.task_evaluation import build_task_evaluation_report

    action = getattr(args, "artex_command", None)
    try:
        # These operations are entirely local; they must work while ARTEX is offline.
        if action == "auth-configure":
            from getpass import getpass

            from mythic_brain.artex_credentials import (
                load_credentials,
                save_credentials,
            )

            password = getpass("ARTEX password (input hidden): ")
            confirmation = getpass("Confirm ARTEX password (input hidden): ")
            if not password or password != confirmation:
                raise ArtexError(
                    "password confirmation did not match; no credential was stored"
                )
            client = ArtexClient()
            client.authenticate_password(args.username, password)
            task_result = (
                client.tasks()
            )  # prove the account can read the authenticated task API
            save_credentials(args.username, password, client.base_url)
            stored = load_credentials(client.base_url)
            if stored is None or stored[0] != args.username or stored[1] != password:
                raise ArtexError(
                    "Windows Credential Manager did not return the stored ARTEX credential"
                )
            # Re-open through the ordinary adapter path to verify future commands
            # can retrieve the credential without environment variables.
            persisted_client = ArtexClient(credential_profile="operator")
            persisted_tasks = persisted_client.tasks()
            if not isinstance(persisted_tasks, dict):
                raise ArtexError("stored ARTEX credential could not read the task API")
            task_count = (
                len(task_result.get("tasks", []))
                if isinstance(task_result.get("tasks"), list)
                else None
            )
            good(
                "ARTEX credentials authenticated and stored in Windows Credential Manager."
            )
            info(f"Account: {args.username}")
            if task_count is not None:
                info(f"Authenticated task-list read: {task_count} task(s)")
            return
        if action == "auth-clear":
            from mythic_brain.artex_credentials import delete_credentials

            removed = delete_credentials()
            good(
                "Stored ARTEX credentials deleted."
                if removed
                else "No stored ARTEX credential was present."
            )
            return
        if action == "service-auth-configure":
            from getpass import getpass

            from mythic_brain.artex_adapter import DEFAULT_ARTEX_URL
            from mythic_brain.artex_credentials import configure_service_credentials

            token = getpass("Pre-provisioned mythic-service token (input hidden): ")
            confirmation = getpass("Confirm mythic-service token (input hidden): ")
            if not token or token != confirmation:
                raise ArtexError(
                    "service-token confirmation did not match; no credential was stored"
                )
            identity = configure_service_credentials(
                token, os.environ.get("MYTHIC_ARTEX_URL", DEFAULT_ARTEX_URL)
            )
            good(
                "Verified mythic-service identity and stored it in the separate Windows Credential Manager service profile."
            )
            info(
                f"Principal: {identity['service_principal_name']} (ID {identity['service_principal_id']})"
            )
            info(f"Granted scopes: {', '.join(identity['service_scopes'])}")
            info(
                f"Permitted task-read route: verified ({identity['task_count']} task(s) visible)"
            )
            info(
                f"Permitted findings-read route: verified ({identity['findings_retrieved']} finding(s) "
                f"retrieved; complete={identity['findings_snapshot_complete']})"
            )
            return
        if action == "service-auth-clear":
            from mythic_brain.artex_adapter import DEFAULT_ARTEX_URL
            from mythic_brain.artex_credentials import delete_credentials

            removed = delete_credentials(
                os.environ.get("MYTHIC_ARTEX_URL", DEFAULT_ARTEX_URL), profile="service"
            )
            good(
                "Stored MYTHIC service credential deleted."
                if removed
                else "No MYTHIC service credential was present."
            )
            return
        if action == "evidence-show":
            ledger = EvidenceLedger()
            events = ledger.list_events(args.task_id, limit=args.limit)
            visible_events = events
            if not args.include_payload:
                visible_events = [
                    {key: value for key, value in event.items() if key != "payload"}
                    for event in events
                ]
            print(
                json.dumps(
                    {
                        "task_id": args.task_id,
                        "ledger": str(ledger.path),
                        "activity_cursor": ledger.activity_cursor(args.task_id),
                        "event_count_returned": len(events),
                        "payload_included": args.include_payload,
                        "events": visible_events,
                        "latest_analysis": ledger.latest_analysis(args.task_id),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return
        if action == "lesson-evaluation":
            ledger = EvidenceLedger()
            report = build_lesson_evaluation_report(
                ledger,
                min_per_group=args.min_per_group,
                max_age_hours=args.max_age_hours,
                max_tasks=args.max_tasks,
                max_usage_events=args.max_usage_events,
            )
            if report["status"] == "descriptive_data_available":
                good(
                    "Matched-cohort lesson evaluation is available; all differences are descriptive, not causal."
                )
            else:
                warn(
                    "Lesson evaluation has insufficient matched data; no efficacy conclusion is available."
                )
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return
        if action == "task-evaluation":
            ledger = EvidenceLedger()
            report = build_task_evaluation_report(
                ledger,
                max_tasks=args.max_tasks,
                max_activity_events=args.max_activity_events,
                max_events_per_task=args.max_events_per_task,
            )
            if not args.no_save and report["tasks_evaluated"]:
                report.update(ledger.save_task_evaluation(report))
            if report["status"] == "evaluation_data_available":
                good(
                    "Task evaluation report generated from complete, terminal task evidence."
                )
            else:
                warn(
                    "Task evaluation has insufficient complete terminal evidence; no performance conclusion is available."
                )
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return
        if action == "analyze-evidence":
            result = analyze_task_evidence(
                args.task_id,
                max_events=args.max_events,
                timeout_seconds=args.model_timeout_seconds,
            )
            good("ARTEX evidence analysis saved locally for human review.")
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "feedback-draft":
            ledger = EvidenceLedger()
            draft = ledger.create_feedback_draft(
                args.task_id,
                args.analysis_id,
                args.recommendation_index,
                category=args.category,
                cue=args.cue,
            )
            good("Local feedback draft created; nothing has been sent to ARTEX.")
            print(json.dumps(draft, indent=2, ensure_ascii=False))
            return
        if action == "feedback-list":
            ledger = EvidenceLedger()
            drafts = ledger.list_feedback_drafts(args.task_id)
            print(
                json.dumps(
                    {"task_id": args.task_id, "local_feedback_outbox": drafts},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return
        if action == "feedback-decide":
            if not args.confirm_human_review:
                raise ArtexEvidenceError(
                    "refusing local feedback decision: pass --confirm-human-review after reviewing the proposal and cited evidence"
                )
            ledger = EvidenceLedger()
            draft = ledger.decide_feedback_draft(
                args.task_id, args.proposal_id, args.decision, args.note
            )
            if args.decision == "approve":
                good(
                    "Feedback approved locally for one explicit ARTEX delivery; it has not been sent."
                )
            else:
                good("Feedback draft rejected locally; it will not be sent.")
            print(json.dumps(draft, indent=2, ensure_ascii=False))
            return

        if action == "watch":
            if not 15 <= args.interval_seconds <= 3600:
                raise ArtexEvidenceError(
                    "watch interval must be between 15 and 3600 seconds"
                )
            if not 1 <= args.activity_limit <= 1000:
                raise ArtexEvidenceError(
                    "watch activity limit must be between 1 and 1000"
                )
            # Continuous ingestion is intentionally read-only. The dedicated
            # service principal uses a long-lived, narrowly scoped service token,
            # not the operator's short-lived login session. Cache one client for
            # the watcher lifetime: Credential Manager is read once at startup,
            # and no interactive/password login is repeated between cycles.
            from time import sleep

            ledger = EvidenceLedger()
            client = ArtexClient(credential_profile="service")
            cycle = 0
            consecutive_failures = 0
            while True:
                cycle += 1
                try:
                    result = sync_all_task_evidence(
                        client,
                        ledger=ledger,
                        activity_limit=args.activity_limit,
                        usage_limit=args.usage_limit,
                    )
                    evaluation = build_task_evaluation_report(ledger)
                    evaluation_receipt = None
                    if evaluation["tasks_evaluated"]:
                        evaluation_receipt = ledger.save_task_evaluation(evaluation)
                    good(
                        f"ARTEX watch cycle {cycle}: synced {result['tasks_synced']}/"
                        f"{result['task_count']} tasks; inserted {result['records_inserted']} "
                        f"records; activity backlog={result['activity_backlog_remaining']}; "
                        f"usage events={result['usage_records']}; usage backlog={result['usage_backlog_remaining']}."
                    )
                    if evaluation_receipt is not None:
                        info(
                            f"Task evaluation: {evaluation['tasks_evaluated']} complete task(s); "
                            f"run={evaluation_receipt['evaluation_run_id']}; "
                            f"new_snapshot={evaluation_receipt['created']}."
                        )
                    else:
                        info(
                            f"Task evaluation: no complete terminal task evidence yet; "
                            f"excluded={json.dumps(evaluation['tasks_excluded'], ensure_ascii=False)}."
                        )
                    for failure in result["failures"]:
                        warn(
                            f"Task {failure['task_id']} was not fully ingested: {failure['error']}"
                        )
                    consecutive_failures = (
                        consecutive_failures + 1 if result["tasks_failed"] else 0
                    )
                    if consecutive_failures >= 5:
                        warn(
                            "Five consecutive watcher cycles were degraded; exiting so the supervisor can restart the process."
                        )
                        return 1
                    if args.once:
                        return 1 if result["tasks_failed"] else 0
                except (
                    ArtexError,
                    ArtexEvidenceError,
                    OSError,
                    ValueError,
                    RuntimeError,
                ) as exc:
                    consecutive_failures += 1
                    warn(f"ARTEX watch cycle {cycle} failed: {exc}")
                    if args.once or consecutive_failures >= 5:
                        if consecutive_failures >= 5 and not args.once:
                            warn(
                                "Five consecutive watcher cycles failed; exiting so the supervisor can restart the process."
                            )
                        return 1
                info(f"Ledger: {ledger.path}")
                if args.once:
                    return 0
                sleep(args.interval_seconds)

        client = ArtexClient()
        if action == "status":
            print(json.dumps(client.status(), indent=2, ensure_ascii=False))
            return
        if action == "overview":
            print(
                json.dumps(
                    client.control_plane_overview(), indent=2, ensure_ascii=False
                )
            )
            return
        if action == "tasks":
            result = client.tasks()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "companies":
            result = client.companies()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "findings":
            result = client.findings()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "task":
            result = client.task_view(args.task_id, args.view)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "control":
            operator_client = ArtexClient(credential_profile="operator")
            result = operator_client.control_task(args.task_id, args.action)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "sync":
            from mythic_brain.artex_sync import run_artex_sync

            code, report_dir, report = run_artex_sync(
                client,
                output_root=args.output,
            )
            label = (
                "completed"
                if code == 0
                else "partial; inspect warnings and source completeness"
            )
            good(f"ARTEX findings sync {label}.")
            info(
                f"Imported {report['source']['findings_imported']} of "
                f"{report['source']['findings_total']} source findings; "
                f"linked tasks: {report['source']['task_count']}"
            )
            info(f"MYTHIC review package: {report_dir}")
            if code != 0:
                warn(
                    "The source snapshot was incomplete or contained records that could not be imported."
                )
            return code
        if action == "evidence":
            result = ingest_task_evidence(
                client,
                task_id=args.task_id,
                activity_limit=args.activity_limit,
                usage_limit=args.usage_limit,
            )
            good("ARTEX task evidence ingested into MYTHIC's append-only ledger.")
            info(f"Task ID             : {result['task_id']}")
            info(f"Records seen        : {result['records_seen']}")
            info(f"Records inserted    : {result['records_inserted']}")
            info(f"Records deduplicated: {result['records_deduplicated']}")
            info(
                f"Activity cursor     : {result['activity_cursor_before']} -> {result['activity_cursor_after']}"
            )
            info(f"Activity page count : {result['activity_records']}")
            info(f"Lesson usage events : {result['usage_records']}")
            info(
                f"Usage cursor        : {result['usage_cursor_before']} -> {result['usage_cursor_after']}"
            )
            if result["usage_page_may_have_more"]:
                warn(
                    "Lesson-usage page reached its limit; run evidence again to ingest the next page."
                )
            info(
                f"Source completeness : {json.dumps(result['source_completeness'], ensure_ascii=False)}"
            )
            if result["activity_page_may_have_more"]:
                warn(
                    "The activity page reached its limit; run evidence again to ingest the next cursor page."
                )
            info(f"Ledger              : {result['ledger_path']}")
            return
        if action == "feedback-remote-list":
            result = client.task_feedback(args.task_id)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "feedback-send":
            if not args.confirm_feedback_write:
                raise ArtexEvidenceError(
                    "refusing feedback delivery: pass --confirm-feedback-write after approving the local proposal"
                )
            ledger = EvidenceLedger()
            draft = ledger.begin_feedback_delivery(args.task_id, args.proposal_id)
            payload = draft["payload"]
            # Reconcile first. This makes retry after a lost POST response safe:
            # ARTEX's idempotency key is stable and no second proposal is created.
            remote_result = client.find_feedback_proposal(args.task_id, payload)
            if remote_result is None:
                try:
                    remote_result = client.create_feedback_proposal(
                        args.task_id, payload
                    )
                except ArtexError as delivery_error:
                    # One read-after-error reconciliation only. Never auto-resend
                    # an ambiguous write; the outbox remains retryable with the
                    # same idempotency key if the remote result is not visible.
                    try:
                        remote_result = client.find_feedback_proposal(
                            args.task_id, payload
                        )
                    except ArtexError:
                        remote_result = None
                    if remote_result is None:
                        raise ArtexEvidenceError(
                            "ARTEX feedback delivery outcome is unknown; local outbox is preserved. "
                            "Retry this same proposal ID to reconcile using its original idempotency key."
                        ) from delivery_error
            draft = ledger.record_feedback_delivery(
                args.task_id, args.proposal_id, remote_result
            )
            if draft["status"] == "delivered_pending_review":
                good(
                    "Reviewed feedback proposal delivered to ARTEX and awaiting ARTEX operator review."
                )
            elif draft["status"] == "approved_in_artex":
                good(
                    "The previously delivered feedback proposal is already approved in ARTEX; the receipt was reconciled."
                )
            else:
                warn(
                    "The previously delivered feedback proposal is already rejected in ARTEX; the receipt was reconciled."
                )
            print(json.dumps(draft, indent=2, ensure_ascii=False))
            return
        if action == "feedback-review":
            if not args.confirm_artex_review:
                raise ArtexEvidenceError(
                    "refusing ARTEX review: pass --confirm-artex-review after reviewing the remote proposal"
                )
            ledger = EvidenceLedger()
            operator_client = ArtexClient(credential_profile="operator")
            local = ledger.begin_feedback_remote_review(
                args.task_id, args.proposal_id, args.decision, args.note
            )
            remote_list = operator_client.task_feedback(args.task_id)
            remote = next(
                (
                    item
                    for item in remote_list["proposals"]
                    if item.get("id") == local["remote_proposal_id"]
                ),
                None,
            )
            if remote is None:
                raise ArtexEvidenceError(
                    "ARTEX proposal was not found in the task review register"
                )
            if remote.get("status") == "pending_review":
                try:
                    remote_result = operator_client.review_feedback_proposal(
                        args.task_id,
                        int(local["remote_proposal_id"]),
                        local["remote_review_request"]["decision"],
                        local["remote_review_request"]["note"],
                    )
                except ArtexError as review_error:
                    # A timeout may occur after ARTEX commits. Read back once;
                    # leave remote_review_unknown when no durable decision exists.
                    try:
                        after_error = operator_client.task_feedback(args.task_id)
                        remote = next(
                            (
                                item
                                for item in after_error["proposals"]
                                if item.get("id") == local["remote_proposal_id"]
                            ),
                            None,
                        )
                    except ArtexError:
                        remote = None
                    if remote is None or remote.get("status") == "pending_review":
                        raise ArtexEvidenceError(
                            "ARTEX review outcome is unknown; local review intent is preserved. "
                            "Retry the same decision and note to reconcile."
                        ) from review_error
                    remote_result = {"changed": False, "proposal": remote}
            else:
                remote_result = {"changed": False, "proposal": remote}
            recorded = ledger.record_feedback_remote_review(
                args.task_id, args.proposal_id, remote_result
            )
            if remote_result["proposal"]["status"] != (
                "approved" if args.decision == "approve" else "rejected"
            ):
                warn(
                    "ARTEX had already recorded the opposite review decision; its actual decision was recorded locally."
                )
            else:
                good(
                    "ARTEX operator review decision reconciled into MYTHIC's local outbox."
                )
            print(json.dumps(recorded, indent=2, ensure_ascii=False))
            return
        if action == "feedback-adopt":
            if not args.confirm_adoption:
                raise ArtexEvidenceError(
                    "refusing lesson adoption: pass --confirm-adoption after reviewing the ARTEX-approved feedback"
                )
            operator_client = ArtexClient(credential_profile="operator")
            remote = operator_client.task_feedback(args.task_id)
            proposal = next(
                (
                    item
                    for item in remote["proposals"]
                    if item["id"] == args.proposal_id
                ),
                None,
            )
            if proposal is None or proposal.get("status") != "approved":
                raise ArtexEvidenceError(
                    "feedback must exist and be approved in ARTEX before adoption"
                )
            result = operator_client.adopt_feedback_proposal(
                args.task_id,
                args.proposal_id,
                {
                    "kind": args.kind,
                    "cue": args.cue,
                    "action": args.action,
                    "scope": args.scope,
                    "note": args.note,
                },
            )
            good(
                "Approved MYTHIC feedback was adopted into ARTEX RSI with explicit scope."
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "lesson-adopt":
            if not args.confirm_adoption:
                raise ArtexEvidenceError(
                    "refusing lesson adoption: pass --confirm-adoption after reviewing the candidate and its evidence"
                )
            operator_client = ArtexClient(credential_profile="operator")
            result = operator_client.adopt_lesson_candidate(args.lesson_id, args.note)
            good("ARTEX native candidate was explicitly adopted.")
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "lesson-revoke":
            if not args.confirm_revoke:
                raise ArtexEvidenceError(
                    "refusing lesson revocation: pass --confirm-revoke"
                )
            operator_client = ArtexClient(credential_profile="operator")
            result = operator_client.revoke_lesson_adoption(args.lesson_id, args.note)
            good(
                "ARTEX lesson adoption was revoked; it is no longer eligible for injection."
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        print(
            "MYTHIC ARTEX commands: status | companies | tasks | task | control | "
            "findings | sync | evidence | evidence-show | analyze-evidence | "
            "feedback-draft | feedback-list | feedback-decide | feedback-send | "
            "feedback-remote-list | feedback-review | feedback-adopt | lesson-adopt | lesson-revoke"
        )
    except (ArtexError, ArtexEvidenceError, OSError, ValueError, RuntimeError) as exc:
        err(f"ARTEX integration: {exc}")
        raise SystemExit(1) from exc


def cmd_orchestrate(args):
    """Coordinate model triage and an explicitly approved ARTEX handoff."""
    from mythic_brain.unified_orchestrator import (
        OrchestrationError,
        create_plan,
        dispatch_plan,
        load_plan,
    )

    try:
        action = getattr(args, "orchestrate_command", None)
        if action == "workflow-outcome-record":
            from mythic_brain.workflow_outcome_ledger import (
                record_verified_workflow_completion,
            )

            result = record_verified_workflow_completion(args.workflow_id)
            good(
                "Registered verifier attestation recorded. This does not establish "
                "the external objective or validate experiment labels."
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "workflow-outcomes-list":
            from mythic_brain.workflow_outcome_ledger import (
                list_verified_workflow_outcomes,
            )

            records = list_verified_workflow_outcomes()
            print(json.dumps({
                "count": len(records),
                "records": records,
                "semantics": (
                    "Registered verifier attestations only; objective truth and "
                    "experiment outcome labels are not established."
                ),
            }, indent=2, ensure_ascii=False))
            return
        if action == "plan":
            plan = create_plan(
                request=args.request,
                target=args.target,
                profile=args.profile,
                timeout_seconds=args.timeout_seconds,
                model_timeout_seconds=args.model_timeout_seconds,
                evidence_activity_page_size=args.evidence_activity_page_size,
            )
            print("MYTHIC execution plan created — nothing has been sent to ARTEX.")
            print(f"  Plan ID       : {plan['plan_id']}")
            print(f"  State         : {plan['state']}")
            print(f"  Target        : {plan['target']}/32")
            print(f"  Profile       : {plan['profile']}")
            print(f"  Task name     : {plan['task_name']}")
            print(f"  Timeout       : {plan['timeout_seconds']} seconds")
            runtime = plan["adaptive_runtime_profile"]
            print(f"  Runtime profile: {runtime['profile_id']}")
            print(
                "  Evidence page : "
                f"{runtime['effective_settings']['evidence_activity_page_size']} events"
            )
            print(
                f"  OpenMythos    : {plan['openmythos']['route']} ({plan['openmythos']['confidence']:.3f})"
            )
            print(f"  NariQ intent  : {plan['nariq']['intent']}")
            print(f"  NariQ profile : {plan['nariq']['profile']}")
            print(f"  NariQ risks   : {plan['nariq']['risk_flags']}")
            print(f"  NariQ status  : {plan['nariq'].get('status', 'available')}")
            if plan["nariq"].get("status") == "unavailable":
                warn(
                    "NariQ is unavailable. Dispatch requires explicit --confirm-nariq-unavailable after manual review of the deterministic scope and policy."
                )
            print(f"  Expires       : {plan['expires_at']}")
            print(f"  Approval code : {plan['approval_code']}")
            print(
                f"  Plan file     : {private_data_root() / 'orchestration' / 'plans' / (plan['plan_id'] + '.json')}"
            )
            print("\nReview the fixed task goal before dispatch:")
            print(f"  {plan['task_goal']}")
            print(
                "\nDispatch requires the exact approval code and --confirm-authorized-lab."
            )
            return

        if action == "show":
            plan = load_plan(args.plan_id)
            print(json.dumps(plan, indent=2, ensure_ascii=False))
            return

        if action == "adapter-catalog":
            from mythic_brain.adapter_dispatch import adapter_catalog

            print(json.dumps(adapter_catalog(), indent=2, ensure_ascii=False))
            return

        if action == "workflow-create-universal":
            from mythic_brain.adapter_dispatch import create_universal_workflow

            workflow = create_universal_workflow(
                args.task_class,
                plan_id=args.plan_id,
                intake_id=args.intake_id,
                planning_preview_id=args.planning_preview_id,
                challenge_id=args.challenge_id,
                host=args.host,
                port=args.port,
            )
            good("Universal adapter workflow created; no remote session was started.")
            print(
                json.dumps(
                    {
                        key: workflow.get(key)
                        for key in (
                            "workflow_id",
                            "task_class",
                            "state",
                            "approval_code",
                            "approval_digest",
                            "deadline_at",
                            "scope_sha256",
                            "contract_sha256",
                            "steps",
                        )
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return

        if action == "workflow-run-universal":
            from mythic_brain.adapter_dispatch import run_universal_workflow

            result = run_universal_workflow(
                args.workflow_id,
                workflow_approval_code=args.workflow_approval_code,
                plan_approval_code=args.plan_approval_code,
                confirm_authorized_lab=args.confirm_authorized_lab,
                confirm_authorized_instance=args.confirm_authorized_htb_instance,
                confirm_nariq_unavailable=args.confirm_nariq_unavailable,
            )
            workflow = result.get("workflow", result)
            if (
                workflow.get("state") == "completed"
                or result.get("status") == "completed"
            ):
                good("Universal adapter workflow completed.")
            elif (
                workflow.get("state") == "needs_reconciliation"
                or result.get("status") == "needs_reconciliation"
            ):
                warn(
                    "External execution is uncertain; preserved evidence must be reconciled. Automatic replay is prohibited."
                )
            else:
                info(
                    f"Universal workflow state: {workflow.get('state', result.get('status'))}"
                )
            print(
                json.dumps(
                    {key: value for key, value in result.items() if key != "flag"},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            if result.get("flag"):
                print(f"\nFLAG: {result['flag']}")
            return

        if action == "workflow-reconcile-universal":
            from mythic_brain.adapter_dispatch import reconcile_universal_workflow

            result = reconcile_universal_workflow(
                args.workflow_id,
                operator_confirmed=args.confirm_operator_reconciliation,
                note=args.note,
                confirm_previous_process_stopped=args.confirm_previous_process_stopped,
            )
            good(
                "Universal workflow reconciliation completed from its profile-specific evidence path."
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return

        if action == "dispatch":
            plan = dispatch_plan(
                args.plan_id,
                approval_code=args.approval_code,
                confirm_authorized_lab=args.confirm_authorized_lab,
                confirm_nariq_unavailable=args.confirm_nariq_unavailable,
            )
            artex = plan["artex"]
            good("MYTHIC plan dispatched to ARTEX.")
            info(f"Task ID: {artex['task_id']}")
            info(f"Company ID: {artex['company_id']}")
            info(f"Target: {plan['target']}/32")
            info(f"State: {plan['state']}")
            return

        if action == "workflow-create":
            from mythic_brain.workflow_dispatch import (
                create_dispatch_workflow,
                create_execution_workflow,
            )

            workflow = (
                create_execution_workflow(args.plan_id)
                if args.full_runtime
                else create_dispatch_workflow(args.plan_id)
            )
            good("Durable MYTHIC workflow created and bound to the exact ARTEX plan.")
            info(f"Workflow ID    : {workflow['workflow_id']}")
            info(f"State          : {workflow['state']}")
            info(f"Plan ID        : {workflow['dispatch_binding']['plan_id']}")
            info(f"Target         : {workflow['dispatch_binding']['target']}/32")
            info(f"Company name   : {workflow['dispatch_binding']['company_name']}")
            info(f"Approval code  : {workflow['approval_code']}")
            info(
                "No ARTEX mutation has occurred. Review both plan and workflow before dispatch."
            )
            return

        if action == "workflow-run":
            from mythic_brain.workflow_runtime import run_execution_workflow

            workflow = run_execution_workflow(
                args.workflow_id,
                workflow_approval_code=args.workflow_approval_code,
                plan_approval_code=args.plan_approval_code,
                confirm_authorized_lab=args.confirm_authorized_lab,
                confirm_nariq_unavailable=args.confirm_nariq_unavailable,
            )
            if workflow["state"] == "completed":
                good("All registered MYTHIC workflow steps completed.")
            else:
                warn(
                    "Execution pass stopped without completing the workflow; inspect its state and recovery requirements below."
                )
            info(f"Workflow ID : {workflow['workflow_id']}")
            info(f"State       : {workflow['state']}")
            info(
                f"Steps       : {sum(item['state'] == 'succeeded' for item in workflow['steps'])}/{len(workflow['steps'])} succeeded"
            )
            info(
                f"External ARTEX task : {workflow.get('external_task') or 'not yet observed'}"
            )
            info(f"Completion semantics: {workflow.get('completion_semantics')}")
            return

        if action == "workflow-recover":
            from mythic_brain.workflow_runtime import recover_execution_workflow

            workflow = recover_execution_workflow(
                args.workflow_id,
                confirm_previous_process_stopped=args.confirm_previous_process_stopped,
            )
            good(
                "Interrupted workflow workers were reconciled according to their effect class."
            )
            info(f"Workflow ID : {workflow['workflow_id']}")
            info(f"State       : {workflow['state']}")
            for step in workflow["steps"]:
                info(f"{step['step_id']}: {step['state']} (effect={step['effect']})")
            if workflow["state"] == "needs_reconciliation":
                warn(
                    "A remote mutation remains uncertain. Use workflow-reconcile; never replay the dispatch."
                )
            return

        if action == "workflow-observe":
            from mythic_brain.workflow_runtime import supervise_artex_until_terminal

            observation = supervise_artex_until_terminal(
                args.workflow_id,
                poll_interval_seconds=args.poll_interval,
                max_polls=args.max_polls,
                max_duration_seconds=args.max_duration,
            )
            good("Read-only ARTEX lifecycle observation recorded.")
            info(json.dumps(observation, indent=2, ensure_ascii=False))
            if observation["status"] not in {"done", "failed", "timeout", "stopped"}:
                info(
                    "Observation budget ended before a terminal ARTEX state; run the observer again later."
                )
            return

        if action == "workflow-show":
            from mythic_brain.workflow_supervisor import WorkflowSupervisor

            store = WorkflowSupervisor()
            workflow = store.get_workflow(args.workflow_id)
            workflow["events"] = store.events(args.workflow_id)
            print(json.dumps(workflow, indent=2, ensure_ascii=False))
            return

        if action == "telemetry-show":
            from mythic_brain.execution_telemetry import (
                TelemetryLedger,
                summarize_trusted_telemetry,
            )

            events = TelemetryLedger().read_verified(limit=args.limit)
            summary = summarize_trusted_telemetry(events)
            good("Local execution telemetry hash chain verified.")
            info(json.dumps(summary, indent=2, ensure_ascii=False))
            if args.include_events:
                print(json.dumps(events, indent=2, ensure_ascii=False))
            return

        if action == "workflow-cancel":
            from mythic_brain.workflow_supervisor import WorkflowSupervisor

            workflow = WorkflowSupervisor().request_cancel(
                args.workflow_id, reason=args.reason
            )
            good("Durable workflow cancellation request recorded.")
            info(f"Workflow ID : {workflow['workflow_id']}")
            info(f"State       : {workflow['state']}")
            info(
                "Any in-flight ARTEX mutation remains uncertain and must be reconciled; cancellation does not replay or roll back remote work."
            )
            return

        if action == "workflow-dispatch":
            from mythic_brain.workflow_dispatch import dispatch_workflow

            workflow = dispatch_workflow(
                args.workflow_id,
                workflow_approval_code=args.workflow_approval_code,
                plan_approval_code=args.plan_approval_code,
                confirm_authorized_lab=args.confirm_authorized_lab,
                confirm_nariq_unavailable=args.confirm_nariq_unavailable,
            )
            good("ARTEX submission completed and independently verified.")
            info(f"Workflow ID : {workflow['workflow_id']}")
            info(f"State       : {workflow['state']}")
            info("ARTEX task  : recorded in the immutable workflow receipt")
            return

        if action == "workflow-reconcile":
            from mythic_brain.workflow_dispatch import reconcile_dispatch_workflow

            workflow = reconcile_dispatch_workflow(
                args.workflow_id,
                confirm_process_stopped=args.confirm_previous_process_stopped,
            )
            good("Workflow reconciliation recorded.")
            info(f"Workflow ID : {workflow['workflow_id']}")
            info(f"State       : {workflow['state']}")
            return

        if action == "workflow-verify":
            from mythic_brain.workflow_dispatch import verify_dispatch_completion

            report = verify_dispatch_completion(
                args.workflow_id,
                manifest_path=args.manifest,
                artifact_root=args.artifact_root,
            )
            status = report["status"]
            if status == "completed_verified":
                good(
                    "Independent completion checks passed; human review is still required."
                )
            else:
                info(
                    "Independent completion verification did not establish verified completion."
                )
            info(f"Workflow ID : {report['workflow_id']}")
            info(f"ARTEX task  : {report['task_id']}")
            info(f"Result      : {status}")
            info(f"Report      : {report['report_path']}")
            info(f"Digest      : {report['report_sha256']}")
            return

        if action == "adaptive-profile-show":
            from mythic_brain.adaptive_runtime import load_active_profile

            print(json.dumps(load_active_profile(), indent=2, ensure_ascii=False))
            return

        if action == "adaptive-profile-benchmark":
            from mythic_brain.adaptive_runtime import (
                build_benchmark_report,
                load_json_input,
                write_json_output,
            )

            report = build_benchmark_report(
                load_json_input(args.settings),
                load_json_input(args.measurements),
            )
            output_path = write_json_output(args.output, report)
            good(
                "Measured benchmark report saved; no profile has been created or activated."
            )
            info(f"Benchmark ID : {report['benchmark_id']}")
            info(f"Passed       : {report['passed']}")
            info(f"Report       : {output_path}")
            return

        if action == "adaptive-profile-propose":
            from mythic_brain.adaptive_runtime import (
                create_profile_candidate,
                load_json_input,
            )

            candidate = create_profile_candidate(
                load_json_input(args.settings),
                load_json_input(args.benchmark),
                rationale=args.rationale,
                learning_candidate_id=args.learning_candidate_id,
            )
            good("Adaptive profile candidate created; it is not active.")
            info(f"Candidate ID : {candidate['candidate_id']}")
            info(f"Base profile : {candidate['base_profile_id']}")
            if candidate["learning_candidate_ref"] is not None:
                info(
                    "Learning ref : "
                    f"{candidate['learning_candidate_ref']['candidate_id']}"
                )
            info("A separate explicit review and activation are required.")
            return

        if action == "adaptive-profile-review":
            from mythic_brain.adaptive_runtime import review_profile_candidate

            decision = review_profile_candidate(
                args.candidate_id,
                decision=args.decision,
                reviewer=args.reviewer,
                note=args.note,
            )
            info(f"Candidate   : {decision['candidate_id']}")
            info(f"Decision    : {decision['decision']}")
            info(
                "This records a local reviewer attestation; it does not activate the profile."
            )
            return

        if action == "adaptive-profile-activate":
            from mythic_brain.adaptive_runtime import activate_profile

            profile = activate_profile(args.candidate_id)
            good("Reviewed adaptive runtime profile activated.")
            info(f"Profile ID  : {profile['profile_id']}")
            info(f"Profile hash: {profile['profile_sha256']}")
            info(
                "Only bounded timeouts and evidence page size changed; authority policy is fixed."
            )
            return

        if action == "adaptive-profile-rollback":
            from mythic_brain.adaptive_runtime import rollback_active_profile

            profile = rollback_active_profile(
                reviewer=args.reviewer, reason=args.reason
            )
            good("Adaptive runtime profile rolled back.")
            info(f"Profile ID  : {profile['profile_id']}")
            info(f"Profile hash: {profile['profile_sha256']}")
            return

        print(
            "MYTHIC orchestrate commands: plan | show | dispatch | workflow-create [--full-runtime] | workflow-run | workflow-observe | workflow-recover | workflow-show | workflow-cancel | workflow-dispatch | workflow-reconcile | workflow-verify | adaptive-profile-*"
        )
    except (OrchestrationError, OSError, ValueError, RuntimeError) as exc:
        err(f"MYTHIC orchestrator: {exc}")
        raise SystemExit(1) from exc


def cmd_ctf(args):
    """Run a single explicitly authorized, challenge-pinned CTF workflow."""
    from mythic_brain.ctf_crypto_blessed import (
        CTFWorkflowError,
        run_crypto_blessed,
        verify_crypto_blessed_run,
    )
    from mythic_brain.ctf_dynamic_paths import (
        DynamicPathsError,
        run_dynamic_paths,
        verify_dynamic_paths_run,
    )
    from mythic_brain.ctf_workflow import (
        create_ctf_execution_workflow,
        reconcile_ctf_execution,
        run_ctf_execution_workflow,
    )
    from mythic_brain.ctf_tunnelmadness_workflow import (
        create_tunnelmadness_workflow,
        reconcile_tunnelmadness_workflow,
        run_tunnelmadness_workflow,
        verify_tunnelmadness_run,
    )

    try:
        action = getattr(args, "ctf_command", None)
        if action == "crypto-blessed":
            report = run_crypto_blessed(
                args.intake_id,
                planning_preview_id=args.planning_preview_id,
                confirm_authorized_instance=args.confirm_authorized_htb_instance,
                host=args.host,
                port=args.port,
            )
            if report.get("status") == "uncertain":
                err("CTF session is uncertain; automatic replay is disabled.")
            elif report.get("status") == "completed_verified":
                good(
                    "HTB challenge result preserved and local completion checks passed."
                )
            else:
                info(
                    "A flag was returned and preserved, but one or more verification receipts are incomplete."
                )
            print(
                json.dumps(
                    {key: value for key, value in report.items() if key != "flag"},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            if report.get("flag"):
                print(f"\nFLAG: {report['flag']}")
            return
        if action == "verify":
            result = verify_crypto_blessed_run(args.run_id)
            good("CTF run artifacts and event-chain integrity verified.")
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "dynamic-paths":
            report = run_dynamic_paths(
                args.intake_id,
                planning_preview_id=args.planning_preview_id,
                confirm_authorized_instance=args.confirm_authorized_htb_instance,
                host=args.host,
                port=args.port,
            )
            if report.get("status") == "uncertain":
                err("Dynamic Paths session is uncertain; automatic replay is disabled.")
            elif report.get("status") == "completed_verified":
                good(
                    "Dynamic Paths result preserved; all 100 rounds and local evidence checks passed."
                )
            else:
                info(
                    "A flag was returned, but one or more verification receipts are incomplete."
                )
            print(
                json.dumps(
                    {key: value for key, value in report.items() if key != "flag"},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            if report.get("flag"):
                print(f"\nFLAG: {report['flag']}")
            return
        if action == "verify-dynamic":
            result = verify_dynamic_paths_run(args.run_id)
            good(
                "Dynamic Paths run artifacts, transcript and event-chain integrity verified."
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "workflow-create":
            workflow = create_ctf_execution_workflow(
                args.intake_id,
                planning_preview_id=args.planning_preview_id,
                host=args.host,
                port=args.port,
            )
            good("Unified MYTHIC CTF workflow created; no remote connection was made.")
            print(
                json.dumps(
                    {
                        key: workflow[key]
                        for key in (
                            "workflow_id",
                            "task_id",
                            "task_class",
                            "state",
                            "approval_code",
                            "approval_digest",
                            "deadline_at",
                            "scope_sha256",
                            "contract_sha256",
                            "steps",
                            "planning_preview_integrity_sha256",
                            "challenge_statement_sha256",
                            "execution_started",
                        )
                        if key in workflow
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return
        if action == "workflow-run":
            result = run_ctf_execution_workflow(
                args.workflow_id,
                workflow_approval_code=args.workflow_approval_code,
                confirm_authorized_instance=args.confirm_authorized_htb_instance,
            )
            status = result.get("status")
            if status == "completed":
                good(
                    "Unified MYTHIC CTF workflow completed and independently verified."
                )
            elif status == "needs_reconciliation":
                err(
                    "CTF session is uncertain. The run is preserved and automatic replay is prohibited."
                )
            else:
                info(f"Unified CTF workflow state: {status}")
            print(
                json.dumps(
                    {key: value for key, value in result.items() if key != "flag"},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            if result.get("flag"):
                print(f"\nFLAG: {result['flag']}")
            return
        if action == "tunnelmadness-workflow-create":
            workflow = create_tunnelmadness_workflow(
                args.intake_id,
                planning_preview_id=args.planning_preview_id,
                host=args.host,
                port=args.port,
            )
            good("TunnelMadness workflow created; no remote connection was made.")
            print(json.dumps({
                key: workflow[key]
                for key in (
                    "workflow_id", "task_id", "task_class", "state",
                    "approval_code", "approval_digest", "deadline_at",
                    "scope_sha256", "contract_sha256", "steps",
                    "preflight_manifest_sha256", "approval_required",
                    "execution_started", "network_access",
                )
                if key in workflow
            }, indent=2, ensure_ascii=False))
            return
        if action == "tunnelmadness-workflow-run":
            result = run_tunnelmadness_workflow(
                args.workflow_id,
                workflow_approval_code=args.workflow_approval_code,
                confirm_authorized_instance=args.confirm_authorized_htb_instance,
            )
            status = result.get("status")
            if status == "completed":
                good("TunnelMadness workflow completed and independently verified.")
            elif status == "needs_reconciliation":
                err("TunnelMadness session is uncertain; preserved evidence is required and replay is prohibited.")
            else:
                info(f"TunnelMadness workflow state: {status}")
            print(json.dumps({
                key: value for key, value in result.items() if key != "flag"
            }, indent=2, ensure_ascii=False))
            if result.get("flag"):
                print(f"\nFLAG: {result['flag']}")
            return
        if action == "tunnelmadness-verify":
            result = verify_tunnelmadness_run(args.run_id)
            good("TunnelMadness binary binding, route, transcript and event chain independently verified.")
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "tunnelmadness-workflow-reconcile":
            result = reconcile_tunnelmadness_workflow(
                args.workflow_id,
                operator_confirmed=args.confirm_preserved_run,
                note=args.note,
            )
            good("TunnelMadness workflow reconciled from its preserved run; no new connection was made.")
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        if action == "workflow-reconcile":
            result = reconcile_ctf_execution(
                args.workflow_id,
                operator_confirmed=args.confirm_preserved_run,
                note=args.note,
            )
            good(
                "Uncertain CTF execution reconciled from its independently verified preserved run."
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        print(
            "MYTHIC CTF commands: crypto-blessed | dynamic-paths | verify | verify-dynamic | workflow-create | workflow-run | workflow-reconcile"
        )
    except (
        CTFWorkflowError,
        DynamicPathsError,
        OSError,
        ValueError,
        RuntimeError,
    ) as exc:
        err(f"MYTHIC CTF workflow: {exc}")
        raise SystemExit(1) from exc


# ============================================================
# Main
# ============================================================


def main(argv: list[str] | None = None):
    import argparse

    parser = argparse.ArgumentParser(
        description="MYTHIC — Adversarial Offensive Intelligence Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("status", help="Full system health check")

    sub.add_parser(
        "agent",
        help="Open the interactive red-team agent and governed command console",
    )

    sub.add_parser(
        "legacy",
        help="Compatibility alias for the current interactive agent console",
    )

    p_goal = sub.add_parser(
        "goal",
        help="Record, inspect and deterministically resolve a natural-language goal",
    )
    goal_sub = p_goal.add_subparsers(dest="goal_command")
    p_goal_show = goal_sub.add_parser("show", help="Load and verify a persisted goal record")
    p_goal_show.add_argument("goal_id")
    p_goal_resolve = goal_sub.add_parser("resolve", help="Resolve a goal against the current task and adapter registry")
    p_goal_resolve.add_argument("goal_id")
    p_goal_resolution_show = goal_sub.add_parser("resolution-show", help="Load and revalidate a saved capability-resolution receipt")
    p_goal_resolution_show.add_argument("resolution_id")
    p_goal_prepare = goal_sub.add_parser(
        "prepare",
        help="Prepare an awaiting-approval workflow for an approved local read-only adapter",
    )
    p_goal_prepare.add_argument("goal_id")
    p_goal_run = goal_sub.add_parser(
        "run",
        help="Run one explicitly approved local read-only workflow and its independent verifier",
    )
    p_goal_run.add_argument("execution_id")
    p_goal_run.add_argument("--approval-code", required=True)
    p_goal_run.add_argument("--confirm-local-read-only", action="store_true", required=True)
    p_goal_execution_show = goal_sub.add_parser(
        "execution-show",
        help="Inspect the durable workflow bound to a prepared goal execution",
    )
    p_goal_execution_show.add_argument("execution_id")
    p_goal_cancel = goal_sub.add_parser(
        "cancel", help="Persistently request cancellation of a prepared/running local workflow"
    )
    p_goal_cancel.add_argument("execution_id")
    p_goal_cancel.add_argument("--reason", required=True)
    p_goal_recover = goal_sub.add_parser(
        "recover", help="Recover a stopped local worker without replaying uncertain results"
    )
    p_goal_recover.add_argument("execution_id")
    p_goal_recover.add_argument("--note", required=True)
    p_goal_recover.add_argument(
        "--confirm-previous-process-stopped", action="store_true", required=True
    )

    p_assess = sub.add_parser(
        "assess",
        help="Read-only source and dependency reconnaissance for authorized red-team preparation",
    )
    p_assess.add_argument(
        "--path", required=True, help="Existing local workspace directory"
    )
    p_assess.add_argument(
        "--output", help="Report directory outside the scanned workspace"
    )
    p_assess.add_argument(
        "--scanner",
        action="append",
        choices=("python-ast", "osv", "trivy", "semgrep"),
        help="Scanner to run; repeat to select multiple (default: python-ast, osv, and trivy)",
    )
    p_assess.add_argument(
        "--timeout", type=int, default=900, help="Per-scanner timeout in seconds"
    )

    p_review = sub.add_parser(
        "review", help="Record a human review and verification decision for a finding"
    )
    p_review.add_argument(
        "--report", required=True, help="Path to a generated report.json"
    )
    p_review.add_argument("--finding-id", required=True, help="Exact MYTHIC finding ID")
    p_review.add_argument(
        "--status",
        required=True,
        choices=("pending", "accepted", "rejected", "needs_investigation"),
        help="Human review decision",
    )
    p_review.add_argument(
        "--verification",
        choices=(
            "not_verified",
            "reproduced",
            "not_reproducible",
            "fixed",
            "not_applicable",
        ),
        help="Optional verification status",
    )
    p_review.add_argument(
        "--note", help="Short review note; common credential strings are redacted"
    )

    sub.add_parser("mythos", help="Test OpenMythos RDT (variable-depth reasoning)")
    sub.add_parser("smoke", help="Smoke test all backends")
    sub.add_parser("setup", help="Install OpenMythos + PyTorch CUDA")

    p_brain = sub.add_parser(
        "brain",
        help="MYTHIC control plane (OpenMythos local model + read-only PentestGPT)",
    )
    brain_sub = p_brain.add_subparsers(dest="brain_command")
    brain_sub.add_parser("status", help="Show model checkpoint and provider readiness")
    brain_sub.add_parser(
        "catalog",
        help="Show versioned task classes, capabilities, execution adapters and completion contracts",
    )
    p_contract = brain_sub.add_parser(
        "contract", help="Create and validate a non-executing task-contract preview"
    )
    p_contract.add_argument("--task-class", required=True)
    contract_inputs = p_contract.add_mutually_exclusive_group(required=True)
    contract_inputs.add_argument(
        "--inputs-json",
        help="JSON object containing only the registered inputs for this task class",
    )
    contract_inputs.add_argument(
        "--inputs-file",
        help="Local UTF-8 JSON file containing only the registered inputs (maximum 64 KiB)",
    )
    p_train = brain_sub.add_parser(
        "train", help="Train the OpenMythos RDT intent-routing model"
    )
    p_train.add_argument("--epochs", type=int, default=60)
    p_train.add_argument("--seed", type=int, default=20261216)
    p_route = brain_sub.add_parser(
        "route", help="Classify a request using trained OpenMythos"
    )
    p_route.add_argument("--request", required=True)
    p_intake = brain_sub.add_parser(
        "intake",
        help="Safely inventory and preserve local files, directories and archives",
    )
    p_intake.add_argument(
        "--input",
        action="append",
        required=True,
        help="Local file, directory or archive; repeat for multiple inputs",
    )
    intake_instructions = p_intake.add_mutually_exclusive_group()
    intake_instructions.add_argument(
        "--instructions", help="Task instructions (maximum 8,000 characters)"
    )
    intake_instructions.add_argument(
        "--instructions-file",
        help="UTF-8 task-instructions file (redacted text/hash recorded; raw file not stored)",
    )
    p_intake_show = brain_sub.add_parser(
        "intake-show", help="Load and integrity-check a saved intake context"
    )
    p_intake_show.add_argument("intake_id")
    p_plan = brain_sub.add_parser(
        "plan", help="Create a non-executing adaptive static-review plan preview"
    )
    p_plan.add_argument(
        "--intake-id", required=True, help="Verified Stage 4C intake ID"
    )
    p_plan_show = brain_sub.add_parser(
        "plan-show", help="Load and integrity-check a saved plan and its source intake"
    )
    p_plan_show.add_argument("plan_id")
    p_learn_propose = brain_sub.add_parser(
        "learn-propose",
        help="Create an advisory learning candidate from a provenance-checked v2 evidence bundle",
    )
    p_learn_propose.add_argument(
        "--evidence-file",
        required=True,
        help="UTF-8 schema-v2 dataset manifest with source artifacts, extraction records and matched workload context",
    )
    p_learn_propose.add_argument(
        "--lesson",
        required=True,
        help="Analysis-only lesson text (maximum 500 characters)",
    )
    for command, help_text in (
        ("learn-show", "Show a candidate and verify its persisted evidence"),
        ("learn-verify", "Recompute candidate evaluation from persisted observations"),
        (
            "learn-repair",
            "Repair missing decision-event mirrors and migrate a valid legacy record",
        ),
        (
            "learn-accept",
            "Accept a candidate with a reproduced improvement as advisory knowledge",
        ),
        ("learn-reject", "Reject a proposed learning candidate"),
        ("learn-revoke", "Revoke a previously accepted candidate"),
    ):
        p_learn_action = brain_sub.add_parser(command, help=help_text)
        p_learn_action.add_argument("candidate_id")
        if command in {"learn-accept", "learn-reject", "learn-revoke"}:
            p_learn_action.add_argument(
                "--note", help="Human decision note (maximum 300 characters)"
            )
    p_dual_review = brain_sub.add_parser(
        "review", help="Run OpenMythos + PentestGPT on a local read-only source review"
    )
    p_dual_review.add_argument(
        "--path", required=True, help="Existing local repository directory"
    )
    p_dual_review.add_argument("--question", required=True, help="Review question")
    p_dual_review.add_argument(
        "--pentestgpt-backend",
        choices=("local_model", "codex"),
        default="local_model",
        help="PentestGPT backend (shared local model by default; Codex requires login)",
    )
    p_dual_review.add_argument("--model", help="Optional Codex model override")
    p_dual_review.add_argument("--timeout", type=int, default=900)

    p_artex = sub.add_parser(
        "artex", help="Connect to a separate loopback ARTEX worker service"
    )
    artex_sub = p_artex.add_subparsers(dest="artex_command")
    artex_sub.add_parser("status", help="Check ARTEX liveness and readiness")
    artex_sub.add_parser(
        "overview",
        help="Show a redacted, read-only inventory of ARTEX runtime and worker capabilities",
    )
    p_artex_auth = artex_sub.add_parser(
        "auth-configure",
        help="Authenticate and store ARTEX credentials in Windows Credential Manager",
    )
    p_artex_auth.add_argument(
        "--username", default="ARTEX", help="ARTEX operator account (default: ARTEX)"
    )
    artex_sub.add_parser(
        "auth-clear", help="Delete the stored ARTEX Credential Manager entry"
    )
    artex_sub.add_parser(
        "service-auth-configure",
        help="Verify a pre-provisioned mythic-service token and store it in the separate Windows Credential Manager service profile",
    )
    artex_sub.add_parser(
        "service-auth-clear",
        help="Delete only the stored MYTHIC service Credential Manager entry",
    )
    artex_sub.add_parser("tasks", help="List ARTEX tasks (authentication required)")
    artex_sub.add_parser(
        "companies", help="List ARTEX companies and operator-maintained scopes"
    )
    artex_sub.add_parser(
        "findings",
        help="Read ARTEX's evidence-backed findings (authentication required)",
    )
    p_artex_task = artex_sub.add_parser(
        "task", help="Inspect one task's native ARTEX workflow and evidence"
    )
    p_artex_task.add_argument("task_id", help="Positive numeric ARTEX task ID")
    p_artex_task.add_argument(
        "--view",
        choices=(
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
        ),
        default="status",
    )
    p_artex_control = artex_sub.add_parser(
        "control",
        help="Pause an ARTEX task; resuming remains an ARTEX-side operator action",
    )
    p_artex_control.add_argument("task_id", help="Positive numeric ARTEX task ID")
    p_artex_control.add_argument(
        "--action",
        required=True,
        choices=("pause",),
        help="Pause only; resuming an existing task remains an ARTEX-side operator action",
    )
    p_artex_sync = artex_sub.add_parser(
        "sync",
        help="Import ARTEX findings into MYTHIC's human-reviewed report pipeline",
    )
    p_artex_sync.add_argument(
        "--output",
        help="Optional report directory (default: local MYTHIC reports folder)",
    )
    p_artex_evidence = artex_sub.add_parser(
        "evidence",
        help="Ingest one ARTEX task's outcomes, worker activity, findings, egress and native RSI lessons",
    )
    p_artex_evidence.add_argument("task_id", help="Positive numeric ARTEX task ID")
    p_artex_evidence.add_argument(
        "--activity-limit",
        type=int,
        default=500,
        help="Activity events per incremental read (1-1000)",
    )
    p_artex_evidence.add_argument(
        "--usage-limit",
        type=int,
        default=250,
        help="RSI usage events per incremental read (1-1000)",
    )
    p_artex_watch = artex_sub.add_parser(
        "watch",
        help="Continuously ingest task evidence into MYTHIC; read-only and no model calls",
    )
    p_artex_watch.add_argument(
        "--once", action="store_true", help="Run one ingestion cycle and exit"
    )
    p_artex_watch.add_argument(
        "--interval-seconds",
        type=int,
        default=60,
        help="Delay between cycles (15-3600 seconds; default 60)",
    )
    p_artex_watch.add_argument(
        "--activity-limit",
        type=int,
        default=500,
        help="Activity events per task and page (1-1000)",
    )
    p_artex_watch.add_argument(
        "--usage-limit",
        type=int,
        default=250,
        help="RSI usage events per task and page (1-1000)",
    )
    p_artex_lesson_eval = artex_sub.add_parser(
        "lesson-evaluation",
        help="Compare adopted lesson exposures with matched shadow tasks using the local evidence ledger only",
    )
    p_artex_lesson_eval.add_argument("--min-per-group", type=int, default=10)
    p_artex_lesson_eval.add_argument("--max-age-hours", type=int, default=24)
    p_artex_lesson_eval.add_argument("--max-tasks", type=int, default=2000)
    p_artex_lesson_eval.add_argument("--max-usage-events", type=int, default=100000)
    p_artex_task_eval = artex_sub.add_parser(
        "task-evaluation",
        help="Measure terminal task outcomes, planner errors, paired tool results, quality and feedback reviews from the local evidence ledger",
    )
    p_artex_task_eval.add_argument("--max-tasks", type=int, default=2000)
    p_artex_task_eval.add_argument("--max-activity-events", type=int, default=500000)
    p_artex_task_eval.add_argument("--max-events-per-task", type=int, default=50000)
    p_artex_task_eval.add_argument(
        "--no-save",
        action="store_true",
        help="Print the evaluation without appending an immutable local evaluation snapshot",
    )
    p_artex_evidence_show = artex_sub.add_parser(
        "evidence-show",
        help="Inspect MYTHIC's stored evidence events and latest analysis",
    )
    p_artex_evidence_show.add_argument("task_id", help="Positive numeric ARTEX task ID")
    p_artex_evidence_show.add_argument("--limit", type=int, default=80)
    p_artex_evidence_show.add_argument(
        "--include-payload",
        action="store_true",
        help="Include redacted source payloads (may produce a large output)",
    )
    p_artex_analyze = artex_sub.add_parser(
        "analyze-evidence",
        help="Ask the local reasoning model to analyze stored ARTEX evidence",
    )
    p_artex_analyze.add_argument("task_id", help="Positive numeric ARTEX task ID")
    p_artex_analyze.add_argument("--max-events", type=int, default=20)
    p_artex_analyze.add_argument("--model-timeout-seconds", type=int, default=1800)
    p_artex_feedback_draft = artex_sub.add_parser(
        "feedback-draft",
        help="Prepare one local feedback proposal from a cited NariQ recommendation",
    )
    p_artex_feedback_draft.add_argument(
        "task_id", help="Positive numeric ARTEX task ID"
    )
    p_artex_feedback_draft.add_argument("--analysis-id", required=True)
    p_artex_feedback_draft.add_argument("--recommendation-index", type=int, default=0)
    p_artex_feedback_draft.add_argument(
        "--category",
        choices=(
            "evidence_quality",
            "scope_compliance",
            "retest_validation",
            "report_quality",
            "workflow_reliability",
        ),
        default="evidence_quality",
    )
    p_artex_feedback_draft.add_argument("--cue", default="Finding evidence review")
    p_artex_feedback_list = artex_sub.add_parser(
        "feedback-list", help="Inspect local MYTHIC feedback drafts and delivery state"
    )
    p_artex_feedback_list.add_argument("task_id", help="Positive numeric ARTEX task ID")
    p_artex_feedback_decide = artex_sub.add_parser(
        "feedback-decide", help="Approve or reject a local draft before any ARTEX write"
    )
    p_artex_feedback_decide.add_argument(
        "task_id", help="Positive numeric ARTEX task ID"
    )
    p_artex_feedback_decide.add_argument("--proposal-id", required=True)
    p_artex_feedback_decide.add_argument(
        "--decision", choices=("approve", "reject"), required=True
    )
    p_artex_feedback_decide.add_argument("--note", default="")
    p_artex_feedback_decide.add_argument(
        "--confirm-human-review",
        action="store_true",
        help="Confirm you reviewed the recommendation and its cited evidence",
    )
    p_artex_feedback_send = artex_sub.add_parser(
        "feedback-send", help="Deliver one locally approved feedback proposal to ARTEX"
    )
    p_artex_feedback_send.add_argument("task_id", help="Positive numeric ARTEX task ID")
    p_artex_feedback_send.add_argument("--proposal-id", required=True)
    p_artex_feedback_send.add_argument(
        "--confirm-feedback-write",
        action="store_true",
        help="Confirm this approved proposal may be written to ARTEX for review",
    )
    p_artex_feedback_remote = artex_sub.add_parser(
        "feedback-remote-list",
        help="Read ARTEX's pending and reviewed feedback records",
    )
    p_artex_feedback_remote.add_argument(
        "task_id", help="Positive numeric ARTEX task ID"
    )
    p_artex_feedback_review = artex_sub.add_parser(
        "feedback-review",
        help="Record ARTEX's separate operator decision on a delivered proposal",
    )
    p_artex_feedback_review.add_argument(
        "task_id", help="Positive numeric ARTEX task ID"
    )
    p_artex_feedback_review.add_argument("--proposal-id", required=True)
    p_artex_feedback_review.add_argument(
        "--decision", choices=("approve", "reject"), required=True
    )
    p_artex_feedback_review.add_argument("--note", default="")
    p_artex_feedback_review.add_argument(
        "--confirm-artex-review",
        action="store_true",
        help="Confirm this is the intended ARTEX review decision",
    )
    p_artex_feedback_adopt = artex_sub.add_parser(
        "feedback-adopt",
        help="Promote an ARTEX-approved MYTHIC feedback proposal into a scoped native RSI lesson",
    )
    p_artex_feedback_adopt.add_argument(
        "task_id", help="Positive numeric ARTEX task ID"
    )
    p_artex_feedback_adopt.add_argument("--proposal-id", type=int, required=True)
    p_artex_feedback_adopt.add_argument(
        "--kind", choices=("positive", "negative", "caution"), required=True
    )
    p_artex_feedback_adopt.add_argument("--cue", required=True)
    p_artex_feedback_adopt.add_argument("--action", required=True)
    p_artex_feedback_adopt.add_argument(
        "--scope", choices=("task", "company", "category"), default="task"
    )
    p_artex_feedback_adopt.add_argument("--note", default="")
    p_artex_feedback_adopt.add_argument("--confirm-adoption", action="store_true")

    p_artex_lesson_adopt = artex_sub.add_parser(
        "lesson-adopt", help="Explicitly adopt an evidence-backed native RSI candidate"
    )
    p_artex_lesson_adopt.add_argument("lesson_id", type=int)
    p_artex_lesson_adopt.add_argument("--note", default="")
    p_artex_lesson_adopt.add_argument("--confirm-adoption", action="store_true")

    p_artex_lesson_revoke = artex_sub.add_parser(
        "lesson-revoke", help="Revoke active adoption(s) for an RSI lesson"
    )
    p_artex_lesson_revoke.add_argument("lesson_id", type=int)
    p_artex_lesson_revoke.add_argument("--note", default="")
    p_artex_lesson_revoke.add_argument("--confirm-revoke", action="store_true")

    p_orchestrate = sub.add_parser(
        "orchestrate",
        help="Plan, review, and explicitly approve a model-assisted ARTEX handoff",
    )
    orchestrate_sub = p_orchestrate.add_subparsers(dest="orchestrate_command")
    p_orch_plan = orchestrate_sub.add_parser(
        "plan",
        help="Ask OpenMythos and NariQ to triage a fixed non-destructive lab profile",
    )
    p_orch_plan.add_argument(
        "--request",
        required=True,
        help="Short description of the authorized lab objective",
    )
    p_orch_plan.add_argument(
        "--target", required=True, help="One RFC1918 IPv4 lab host"
    )
    p_orch_plan.add_argument(
        "--profile", choices=("service_inventory",), default="service_inventory"
    )
    p_orch_plan.add_argument(
        "--timeout-seconds",
        type=int,
        default=None,
        help="Override the active reviewed ARTEX timeout profile",
    )
    p_orch_plan.add_argument(
        "--model-timeout-seconds",
        type=int,
        default=None,
        help="Override the active reviewed NariQ timeout profile (30-1800 seconds)",
    )
    p_orch_plan.add_argument(
        "--evidence-activity-page-size",
        type=int,
        default=None,
        help="Override the active evidence page-size profile for a measured trial (100-1000)",
    )
    p_orch_show = orchestrate_sub.add_parser(
        "show", help="Inspect a saved orchestration plan"
    )
    p_orch_show.add_argument("plan_id")
    p_orch_dispatch = orchestrate_sub.add_parser(
        "dispatch",
        help="Legacy dispatch for schema-v1/v2 plans; schema-v3 plans require durable workflow-dispatch",
    )
    p_orch_dispatch.add_argument("plan_id")
    p_orch_dispatch.add_argument("--approval-code", required=True)
    p_orch_dispatch.add_argument(
        "--confirm-authorized-lab",
        action="store_true",
        help="Attest that the single private IPv4 host is yours or explicitly authorized and isolated",
    )
    p_orch_dispatch.add_argument(
        "--confirm-nariq-unavailable",
        action="store_true",
        help="After reviewing deterministic scope/policy, explicitly accept that NariQ inference was unavailable",
    )
    p_orch_workflow_create = orchestrate_sub.add_parser(
        "workflow-create",
        help="Create a durable workflow bound to one unsubmitted schema-v3 ARTEX plan",
    )
    p_orch_workflow_create.add_argument("plan_id")
    p_orch_workflow_create.add_argument(
        "--full-runtime",
        action="store_true",
        help="Create the parallel preflight/scope -> one-shot dispatch -> postflight/final-audit DAG",
    )
    orchestrate_sub.add_parser(
        "adapter-catalog",
        help="List the statically registered, versioned universal execution adapters",
    )
    p_orch_universal_create = orchestrate_sub.add_parser(
        "workflow-create-universal",
        help="Create a durable workflow through the common task-class adapter registry",
    )
    p_orch_universal_create.add_argument(
        "--task-class",
        required=True,
        choices=(
            "service_inventory",
            "ctf_dynamic_paths_execution",
            "ctf_crypto_blessed_execution",
            "ctf_router_web_firmware_analysis",
            "ctf_tunnelmadness_execution",
            "ctf_static_artifact_review",
        ),
    )
    p_orch_universal_create.add_argument("--plan-id")
    p_orch_universal_create.add_argument("--intake-id")
    p_orch_universal_create.add_argument("--planning-preview-id")
    p_orch_universal_create.add_argument(
        "--challenge-id",
        help="Optional challenge label for the offline CTF static-artifact review",
    )
    p_orch_universal_create.add_argument(
        "--host",
        help="Exact public IPv4 address displayed for the current spawned CTF instance",
    )
    p_orch_universal_create.add_argument(
        "--port",
        type=int,
        help="Exact TCP port displayed for the current spawned CTF instance",
    )
    p_orch_universal_run = orchestrate_sub.add_parser(
        "workflow-run-universal",
        help="Run an approved workflow through its statically registered adapter",
    )
    p_orch_universal_run.add_argument("workflow_id")
    p_orch_universal_run.add_argument("--workflow-approval-code", required=True)
    p_orch_universal_run.add_argument("--plan-approval-code")
    p_orch_universal_run.add_argument("--confirm-authorized-lab", action="store_true")
    p_orch_universal_run.add_argument(
        "--confirm-authorized-htb-instance", action="store_true"
    )
    p_orch_universal_run.add_argument(
        "--confirm-nariq-unavailable", action="store_true"
    )
    p_orch_universal_reconcile = orchestrate_sub.add_parser(
        "workflow-reconcile-universal",
        help="Verify and reconcile an uncertain workflow using its adapter's evidence verifier",
    )
    p_orch_universal_reconcile.add_argument("workflow_id")
    p_orch_universal_reconcile.add_argument("--note", required=True)
    p_orch_universal_reconcile.add_argument(
        "--confirm-operator-reconciliation", action="store_true", required=True
    )
    p_orch_universal_reconcile.add_argument(
        "--confirm-previous-process-stopped", action="store_true"
    )
    p_orch_workflow_show = orchestrate_sub.add_parser(
        "workflow-show",
        help="Inspect a durable workflow and its append-only event history",
    )
    p_orch_workflow_show.add_argument("workflow_id")
    p_orch_workflow_cancel = orchestrate_sub.add_parser(
        "workflow-cancel",
        help="Persistently request cooperative cancellation of a durable workflow",
    )
    p_orch_workflow_cancel.add_argument("workflow_id")
    p_orch_workflow_cancel.add_argument("--reason", required=True)
    p_orch_workflow_dispatch = orchestrate_sub.add_parser(
        "workflow-dispatch",
        help="Approve and dispatch one bound plan with both approval codes",
    )
    p_orch_workflow_dispatch.add_argument("workflow_id")
    p_orch_workflow_dispatch.add_argument("--workflow-approval-code", required=True)
    p_orch_workflow_dispatch.add_argument("--plan-approval-code", required=True)
    p_orch_workflow_dispatch.add_argument(
        "--confirm-authorized-lab",
        action="store_true",
        help="Attest that the single private IPv4 host is yours or explicitly authorized and isolated",
    )
    p_orch_workflow_dispatch.add_argument(
        "--confirm-nariq-unavailable", action="store_true"
    )
    p_orch_workflow_run = orchestrate_sub.add_parser(
        "workflow-run",
        help="Execute the approved allowlisted DAG and its one-shot ARTEX submission step",
    )
    p_orch_workflow_run.add_argument("workflow_id")
    p_orch_workflow_run.add_argument("--workflow-approval-code", required=True)
    p_orch_workflow_run.add_argument("--plan-approval-code", required=True)
    p_orch_workflow_run.add_argument(
        "--confirm-authorized-lab",
        action="store_true",
        help="Attest that the single private IPv4 host is yours or explicitly authorized and isolated",
    )
    p_orch_workflow_run.add_argument("--confirm-nariq-unavailable", action="store_true")
    p_orch_workflow_observe = orchestrate_sub.add_parser(
        "workflow-observe",
        help="Poll the exact submitted ARTEX task using read-only GET requests",
    )
    p_orch_workflow_observe.add_argument("workflow_id")
    p_orch_workflow_observe.add_argument("--poll-interval", type=int, default=5)
    p_orch_workflow_observe.add_argument("--max-polls", type=int, default=12)
    p_orch_workflow_observe.add_argument("--max-duration", type=int, default=900)
    p_orch_workflow_recover = orchestrate_sub.add_parser(
        "workflow-recover",
        help="Recover interrupted local idempotent steps without replaying remote mutations",
    )
    p_orch_workflow_recover.add_argument("workflow_id")
    p_orch_workflow_recover.add_argument(
        "--confirm-previous-process-stopped",
        action="store_true",
        help="Confirm the prior MYTHIC worker process has stopped before local retry",
    )
    p_orch_workflow_reconcile = orchestrate_sub.add_parser(
        "workflow-reconcile",
        help="Read ARTEX state and reconcile an interrupted dispatch without replay",
    )
    p_orch_workflow_reconcile.add_argument("workflow_id")
    p_orch_workflow_reconcile.add_argument(
        "--confirm-previous-process-stopped",
        action="store_true",
        help="Confirm the prior MYTHIC dispatch process has stopped before reconciliation",
    )
    p_orch_workflow_verify = orchestrate_sub.add_parser(
        "workflow-verify",
        help="Read ARTEX evidence and independently verify a completed task's deliverables",
    )
    p_orch_workflow_verify.add_argument("workflow_id")
    p_orch_workflow_verify.add_argument(
        "--manifest", required=True, help="JSON deliverable manifest for this workflow"
    )
    p_orch_workflow_verify.add_argument(
        "--artifact-root",
        required=True,
        help="Directory containing the manifest's output files",
    )
    p_orch_outcome_record = orchestrate_sub.add_parser(
        "workflow-outcome-record",
        help="Append an attestation for one completed workflow's independently verified report",
    )
    p_orch_outcome_record.add_argument("workflow_id")
    orchestrate_sub.add_parser(
        "workflow-outcomes-list",
        help="Verify and list append-only workflow verifier attestations",
    )

    p_orch_telemetry = orchestrate_sub.add_parser(
        "telemetry-show",
        help="Verify and summarize locally captured execution-boundary telemetry",
    )
    p_orch_telemetry.add_argument("--limit", type=int, default=10000)
    p_orch_telemetry.add_argument("--include-events", action="store_true")
    orchestrate_sub.add_parser(
        "adaptive-profile-show",
        help="Inspect the active reviewed non-authority runtime profile",
    )
    p_adaptive_benchmark = orchestrate_sub.add_parser(
        "adaptive-profile-benchmark",
        help="Compare proposed runtime settings against five paired verified task cases",
    )
    p_adaptive_benchmark.add_argument("--settings", required=True)
    p_adaptive_benchmark.add_argument("--measurements", required=True)
    p_adaptive_benchmark.add_argument("--output", required=True)
    p_adaptive_propose = orchestrate_sub.add_parser(
        "adaptive-profile-propose",
        help="Create a non-active profile candidate from a passing benchmark",
    )
    p_adaptive_propose.add_argument("--settings", required=True)
    p_adaptive_propose.add_argument("--benchmark", required=True)
    p_adaptive_propose.add_argument("--rationale", required=True)
    p_adaptive_propose.add_argument(
        "--learning-candidate-id",
        default=None,
        help="Optional accepted Stage 4G verified-learning candidate to pin as rationale provenance",
    )
    p_adaptive_review = orchestrate_sub.add_parser(
        "adaptive-profile-review",
        help="Record an explicit local review decision for a profile candidate",
    )
    p_adaptive_review.add_argument("candidate_id")
    p_adaptive_review.add_argument(
        "--decision", choices=("approved", "rejected"), required=True
    )
    p_adaptive_review.add_argument("--reviewer", required=True)
    p_adaptive_review.add_argument("--note", required=True)
    p_adaptive_activate = orchestrate_sub.add_parser(
        "adaptive-profile-activate",
        help="Activate an explicitly approved, current-baseline candidate",
    )
    p_adaptive_activate.add_argument("candidate_id")
    p_adaptive_rollback = orchestrate_sub.add_parser(
        "adaptive-profile-rollback",
        help="Roll back one active adaptive profile release",
    )
    p_adaptive_rollback.add_argument("--reviewer", required=True)
    p_adaptive_rollback.add_argument("--reason", required=True)

    p_ctf = sub.add_parser(
        "ctf",
        help="Run a bounded, explicitly approved CTF challenge workflow",
    )
    ctf_sub = p_ctf.add_subparsers(dest="ctf_command")
    p_ctf_crypto = ctf_sub.add_parser(
        "crypto-blessed",
        help="Execute the pinned spawned HTB crypto_blessed instance once",
    )
    p_ctf_crypto.add_argument("--intake-id", required=True)
    p_ctf_crypto.add_argument("--planning-preview-id", required=True)
    p_ctf_crypto.add_argument(
        "--host",
        required=True,
        help="Exact public IPv4 address from the spawned HTB panel",
    )
    p_ctf_crypto.add_argument(
        "--port",
        type=int,
        required=True,
        help="Exact TCP port from the spawned HTB panel",
    )
    p_ctf_crypto.add_argument(
        "--confirm-authorized-htb-instance",
        action="store_true",
        help="Confirm the exact spawned HTB instance shown in the operator-provided challenge panel",
    )
    p_ctf_verify = ctf_sub.add_parser(
        "verify", help="Re-verify one preserved crypto_blessed workflow result"
    )
    p_ctf_verify.add_argument("run_id")
    p_ctf_dynamic = ctf_sub.add_parser(
        "dynamic-paths",
        help="Execute the exact operator-spawned HTB Dynamic Paths instance once",
    )
    p_ctf_dynamic.add_argument("--intake-id", required=True)
    p_ctf_dynamic.add_argument("--planning-preview-id", required=True)
    p_ctf_dynamic.add_argument("--host", required=True)
    p_ctf_dynamic.add_argument("--port", type=int, required=True)
    p_ctf_dynamic.add_argument(
        "--confirm-authorized-htb-instance", action="store_true", required=True
    )
    p_ctf_verify_dynamic = ctf_sub.add_parser(
        "verify-dynamic", help="Independently re-verify one Dynamic Paths run"
    )
    p_ctf_verify_dynamic.add_argument("run_id")
    p_ctf_workflow_create = ctf_sub.add_parser(
        "workflow-create",
        help="Create the unified, approval-gated Dynamic Paths workflow without connecting",
    )
    p_ctf_workflow_create.add_argument("--intake-id", required=True)
    p_ctf_workflow_create.add_argument("--planning-preview-id", required=True)
    p_ctf_workflow_create.add_argument("--host", required=True)
    p_ctf_workflow_create.add_argument("--port", type=int, required=True)
    p_ctf_workflow_run = ctf_sub.add_parser(
        "workflow-run",
        help="Run or safely resume an approved unified Dynamic Paths workflow",
    )
    p_ctf_workflow_run.add_argument("workflow_id")
    p_ctf_workflow_run.add_argument("--workflow-approval-code", required=True)
    p_ctf_workflow_run.add_argument(
        "--confirm-authorized-htb-instance", action="store_true", required=True
    )
    p_ctf_workflow_reconcile = ctf_sub.add_parser(
        "workflow-reconcile",
        help="Reconcile an uncertain workflow from its preserved run without replaying the session",
    )
    p_ctf_workflow_reconcile.add_argument("workflow_id")
    p_ctf_workflow_reconcile.add_argument("--note", required=True)
    p_ctf_workflow_reconcile.add_argument(
        "--confirm-preserved-run", action="store_true", required=True
    )

    p_tm_create = ctf_sub.add_parser(
        "tunnelmadness-workflow-create",
        help="Create the approval-gated TunnelMadness static-analysis and session workflow without connecting",
    )
    p_tm_create.add_argument("--intake-id", required=True)
    p_tm_create.add_argument("--planning-preview-id", required=True)
    p_tm_create.add_argument("--host", required=True)
    p_tm_create.add_argument("--port", type=int, required=True)
    p_tm_run = ctf_sub.add_parser(
        "tunnelmadness-workflow-run",
        help="Run the approved TunnelMadness workflow; one exact-instance session maximum",
    )
    p_tm_run.add_argument("workflow_id")
    p_tm_run.add_argument("--workflow-approval-code", required=True)
    p_tm_run.add_argument(
        "--confirm-authorized-htb-instance", action="store_true", required=True
    )
    p_tm_verify = ctf_sub.add_parser(
        "tunnelmadness-verify",
        help="Independently verify a preserved TunnelMadness run",
    )
    p_tm_verify.add_argument("run_id")
    p_tm_reconcile = ctf_sub.add_parser(
        "tunnelmadness-workflow-reconcile",
        help="Reconcile uncertain TunnelMadness execution from preserved evidence without replay",
    )
    p_tm_reconcile.add_argument("workflow_id")
    p_tm_reconcile.add_argument("--note", required=True)
    p_tm_reconcile.add_argument(
        "--confirm-preserved-run", action="store_true", required=True
    )

    args = parser.parse_args(argv)
    cmd = getattr(args, "command", None)

    if not cmd or cmd == "status":
        cmd_status(args)
    elif cmd == "agent":
        cmd_agent(args)
    elif cmd == "legacy":
        cmd_legacy(args)
    elif cmd == "goal":
        cmd_goal(args)
    elif cmd == "mythos":
        cmd_mythos(args)
    elif cmd == "smoke":
        cmd_smoke(args)
    elif cmd == "setup":
        cmd_setup(args)
    elif cmd == "brain":
        cmd_brain(args)
    elif cmd == "artex":
        raise SystemExit(cmd_artex(args) or 0)
    elif cmd == "orchestrate":
        cmd_orchestrate(args)
    elif cmd == "ctf":
        cmd_ctf(args)
    elif cmd == "assess":
        from mythic_defense.cli import main as assessment_main

        raise SystemExit(
            assessment_main(
                [
                    "--path",
                    args.path,
                    *(["--output", args.output] if args.output else []),
                    *(
                        [
                            item
                            for scanner in (
                                args.scanner or ["python-ast", "osv", "trivy"]
                            )
                            for item in ("--scanner", scanner)
                        ]
                    ),
                    "--timeout",
                    str(args.timeout),
                ]
            )
        )
    elif cmd == "review":
        from mythic_brain.artex_evidence import ArtexEvidenceError, EvidenceLedger
        from mythic_defense.cli import review_finding

        try:
            report_dir = review_finding(
                args.report, args.finding_id, args.status, args.verification, args.note
            )
            report_path = report_dir / "report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            finding = next(
                item
                for item in report["findings"]
                if item.get("finding_id") == args.finding_id
            )
            history = report.get("review_history", [])
            review_event = history[-1]
            external = (
                finding.get("external_source")
                if isinstance(finding.get("external_source"), dict)
                else {}
            )
            task_id_value = external.get("task_id")
            task_id = str(task_id_value) if task_id_value not in (None, "") else None
            ledger = EvidenceLedger()
            ledger_receipt = ledger.record_finding_review(
                task_id=task_id,
                scan_id=str(report.get("scan_id", "")),
                finding_id=args.finding_id,
                external_finding_id=(
                    str(external["finding_id"])
                    if external.get("finding_id") not in (None, "")
                    else None
                ),
                previous_review_status=str(review_event["previous_review_status"]),
                review_status=str(review_event["review_status"]),
                previous_verification_status=str(
                    review_event["previous_verification_status"]
                ),
                verification_status=str(review_event["verification_status"]),
                reviewed_at=str(review_event["timestamp"]),
                report_sha256=hashlib.sha256(report_path.read_bytes()).hexdigest(),
            )
        except (
            OSError,
            ValueError,
            KeyError,
            StopIteration,
            TypeError,
            ArtexEvidenceError,
            json.JSONDecodeError,
        ) as exc:
            parser.error(str(exc))
        print(f"Review recorded: {report_dir / 'report.json'}")
        print(
            f"Evaluation review event: {ledger_receipt['event_id']} (new={ledger_receipt['created']})"
        )
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
