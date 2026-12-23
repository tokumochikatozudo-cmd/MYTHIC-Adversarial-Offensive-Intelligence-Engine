> **Historical snapshot — superseded on 2026-12-22.** This report records an earlier implementation state and is retained for provenance. Its statements that the `agent`/`legacy` entry points are disabled and that MYTHIC is a defensive-only release profile are no longer current. The interactive red-team agent, automatic local model selection, WSL-compatible startup, OpenMythos local patch and competition-facing architecture are documented in [MYTHIC MANUAL](README.md), [Competition Publication Brief](docs/COMPETITION_PUBLICATION.md) and [Current Competition Readiness](docs/CURRENT_COMPETITION_READINESS.md).

# MYTHIC — Final Release-Readiness Report

**Date:** 2026-12-19
**Scope:** Final local architecture, security-boundary, runtime and regression audit
**Disposition:** Locally validated with explicit operational limitations; not a
certification of zero defects or unrestricted autonomous operation

## 1. Executive decision

The MYTHIC workspace is substantially implemented and its defensive regression
suites pass. ARTEX is healthy and authenticated through the restricted MYTHIC
service identity. The NariQ CPU inference server has been started from its
existing hash-verifying WSL launcher, and MYTHIC now sees its health and loaded
model listing.

Finalization found and corrected two additional local-model boundary defects:

1. The Python HTTP client could inherit Windows proxy settings even though the
   configured URL was loopback. It now uses an explicit empty `ProxyHandler`.
2. A loopback server could issue an HTTP redirect. The local client now rejects
   redirects rather than forwarding prompts or source material to another origin.
   The same isolated opener is used for both NariQ and Ollama status/inference
   requests; local status probes allow a 10-second scheduling window.

The NariQ readiness check also previously equated a successful `/health` response
with a loaded model. It now checks `/v1/models` independently and reports
`model_loaded=false` when the model listing is empty or unavailable.

The system is **not** described as unrestricted or fully autonomous. MYTHIC's
verified orchestration path remains policy-bounded and human-approved; ARTEX's
server-side scope, sandbox, approval and egress controls remain authoritative.

## 2. Verified capabilities

| Component | Verified state | Actual boundary |
|---|---|---|
| MYTHIC defensive assessment | Implemented | Local source/dependency/filesystem assessment; findings require human review |
| Adaptive intake/planning | Implemented | Bounded local inventory and non-executing plan previews |
| OpenMythos router | Trained and loaded | Narrow synthetic-data intent classifier; not a language model or authorization source |
| NariQ | Server healthy; model listed | Local CPU inference backend; latency must be considered |
| PentestGPT local reviewer | Environment ready | Read-only, redacted local excerpts; no tools or command execution in its local adapter |
| ARTEX connection | Healthy and authenticated | MYTHIC service identity is read-only (`inventory:read`, `tasks:read`) |
| ARTEX watcher | Running | Read-only recurring evidence ingestion; current ARTEX task inventory is empty |
| Unified orchestrator | Implemented preview/approval/dispatch path | One fixed non-destructive `service_inventory` profile for one RFC1918 IPv4 lab host; explicit operator approval |
| Verified learning | Implemented | Provenance-gated advisory records; no automatic training, prompt injection, policy mutation or ARTEX dispatch |

OpenMythos validation metadata reports 82.76% accuracy and 0.831 macro-F1 on a
small synthetic held-out set. This is a narrow router result, not evidence of
general language understanding or real-world authorization accuracy.

## 3. Live local runtime checks

### ARTEX

- `artex status`: health `ok`; readiness `ready`.
- `artex overview`: authenticated as `mythic-service`; database ready; engine idle.
- MYTHIC service scopes: `inventory:read`, `tasks:read`.
- `artex tasks`: no active task and an empty task list.
- Supervised evidence watcher: running; latest observed cycles completed without
  task errors, but each cycle reports `0/0` tasks and no new evidence.
- No company, task, target, finding, lesson, feedback proposal or production data
  was created, modified, accepted, revoked or deleted during finalization.

### MYTHIC evidence ledger

- SQLite `PRAGMA integrity_check`: `ok`.
- SQLite foreign-key violations: `0`.
- `evidence_events`: `0` rows.
- `task_evaluation_runs`: `0` rows.
- `evidence_analysis_runs`: `0` rows.

The ledger is structurally healthy but has no ARTEX task evidence to support a
real matched-cohort learning claim.

### NariQ

- Existing WSL launcher verified the configured model file's exact byte size and
  SHA-256 before starting the server.
- Server binds to `127.0.0.1:8080`; web UI is disabled.
- `/health` returns `{"status":"ok"}`.
- `/v1/models` returns a non-empty model list; MYTHIC reports `model_loaded=true`.
- Runtime is the existing CPU-only `llama-server` build with an 8-thread setting,
  2,048-token context and one parallel slot. The server is not CUDA accelerated.
- The model is approximately 26.9B parameters and its file is approximately 6.75 GB.
- A CUDA build directory is configured, but the CUDA `llama-server` executable
  and `ggml-cuda` runtime library are not built/present. WSL exposes a CUDA driver
  library, but `nvidia-smi` is not installed in the distro; GPU offload has not
  been validated. The Windows RTX 3050 Ti has 4 GB VRAM, which is smaller than
  the model file and would require partial offload even after a successful build.

**Latency caveat:** server readiness does not establish useful inference speed.
The bounded smoke request did complete successfully and returned the exact
expected output `READY`, but it took **759,140 ms (12 minutes 39 seconds)** for a
very small prompt. The server log reported approximately 0.20–0.23 prompt
tokens/second. The runtime is functional but is not suitable for claiming
responsive interactive reasoning. Do not start duplicate model servers; use the
existing launcher:

```powershell
wsl.exe -d Ubuntu -e bash /mnt/d/AI/NariQ/start-server.sh
py -3.12 mythic.py brain status
```

## 4. Finalization code changes

- `mythic_brain/ollama_client.py`
  - Added a dedicated loopback opener with inherited proxies disabled.
  - Added a redirect handler that rejects all redirects.
  - Routed both NariQ and Ollama HTTP requests through that isolated opener.
  - Changed NariQ readiness to distinguish server health from model-list status.
  - Reports an empty or malformed model list as not loaded.
- `mythic.py`
  - Replaced the outdated default status screen with current MYTHIC brain and
    ARTEX readiness checks.
  - Disabled the legacy provider-driven `agent` and interactive `legacy` CLI
    entry points in the defensive release profile; they no longer launch
    separate provider-driven runners.
  - Removed the direct ARTEX lab-task creation CLI path and limited direct task
    control to `pause`. The only MYTHIC task-creation path is the fixed
    `service_inventory` orchestrator with separate plan and explicit dispatch
    approval; task resume remains an ARTEX-side operator action.
- `CHEATSHEET.md` and `START_INTERACTIVE.bat`
  - Replaced obsolete target-agent instructions with defensive operator guidance.
  - The double-click launcher now prompts for an existing local source workspace
    and invokes read-only assessment; it does not start an autonomous agent.
- `STATUS.bat` and `DEBRIEF.bat`
  - Corrected both launchers to the actual `<HISTORICAL_WORKSPACE_ROOT>` workspace path.
  - The debrief launcher is explicitly labelled as legacy session notes, not
    Stage 4G–4I verified learning.
- `ARTEX_INTEGRATION.md`
  - Corrected the stale service-principal status and documented the current
    read-only service scopes.
  - Removed obsolete direct task-creation/resume instructions and documented
    the fixed orchestrator-only task-creation boundary.
- `tests_defensive/test_mythic_brain.py`
  - Added tests for false-positive model readiness and proxy/redirect isolation.
  - Added fail-closed tests for both disabled legacy CLI entry points.
  - Updated local HTTP mocks to patch the dedicated opener.
- `tests_defensive/test_unified_orchestrator.py`
  - Updated its HTTP mock to target the dedicated local opener.
- `README mythic.md`
  - Reframed the long-term direction as high-autonomy, operator-governed
    orchestration rather than unrestricted autonomy.
  - Documented finalization hardening and authoritative ARTEX controls.
- `FINAL_RELEASE_READINESS_REPORT.md`
  - This report.

No dependencies were added. No ARTEX, OpenMythos, PentestGPT, scanner, target,
PostgreSQL or production deployment source was changed in this finalization pass.

## 5. Regression results

| Suite/check | Result |
|---|---|
| Full MYTHIC defensive suite after final changes | 285 passed, 2 skipped, 94 subtests passed |
| Focused MYTHIC brain tests | 29 passed |
| OpenMythos suite | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed, 26 deselected |
| New local proxy/redirect and model-readiness tests | Passed in focused suite and full MYTHIC suite |
| Ollama local status path | Uses the same proxy-free, redirect-rejecting opener; regression passed |
| ARTEX health/readiness/overview/tasks | Passed; no tasks present |
| MYTHIC evidence-ledger integrity and foreign keys | Passed |
| NariQ health and model-list status | Passed |
| NariQ actual inference smoke | Passed; returned `READY` in 759,140 ms |
| Default `mythic.py status` | Passed; reports current MYTHIC, NariQ and ARTEX state |
| Legacy `agent`/`legacy` CLI entry points | Passed fail-closed tests; both return exit code 2 |
| Direct ARTEX task creation and resume via MYTHIC CLI | Rejected by argument parser; only fixed approved orchestrator can create tasks; direct control permits pause only |
| `CHEATSHEET.md` and `START_INTERACTIVE.bat` | Updated; no longer advertise or invoke legacy autonomous workflows |
| `STATUS.bat` and `DEBRIEF.bat` | Workspace paths corrected and verified |
| Ruff formatting on changed Python modules/tests | Passed |
| Ruff lint on changed local-model module and brain tests | Passed |
| Critical Ruff syntax/undefined-name checks on `mythic.py` | Passed |
| Python compilation of MYTHIC brain, defense, tests and CLI | Passed |
| `git diff --check` | Passed |

PentestGPT exclusions are 22 Docker/live tests and four Windows
symlink-privilege-dependent tests. No PentestGPT source or tests were changed.

The full configured Ruff profile across legacy `mythic.py` and ARTEX adapter/test
files was not certified clean in Stage 4H; that audit documented 46 pre-existing
findings. Finalization ran Ruff on the changed local-model client and brain tests,
plus critical syntax/undefined-name checks on `mythic.py`.

## 6. Important limitations — not hidden or waived

1. **No unrestricted execution:** MYTHIC does not expose arbitrary ARTEX API
   passthrough, arbitrary command execution, self-approval, or automatic scope
   expansion. The old provider-driven CLI entry points are disabled. The
   orchestrator supports one fixed private-host profile only.
2. **ARTEX is separate:** its runtime is healthy, but no production rebuild,
   restart, database migration, upgrade or deployment was performed. ARTEX's
   own sandbox, worker tools, target gates, approvals and egress rules remain
   authoritative.
3. **No live empirical learning cohort:** the evidence ledger is empty. The
   historical MYTHIC reports were repeat scans, not a controlled intervention.
   Stage 4G/4H/4I learning candidates remain advisory and inert.
4. **NariQ latency:** the current CPU-only 27B configuration has very low measured
   prompt throughput. A loaded model can still be impractical for interactive
   work. GPU acceleration, a smaller model, or hardware/runtime tuning is not
   certified by this pass.
5. **No automatic service supervision for NariQ was added:** the existing WSL
   startup script is available, but a new Windows scheduled task/service was not
   installed.
6. **Evidence authenticity:** SHA-256 detects accidental changes but is not a
   digital signature. Source identity and extraction provenance remain partly
   operator-attested.
7. **Static analysis coverage:** the in-house Python AST scanner is deliberately
   narrow. It is not a comprehensive SAST engine and scanner findings are not
   proof of exploitability.
8. **Model quality:** model-generated findings remain unverified and require
   independent human review. A router confidence score is not an authorization.
9. **Repository state:** the canonical `README.md` has been restored using the
   finalized MYTHIC documentation. The root source/test/report additions remain
   untracked additions, and `OpenMythos` has local modified files (`example.py`,
   `open_mythos/main.py`, `tests/test_main.py`). These were preserved and not
   reset, staged or committed. A release tag/commit has not been created.
10. **No zero-defect guarantee:** passing the listed tests does not prove absence
    of all defects, vulnerabilities, race conditions or environment-specific
    failures.

## 7. Release decision

**Conditional local readiness for the verified defensive workflows.** The source
assessment, intake/planning, ARTEX read-only connection/evidence watcher and
human-approved fixed-profile handoff are implemented. The local model server is
loaded and visible to MYTHIC, but practical model-assisted readiness depends on
the actual inference smoke result and its measured latency. No production
deployment or unrestricted autonomous capability is claimed.

The next required operational decisions are outside this finalization pass:
resolve the CPU inference performance constraint, decide whether to establish a
managed NariQ startup service, reconcile the repository's README/worktree state,
and supply real authorized ARTEX task evidence before attempting empirical
learning validation.
