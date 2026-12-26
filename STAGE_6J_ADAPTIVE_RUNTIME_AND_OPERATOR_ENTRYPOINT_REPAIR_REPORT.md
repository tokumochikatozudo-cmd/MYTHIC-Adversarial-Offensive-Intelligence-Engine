# Stage 6J ? Adaptive Evidence Pipeline and Operator Entry Repair

**Date:** 2026-12-25

**Workspace:** `D:\MYTHIC-Workspace\MYTHIC`

**Status:** Implemented; targeted adaptive/workflow regression passed. Full defensive-suite and final static checks are recorded below after their execution.

## 1. Scope and result

This stage corrected the previously failing adaptive-runtime benchmark path and removed ambiguity between Windows PowerShell and Ubuntu WSL startup commands. It did not replace the MYTHIC operator console, artwork, title, navigation, or registered command flow.

The earlier claim that startup and adaptive behavior were ?solved? was premature. The concrete problem was twofold: Bash instructions were copied into PowerShell, and the adaptive test fixture still described an older caller-measured benchmark API. Inspection also uncovered several production consistency defects that had not been exposed by those stale fixtures.

## 2. Operator shell and interactive-console findings

The following files remain the actual presentation path:

- `mythic.py` loads `mythic_art.py` and `mythic_title.py`.
- `banner()` prints both visual assets and the MYTHIC tagline.
- `cmd_agent()` calls `cmd_status(None)` before printing the interactive-agent heading and console command/navigation help.
- `START_INTERACTIVE.bat` invokes `mythic.py agent` using `OpenMythos\.venv\Scripts\python.exe`.

The prior command error was a shell-boundary error: `if ! ...; then`, `sudo`, `fi` and `/mnt/d/...` are Bash/WSL syntax and paths, but the user was at a Windows `PS>` prompt. PowerShell cannot parse Bash `if` syntax or resolve a WSL mount path as a Windows directory. The docs now separate the two invocation contexts and provide `wsl.exe` wrappers for users who remain in PowerShell.

### Canonical Windows PowerShell entry

```powershell
& 'D:\MYTHIC-Workspace\Open-MYTHIC-Workspace.bat'
```

### Manual WSL invocation from PowerShell

```powershell
wsl.exe -d Ubuntu --user root --exec /bin/bash -lc "mkdir -p /mnt/d && if ! mountpoint -q /mnt/d; then mount -t drvfs D: /mnt/d; fi"
wsl.exe -d Ubuntu --cd /mnt/d/MYTHIC-Workspace/MYTHIC --exec /bin/bash -lc "bash ./start-mythic.sh status"
wsl.exe -d Ubuntu --cd /mnt/d/MYTHIC-Workspace/MYTHIC --exec /bin/bash -lc "bash ./start-mythic.sh agent"
```

### Commands inside an Ubuntu WSL Bash terminal

```bash
cd /mnt/d/MYTHIC-Workspace/MYTHIC
bash ./start-mythic.sh status
bash ./start-mythic.sh agent
```

No Windows Developer Settings `sudo` toggle is required for the documented PowerShell route; the mount-aware launcher invokes WSL as root for this narrow mount operation.

## 3. Adaptive benchmark defects corrected

### 3.1 Stale synthetic test contract

The previous `_measurements()` helper submitted caller-provided latency/error counters and handwritten completion JSON. The current benchmark contract intentionally accepts only five identity fields per pair: case ID, baseline/candidate workflow IDs and baseline/candidate report digests. It reconstructs performance/error metrics from the hash-verified telemetry ledger and independently attested workflow records.

The tests now create source material through MYTHIC's actual `create_plan`, durable workflow creation, dispatch and `verify_dispatch_completion` paths. Deterministic in-process service doubles are used only at external boundaries. They emit the registered telemetry schema into an append-only `TelemetryLedger`; no latency/error totals are passed to `build_benchmark_report`. Each pair uses unique plan/workflow/report identities and distinct ARTEX task IDs. Rejected/tampered-source, promotion, approval, activation, stale-baseline and rollback tests continue to exercise their original security assertions.

### 3.2 Completion-verifier telemetry identity

`workflow_dispatch.verify_dispatch_completion` previously labeled successful/failed verifier telemetry as `injected-client` whenever a test or alternate client object was supplied. The measured boundary is the MYTHIC completion verifier, independent of its injected transport dependency. Both event paths now use provider `MYTHIC`, matching the trusted provider registry.

### 3.3 Planning telemetry timestamp window

OpenMythos routing and NariQ inference run after the plan ID is allocated but before the finalized plan record's `created_at` timestamp is written. Their telemetry events inherit the exact plan ID in context. The benchmark previously discarded them because it required every event timestamp to be after `plan.created_at`.

The selector now allows the two plan-creation boundaries to predate the finalized plan timestamp while retaining the exact plan identity, upper bound at the workflow completion attestation, and the verifier-after-report requirement. Workflow-stage telemetry is still required to occur after finalized plan creation.

### 3.4 Completion-scope schema mismatch

The workflow supervisor hashes the complete task-contract scope, while the independent completion report hashes the normalized ARTEX asset scope. Directly comparing those two different digests was invalid. The adaptive revalidator now reconstructs the expected ARTEX scope digest from the immutable target pinned in the dispatch-plan binding and checks both the report and workflow attestation against that value. The supervisor's separate contract-scope validation remains intact.

### 3.5 Private-root consistency

Benchmark revalidation previously reopened the source plan and schema-v4 adaptive profile using the process default private directory, even when the benchmark evidence/workflow data was explicitly located under another private root. Plan loading and adaptive-profile loading now accept explicit roots, and benchmark verification/rechecking passes the same evidence/workflow/plan/profile roots through the entire validation chain. Existing default roots remain the default when callers omit them.

### 3.6 Explicit telemetry-ledger plumbing

`create_plan` and `verify_dispatch_completion` now accept an optional `TelemetryLedger` injection for isolated benchmark execution and regression tests. The default runtime ledger is unchanged. This permits route, inference, adapter, evidence and verifier observations from one test workflow to be written to one verified append-only chain without altering production defaults.

## 4. Files changed

- `mythic_brain/adaptive_runtime.py`
- `mythic_brain/unified_orchestrator.py`
- `mythic_brain/workflow_dispatch.py`
- `tests_defensive/test_adaptive_runtime.py`
- `tests_defensive/test_workflow_dispatch.py`
- `D:\MYTHIC-Workspace\README.md`
- `README.md`
- `STAGE_6J_ADAPTIVE_RUNTIME_AND_OPERATOR_ENTRYPOINT_REPAIR_REPORT.md`

The ASCII artwork/title assets and agent presentation functions were inspected and preserved; they were not rewritten.

## 5. Verification

### Targeted regression

`tests_defensive/test_adaptive_runtime.py` plus `tests_defensive/test_workflow_dispatch.py`: **54 passed, 0 failed** in 131.66 seconds.

### Operator entry verification

- WSL status started from a Windows PowerShell process using `wsl.exe`; the D: project path resolved.
- Agent startup from PowerShell-to-WSL printed `MYTHIC Interactive Red-Team Agent` and `MYTHIC INTERACTIVE AGENT CONSOLE` plus the existing navigation/help content.
- Root-side mount validation returned `D_MOUNT_AND_PROJECT_OK`.

### Full defensive suite and static checks

- Full `pytest tests_defensive -q --tb=short`: **557 passed, 2 skipped, 102 subtests passed** in 201.03 seconds; zero failures.
- Targeted adaptive-runtime + workflow-dispatch regression: **54 passed, 0 failed** in 131.66 seconds.
- `python -m compileall -q` on the five touched Python source/test modules: passed.
- Ruff `--select E4,E7,E9,F` on those five modules: **All checks passed**.
- `git diff --check`: passed. Git printed existing CRLF/LF working-copy conversion warnings only.

A passing test run demonstrates regression coverage for the tested source snapshot; it does not mathematically prove absence of all defects.

## 6. Scope limitations and truthful capability status

- No outbound HTB connection, remote exploitation, payload execution, challenge flag retrieval, or live ARTEX task mutation was performed in this stage.
- The adaptive runtime is bounded configuration adaptation only. It does not train model weights, autonomously rewrite security policy, grant new capabilities, expand target scope, or automatically activate a profile. Candidate promotion remains explicitly reviewed and approved.
- The generic local CTF archive path is bounded static artifact intake/metadata triage; it is not a general exploit engine. An unsupported active challenge type remains an adapter gap until a task-specific adapter is implemented, registered, independently verified and covered by end-to-end tests. Model fallback must not be mistaken for an execution result.
- Passing tests are evidence for the tested behaviors, not a guarantee that every future unknown challenge can be solved or that no further defects exist.

## 7. Preservation, backups and publication

Backups are stored under:

`D:\MYTHIC-Workspace\private\change_backups\stage-6j-20261225`

The project worktree contained unrelated pre-existing modified/untracked files. They were preserved. No `git reset`, `git clean`, commit, tag, push or GitHub publication was performed.

## 8. Project ownership

Project owner and creator: **Tokumo**. No assistant co-authorship or shared project credit is asserted.
