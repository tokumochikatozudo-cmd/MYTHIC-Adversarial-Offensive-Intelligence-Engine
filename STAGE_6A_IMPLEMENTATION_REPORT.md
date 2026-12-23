# Stage 6A — General Execution Runtime Implementation Report

**Date:** 2026-12-20
**Result:** Source implementation complete for the registered `service_inventory` task class
**Live deployment:** Not performed in this pass

## Executive result

Stage 6A closes the gap between durable workflow definitions and actual execution. MYTHIC now has an allowlisted dependency-aware scheduler, concurrent local read-only workers, a one-shot ARTEX dispatch stage, durable content-addressed artifacts, external ARTEX lifecycle observation, and explicit recovery semantics.

The runtime is intentionally not a universal executor. It accepts one fixed five-stage DAG for the only task class currently registered with a bounded ARTEX adapter: `service_inventory`. It rejects unknown stages, capabilities, effects, retries, graph topology, plan bindings, approval codes, and scope drift.

## Execution graph

```text
              ┌─────────────────────┐
              │  preflight          │
              │  contract + plan +  │
              │  architecture hash  │
              └──────────┬──────────┘
                         │
                         ├────────────────────┐
                         │                    │
              ┌──────────▼──────────┐         │
              │  scope_check        │         │
              │  exact private IPv4 │         │
              │  single-host scope  │         │
              └──────────┬──────────┘         │
                         └──────────┬─────────┘
                                    ▼
                         ┌────────────────────┐
                         │  dispatch          │
                         │  one ARTEX POST     │
                         │  no automatic replay│
                         └──────────┬─────────┘
                                    ▼
                         ┌────────────────────┐
                         │  postflight         │
                         │  verified receipt   │
                         └──────────┬─────────┘
                                    ▼
                         ┌────────────────────┐
                         │  final_audit       │
                         │  hash all artifacts│
                         └────────────────────┘
```

The preflight and scope branches are claimed independently and may run in parallel. SQLite remains the claim/concurrency authority. ARTEX dispatch cannot be claimed until both branches have succeeded.

## Implementation inventory

### `mythic_brain/workflow_runtime.py`

- Five-stage graph validation against a strict capability/effect allowlist.
- Immutable, typed `CAPABILITY_ADAPTERS` registry pins capability ID, version, supported task-class version, allowed effect class, and executor type; local handlers are resolved only through this registry, while ARTEX dispatch resolves to the existing one-shot bridge.
- Approval-code, plan-binding, expiry, and explicit authorized-lab checks before execution.
- Dependency-ready scheduling with bounded step-run budget and the existing global worker ceiling.
- Concurrent local workers with lease heartbeats.
- Durable SHA-256 content-addressed artifact writes, symlink/junction checks, and dependency artifact re-verification.
- Postflight and final-audit receipts that explicitly retain `objective_completion=not_yet_verified`.
- Read-only ARTEX task observation with live re-verification of exact company/task identity, exact single-host scope, approved goal, target gate, turbo state, and mounted architecture context.
- Bounded polling constrained by poll count, elapsed duration, and workflow deadline.
- Restart recovery that retries only idempotent local read-only work after explicit prior-process-stop confirmation; remote mutation remains uncertain and is never replayed.

### `mythic_brain/workflow_supervisor.py`

- Generic local step receipts are validated against adapter ID/version and content digest.
- ARTEX observations are appended to the existing hash-chained event history with strict schema, task identity, monotonic sequence, timestamp, response digest, and permitted transition validation.
- Terminal ARTEX states (`done`, `failed`, `timeout`) cannot regress or change.
- Local worker failure after cancellation is persisted as cancellation, not an ordinary retryable failure.
- Workflow and event reads now use consistent SQLite read snapshots. This was a necessary concurrency correction found while testing simultaneous preflight workers.
- `step_receipt()` and `external_lifecycle()` read from hash-chain-verified events.

### `mythic_brain/workflow_dispatch.py`

- New `create_execution_workflow()` builds and binds the complete five-stage graph.
- The dispatch bridge accepts one at-most-once ARTEX mutation step plus allowlisted local evidence-provenance steps.
- Full-runtime completion verification requires a persisted ARTEX terminal observation. Legacy one-step workflows remain readable and retain their original behavior.

### `mythic.py`, documentation and tests

- Added `workflow-create --full-runtime`, `workflow-run`, `workflow-observe`, and `workflow-recover`.
- Updated README and ARTEX integration documentation with the lifecycle semantics and operator commands.
- Added adversarial tests for scope drift, direct dispatch bypass, parallel preflight, local retry, recovery, remote no-replay, cancellation, ARTEX identity mismatch, terminal-state regression, and full completion verification.

## Operator workflow

Create and inspect the plan as usual. For new full-runtime workflows:

```powershell
py -3.12 mythic.py orchestrate workflow-create plan-<32-hex-id> --full-runtime
py -3.12 mythic.py orchestrate workflow-show wf-<32-hex-id>
py -3.12 mythic.py orchestrate workflow-run wf-<32-hex-id> `
  --workflow-approval-code MYTHIC-WF-APPROVE-<12-hex-digest> `
  --plan-approval-code MYTHIC-APPROVE-<10-hex-digest> `
  --confirm-authorized-lab
py -3.12 mythic.py orchestrate workflow-observe wf-<32-hex-id> `
  --poll-interval 5 --max-polls 12 --max-duration 900
py -3.12 mythic.py orchestrate workflow-verify wf-<32-hex-id> `
  --manifest C:\path\to\completion-manifest.json `
  --artifact-root C:\path\to\completion-artifacts
```

If MYTHIC stops during local work, confirm the previous process has stopped before:

```powershell
py -3.12 mythic.py orchestrate workflow-recover wf-<32-hex-id> `
  --confirm-previous-process-stopped
```

If recovery leaves `needs_reconciliation`, the interrupted remote mutation must be reconciled using read-only ARTEX APIs. Do not replay it.

## Validation

| Check | Result |
|---|---:|
| Full defensive test suite | **427 passed** |
| Skipped tests | 2 |
| Subtests | 102 passed |
| Focused workflow runtime/supervisor/dispatch suite | 57 passed |
| Ruff on changed workflow modules/tests | Passed |
| Ruff format check on changed Python files | Passed |
| Python compilation | Passed |
| CLI parser/help checks | Passed |
| `git diff --check` | Passed |

The root `mythic.py` file still reports 19 lint findings in older unrelated sections. No Ruff findings remain in the changed workflow modules or their tests. Existing repository-wide uncommitted files and submodule changes were preserved.

## Remaining release gates and next chunks

1. **Live ARTEX integration smoke test:** run the new graph against the owner's local ARTEX service using the existing authorized private lab environment; verify actual API response/status compatibility and terminal polling. No live task was created in this pass.
2. **Production deployment:** coordinate any ARTEX/PostgreSQL changes separately; none were made here.
3. **Stage 6B — source implementation completed:** trusted boundary instrumentation and the append-only ledger are implemented; plan-bound live NariQ/ARTEX measurements and telemetry-backed paired adaptive benchmarking remain release gates. See `STAGE_6B_IMPLEMENTATION_REPORT.md`.
4. **Additional task classes:** implement separate adapters and verifiers for local artifact review, CTF artifact analysis, and other approved workflows. Their contract presence alone does not make them executable.

## Final decision

**Stage 6A is source-complete for `service_inventory`.** The workflow is no longer merely a persisted graph and a one-shot submission helper: it has an executable, concurrent, dependency-aware, recoverable local DAG and a separate ARTEX lifecycle observer. External objective completion remains distinct and must pass Stage 5C verification.
