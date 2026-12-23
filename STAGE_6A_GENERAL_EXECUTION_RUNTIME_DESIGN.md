# Stage 6A — General Execution Runtime and ARTEX Lifecycle Supervision

**Date:** 2026-12-20
**Status:** Implemented and locally regression-validated; live ARTEX deployment validation pending
**Purpose:** Close the second major gap identified in the Stage 5D assessment: MYTHIC can persist and approve DAGs, but it does not yet execute general DAGs or supervise the complete ARTEX task lifecycle.

## 1. Current verified boundary

The current repository contains a durable SQLite workflow state machine with dependency validation, approvals, transactional claims, leases, heartbeats, bounded retries, cancellation, deadlines, crash reconciliation, append-only events, and graph-preserving replanning.

The existing `workflow_dispatch.py` bridge is intentionally narrower:

- It accepts exactly one `dispatch` step for `service_inventory`.
- It submits through the fixed `dispatch_plan()` boundary.
- It independently reads back the ARTEX task configuration before recording the step receipt.
- It does not run arbitrary workflow steps, poll ARTEX to terminal state, or supervise a multi-step plan after submission.
- A workflow `completed` state currently means the submission/configuration receipt was verified. It does **not** mean the ARTEX task or requested objective completed.

The task registry also distinguishes implemented adapters from planner-only and contract-only task classes. CTF artifact analysis and bug-bounty scope review must not be treated as executable merely because their contracts exist.

## 2. Required Stage 6A outcome

Introduce one general, allowlisted DAG execution runtime that consumes only the existing immutable task contract, approved graph, and registered capability adapters. It must preserve ARTEX as the execution authority for tasks delegated to ARTEX.

The runtime must not accept arbitrary shell commands, arbitrary URLs, model-generated capabilities, or model-generated scope. A task class is executable only after its complete adapter and completion contract have passed validation and are marked implemented in the registry.

## 3. Implementation workstreams

### 3.1 Capability executor registry

- Define a typed adapter contract for input validation, execution, cancellation, output serialization, and deterministic completion evidence.
- Resolve handlers exclusively by the immutable capability ID and version in the approved task contract.
- Reject missing, duplicate, dynamically imported, or unregistered handlers before claiming a step.
- Keep local artifact processing separate from ARTEX-backed task execution.
- Do not mark CTF or bug-bounty classes executable until their safe, scoped adapters and independent verifiers exist.

### 3.2 DAG scheduler and worker loop

- Enumerate dependency-ready steps from the persisted graph; let SQLite claims remain the concurrency authority.
- Enforce the existing global concurrency ceiling and per-capability resource limits.
- Claim immediately before execution; heartbeat while work is active; stop on lease loss, cancellation, deadline, or failed policy revalidation.
- Persist output artifacts content-addressably before recording success, then bind the artifact digest and adapter/version to the step receipt.
- Treat a missing output, malformed receipt, or persistence failure as failure—not success.
- Apply automatic retries only to explicitly idempotent `none`/`read_only` handlers. Never automatically replay an uncertain remote mutation.

### 3.3 ARTEX external-task lifecycle

Add a separate, read-only observer for the submitted ARTEX task:

- Poll only the exact task ID and company identity already bound to the approved plan and submission receipt.
- Validate every response shape and terminal state; do not infer completion from missing fields, an HTTP success, or a MYTHIC submission receipt.
- Persist observations with capture timestamps, source identity, response digest, and monotonic observation sequence.
- Distinguish `submitted`, `running`, `paused`, `done`, `failed`, `timeout`, `unknown`, and `needs_reconciliation` at the external-task layer.
- Use bounded exponential polling backoff, a maximum observation age, and a hard stop at the approved task deadline.
- On network ambiguity, preserve the last trusted observation and retry only the read operation. Never resubmit the task.
- Require the Stage 5C completion verifier after ARTEX reaches a terminal success state. A terminal `done` state alone is not `completed_verified`.

### 3.4 State-model correction

Do not overload the current workflow `completed` state. Introduce an explicit parent/child lifecycle model or a versioned state migration so that:

- `submission_verified` means ARTEX accepted the exact approved task configuration;
- `execution_running` means ARTEX is observed running;
- `execution_terminal` means ARTEX reported a terminal state and the observation is persisted;
- `completed_verified` means the independent deliverable verifier passed;
- `completed_unverified`, `partial`, `failed`, `timed_out`, `blocked`, and `needs_reconciliation` remain distinguishable.

Existing workflow records and schema-v1 through v4 plans must remain readable. No historical `completed` workflow may be silently reinterpreted as a verified objective completion.

### 3.5 Recovery, cancellation and concurrency

- On restart, enumerate nonterminal workflows and reconcile each active lease before scheduling new work.
- Expired local read-only leases may be reclaimed only after confirming the previous worker is stopped; remote mutation leases remain uncertain until ARTEX read-back resolves them.
- Cancellation must propagate to local handlers and ARTEX only through an explicit, allowlisted control operation. A cancellation request is not proof that execution stopped.
- Ensure duplicate supervisors cannot create duplicate workers; use transactional claims and bounded lease renewal.
- A crashed worker must never leave a step falsely marked successful or silently release an uncertain remote action.

## 4. Required tests before calling Stage 6A complete

1. DAG scheduling: fan-out, fan-in, ordering, dependency failure, cycles, unknown capabilities, and maximum graph size.
2. Concurrency: competing schedulers, claim races, lease expiry, heartbeat races, and global/per-capability ceilings.
3. Worker faults: crash before execution, during execution, after output write, and before success receipt commit.
4. Idempotency: retryable local read-only failures, non-retryable failures, and proof that remote mutations are never replayed.
5. Cancellation/deadlines: cancellation before claim, during work, during ARTEX polling, and immediately before a remote mutation.
6. ARTEX polling: all known states, malformed responses, stale observations, transient read failures, identity mismatch, task disappearance, and terminal-state changes.
7. Completion: ARTEX `done` with missing artifacts, altered artifacts, incomplete evidence streams, and valid independently verified output.
8. Recovery: process restart with pending, running, retry-delayed, uncertain, and terminal steps; no duplicate remote submission.
9. Compatibility: existing workflow databases, schema-v1/v2/v3 plans, schema-v4 runtime bindings, and all existing CLI commands.
10. Regression: full defensive suite, focused tests, static checks on changed files, formatting, compilation, and `git diff --check`.

## 5. Non-goals and separate follow-on work

Stage 6A does not make every task class executable. Each new task class requires its own capability implementation, scope adapter, output schema, and independent verifier. In particular, active bug-bounty testing is not implied by implementing local document review.

Trusted performance telemetry is a separate workstream and is now implemented at source level in Stage 6B. NariQ, ARTEX, evidence and verifier boundaries emit privacy-minimizing events into an append-only hash-chained ledger. Successful, plan-bound live NariQ inference and ARTEX observations are still required before adaptive-runtime benchmarks can rely on the measurements; the current local NariQ inference smoke tests timed out.

Production ARTEX/PostgreSQL deployment and representative authorized-lab benchmarks remain separate release gates. No production service, database, ARTEX task, target, or credential was changed as part of this assessment.

## 6. Baseline at assessment start

- Defensive suite: **417 passed, 2 skipped, 102 subtests passed**.
- Ruff format check on the five core workflow modules/tests: passed.
- `git diff --check`: passed (Git emitted existing LF/CRLF working-copy warnings).
- Broad Ruff check across `mythic_brain`, `tests_defensive`, and `mythic.py`: **73 existing findings**; this is not a clean baseline.
- Focused Ruff check on workflow modules/tests: one existing `FURB162` finding in `task_registry.py` timestamp parsing; no automatic fix was applied.
- Worktree already contained extensive uncommitted MYTHIC changes and a modified OpenMythos submodule. These were preserved; no reset, clean, commit, or production operation was performed.

## 7. Acceptance decision

The runtime, observer, state semantics, crash recovery and test matrix above are the acceptance requirements. Their implementation and validation status is recorded in Section 8; a successful task submission or a passing unit suite alone is not evidence of objective completion.

## 8. Implementation result (2026-12-20)

The first allowlisted execution profile is now implemented in `mythic_brain/workflow_runtime.py` and connected to the existing durable supervisor and ARTEX bridge.

### Implemented

- `create_execution_workflow()` creates a five-step approved DAG: parallel `preflight` and `scope_check`, one at-most-once `dispatch`, `postflight`, and `final_audit`.
- `run_execution_workflow()` validates both approval codes and the explicit authorization attestation before doing work; claims dependency-ready steps transactionally; executes independent local read-only steps concurrently under the existing concurrency ceiling; heartbeats active leases; and never retries the ARTEX mutation.
- A typed, immutable `CAPABILITY_ADAPTERS` registry pins capability ID/version, task-class version, allowed effect class, and executor type. Local handlers are resolved only through this registry; ARTEX dispatch remains routed through the existing one-shot bridge.
- Local outputs are written to a symlink/junction-checked, content-addressed artifact store. A step is marked successful only after the artifact is durably written and its SHA-256 receipt is committed to the append-only workflow history.
- Dependency artifacts are re-read and hash-verified before postflight/final-audit use. The final audit binds all three local artifacts to the exact workflow and plan IDs.
- `observe_artex_lifecycle()` performs read-only ARTEX reads and re-verifies the exact task/company relationship, scope, goal, target gate, turbo setting, and mounted MYTHIC snapshot against the original submission receipt before recording a lifecycle observation.
- Lifecycle observations are append-only, sequence-checked, timezone-aware, response-hash-bound, transition-validated, and terminal-state-monotonic.
- `supervise_artex_until_terminal()` provides bounded polling constrained by both poll budget and workflow deadline.
- Full-runtime `workflow-verify` requires a persisted ARTEX terminal observation before invoking the independent Stage 5C verifier. `done` is necessary but not sufficient for `completed_verified`.
- `recover_execution_workflow()` re-queues only interrupted idempotent local read-only adapters after explicit confirmation that the prior process stopped. Interrupted remote mutations remain `needs_reconciliation` and must use read-only ARTEX reconciliation.
- `fail_step()` now records local work interrupted by a cancellation request as `cancelled`, not as an ordinary failure eligible for retry.
- `get_workflow()` and `events()` now read a consistent SQLite snapshot. Concurrent-worker testing exposed a real race in which separate SELECT statements could observe different commits and falsely report that persisted step state disagreed with its event history. The read-transaction correction closes that gap.
- CLI commands are available: `workflow-create --full-runtime`, `workflow-run`, `workflow-observe`, and `workflow-recover`.

### Validation evidence

- Full defensive suite: **427 passed, 2 skipped, 102 subtests passed**.
- Focused workflow runtime/supervisor/dispatch tests: **57 passed**.
- Ruff on changed workflow modules and their tests: passed.
- Ruff format check on all changed Python modules/tests: passed.
- Python compilation: passed.
- CLI help/argument parsing for all four new or extended workflow commands: passed.
- `git diff --check`: passed; only existing LF/CRLF working-copy warnings were emitted.

### Deliberate boundary

This implementation is a real scheduler and worker runtime, but the executable adapter registry remains deliberately bounded to the existing `service_inventory` task class. It does not mark CTF artifact analysis, general bug-bounty review, or arbitrary model-generated tasks as executable. Each additional task class needs its own adapter, output contract, scope policy, and independent verifier. The ARTEX observer was tested with controlled fakes; no production ARTEX task, PostgreSQL database, target, or credential was touched during this implementation pass. A live authorized-lab smoke test and production deployment remain release gates, not claimed successes.

### Acceptance decision

**Stage 6A source implementation is complete for the currently registered `service_inventory` execution profile.** The original architectural flaw—persisted DAGs without an actual dependency-aware worker runtime and external-task lifecycle supervisor—is closed for that profile. Broader task-class execution remains separate; Stage 6B telemetry source implementation is complete, with live service validation and telemetry-backed paired benchmarking still pending.
