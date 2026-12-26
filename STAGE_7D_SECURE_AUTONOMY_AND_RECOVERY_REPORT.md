# Stage 7D — Secure Autonomy, Cancellation and Recovery

**Status:** Implemented and validated against the full local defensive regression suite.
**Scope:** Goal-bound cancellation, previous-worker-stop attestation, safe recovery, evidence-backed step reconciliation, handoff restoration and retry backoff for the Stage 7C local read-only workflows.
**Execution allowlist:** `ctf_static_artifact_review` and `ctf_router_web_firmware_analysis` only.

## 1. Objective

Stage 7C introduced a real, approval-gated local execution path. Stage 7D closes the next operational gap: cancellation and recovery after a worker stops or the workflow is interrupted.

The coordinator must distinguish three different situations:

1. A cancellation request was persisted.
2. The previous worker process is confirmed to have stopped.
3. A preserved result can be independently verified and reconciled, or a safe read-only retry may be scheduled.

These states are not interchangeable. MYTHIC does not claim a worker was forcibly terminated merely because cancellation was requested. It does not retry an uncertain operation automatically.

## 2. Operator commands

Cancel a prepared or running local workflow:

```powershell
py -3.12 .\mythic.py goal cancel <execution_id> --reason "Operator requested cancellation"
```

The command records a cancellation request in the existing `WorkflowSupervisor`. If a step is still running, the result reports `cancellation_requested` and names the active steps. MYTHIC does not terminate the process. The operator must stop the old worker and confirm that it has stopped before recovery.

Recover after confirming the previous MYTHIC worker process has stopped:

```powershell
py -3.12 .\mythic.py goal recover <execution_id> --note "Confirmed previous process stopped" --confirm-previous-process-stopped
```

The recovery command does not launch an adapter. It only reconciles supervisor state, checks saved evidence, restores missing verified handoffs, or authorizes an eligible read-only retry with the supervisor's retry delay. Running the workflow remains a separate command:

```powershell
py -3.12 .\mythic.py goal run <execution_id> --approval-code "<workflow-approval-code>" --confirm-local-read-only
```

The same commands work in WSL with `bash ./start-mythic.sh goal ...`.

## 3. Cancellation behavior

`cancel_goal_execution` validates the goal/execution binding and the current local-only adapter profile before requesting cancellation.

- A prepared workflow with only pending steps becomes `cancelled` without starting analysis.
- A workflow with active steps becomes `cancellation_requested`; active steps remain visible as running until the worker exits or a later recovery call reconciles them.
- Repeated cancellation requests are idempotent and do not append duplicate cancellation events.
- A terminal workflow is not mutated by a new cancellation request.
- Cancellation and recovery never invoke the analyzer, connect to a network or mutate source artifacts.

## 4. Previous-worker-stop requirement

Recovery requires the explicit boolean `--confirm-previous-process-stopped` and a non-empty operator note. The flag records the operator's attestation; it is not an OS-level process-kill operation or independently verified process telemetry.

The existing supervisor `recover_interrupted` method converts running leases to `interrupted_unknown`, clears stale leases and places the workflow into reconciliation. No work is replayed at this stage.

## 5. Evidence-based recovery

### Generic CTF static-artifact review

If the `analyze` step was interrupted after its immutable `analysis.json` report was written but before a step-success receipt was committed, MYTHIC:

1. Loads the exact workflow contract and expected intake/plan/challenge IDs.
2. Rejects links, non-regular files and reports larger than 8 MiB.
3. Verifies that the report is bound to those exact inputs.
4. Runs the existing independent static-report reproducer against the preserved intake and planning preview.
5. Requires the verifier's `independently_verified` status and no-network result.
6. Writes a step-specific `ctf_static_artifact_analysis` reconciliation receipt bound to the exact report hash.

If the report is absent, the step may be authorized for a later idempotent read-only retry. If the report exists but is malformed, mismatched or fails independent reproduction, recovery stops; it does not overwrite the report or rerun the analyzer automatically.

### Router Web firmware analysis

If the analysis report and its append-only run event were saved before the workflow step receipt was committed, MYTHIC scans only the bounded Router Web analysis directory (maximum 1,024 child entries) for reports matching the exact workflow intake and planning-preview IDs.

Each matching candidate is checked through the existing independent firmware-report verifier. The report's own policy must state `network_access=False`, `source_mutation=False` and `code_execution=False`; the verifier must confirm source-artifact hashes and the report event chain. Exactly one matching report is required. Zero matches permits an eligible retry; multiple matches or a matching invalid report fail closed.

## 6. Step receipts and typed handoffs

The workflow supervisor now treats either `step_succeeded` or `step_reconciled(outcome=succeeded)` as a legitimate source for `step_receipt`, while preserving the exact receipt payload and the append-only event chain.

The typed handoff writer accepts a reconciled success only when the reconciliation event explicitly records a succeeded outcome and the source receipt is valid. This allows recovery to restore missing handoffs without fabricating a new analyzer output or promoting unverified data.

`_restore_completed_step_handoffs` is limited to the two Stage 7C task classes. It validates the receipt's adapter ID and SHA-256 digest for preflight, analysis and verification handoffs. Duplicate or conflicting handoffs stop recovery.

## 7. Retry and deadline rules

A retry is authorized only through the existing supervisor after it checks that the step is idempotent, has `effect=read_only` (or no effect), has attempts remaining, is inside its deadline, and has no cancellation request. The supervisor sets a future `not_before_at` backoff timestamp and records `automatic_replay=False`.

Recovery does not run the step. A later `goal run` call respects `not_before_at` and returns `retry_backoff` until the scheduled time. A cancelled or expired workflow reconciles uncertain steps as cancelled and does not authorize retries.

## 8. Approval and evidence semantics

`WorkflowSupervisor.get_workflow` now exposes `current_approval_valid`, computed from the workflow's persisted approval event and current contract/scope binding. `load_goal_execution` reports approval as approved only when this current approval receipt is valid; a merely non-awaiting state is not enough.

After recovery, the workflow must still pass the normal supervisor approval, immutable-contract, fixed-DAG, task-specific preflight, analyzer and independent verifier checks. The original task workflow approval code remains required for any later `goal run`.

## 9. Files changed

| Path | Change |
|---|---|
| `mythic_brain/goal_execution.py` | Added cancellation requests, safe recovery, static report reproduction, Router Web orphan-report verification, typed handoff restoration, deadline/cancellation handling and retry backoff response. |
| `mythic_brain/workflow_supervisor.py` | Added local read-only step-reconciliation receipt validation; receipt lookup now includes evidence-backed reconciled success; typed handoffs accept such a success only with its valid receipt; workflow state exposes current approval validity. |
| `mythic.py` | Added `goal cancel` and `goal recover`; interactive help updated. |
| `tests_defensive/test_goal_execution.py` | Added cancellation, idempotency, worker-stop attestation, retry backoff, cancelled-run blocking, static report recovery, Router Web orphan report recovery and CLI regressions. |

## 10. Validation

Validation used the project's local `.venv` (Python 3.12.10, pytest 9.2.0):

| Check | Result |
|---|---:|
| Full `tests_defensive` suite, 26 December 2026 | **604 passed, 3 skipped** |
| Subtests | **102 passed** |
| Full-suite elapsed time | **204.75 seconds** |
| Stage 7D goal-execution/supervisor/handoff/CLI integration set | **91 passed** |
| Touched-module Python compilation | Passed |
| `git diff --check` | Passed; Git emitted line-ending conversion warnings for unrelated pre-existing files only |
| Ruff | Not run; Ruff is not installed in the active project virtual environment |

The three skipped tests are not counted as passes. The full suite includes existing supervisor, adapter, execution telemetry, task-contract, evidence, and independent-verifier regressions alongside the Stage 7D cancellation and recovery tests.

## 11. Boundaries and remaining work

Stage 7D applies only to the two Stage 7C local read-only adapters. It does not enable recovery or goal-driven execution for Dynamic Paths, Crypto Blessed, TunnelMadness, ARTEX or arbitrary external services. Those profiles require their own live authorized-lab validation, safe recovery evidence model, operator controls and end-to-end tests before being considered for an allowlist expansion.

The previous-process-stopped flag remains an operator attestation. The platform does not yet have a reliable external process supervisor that can independently prove all prior worker processes have terminated. The system must continue to refuse recovery unless this explicit attestation is provided.

## 12. Next stage

Stage 7E will expand specialist task coverage only through evidence-backed contracts, test fixtures and isolated/non-invasive validation. Stage 7F will unify completion-verification semantics across additional supported task families. Stage 7G will improve progress reporting, clarification and operator experience. Broader real-world readiness must be demonstrated one adapter and one authorized environment at a time; passing unit tests alone is not live validation.
