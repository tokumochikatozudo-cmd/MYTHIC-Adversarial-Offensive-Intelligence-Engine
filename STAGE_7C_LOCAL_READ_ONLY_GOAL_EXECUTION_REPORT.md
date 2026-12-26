# Stage 7C — Local Read-Only Goal Execution

**Status:** Implemented and validated against the full local defensive regression suite.
**Scope:** Explicit preparation, approval and execution of two registered local-only analysis workflows.
**Runtime:** `D:\MYTHIC-Workspace\MYTHIC` / Python 3.12.10 project virtual environment.

## 1. Objective and boundary

Stages 7A and 7B can record a natural-language goal and determine whether a task contract and adapter are registered. Stage 7C adds the next bounded step: it can create and run an existing durable workflow after a separate operator action.

This first execution coordinator deliberately has a smaller allowlist than MYTHIC's general adapter registry. It only permits:

1. `ctf_static_artifact_review` — local, bounded CTF artifact metadata/static analysis with independent reproduction of the analysis report.
2. `ctf_router_web_firmware_analysis` — local, read-only firmware and embedded-web analysis with independent report verification.

Both workflows use fixed `preflight -> analyze -> verify` DAGs. Every step must be classified `read_only` and idempotent. Every capability must have `network_access=False` and `target_mutation=False`; the task and adapter must both retain their operator-approval requirement.

Stage 7C explicitly excludes Dynamic Paths, Crypto Blessed, TunnelMadness, ARTEX service inventory, shell access, generic subprocess use, arbitrary plugins and any adapter with remote/network or target-mutating capabilities. Their presence elsewhere in the project does not make them reachable through this coordinator.

## 2. Implementation

New module: `mythic_brain/goal_execution.py`.

Public functions:

- `prepare_goal_execution(goal_id, ...)`: reloads and verifies the goal and capability-resolution receipt, enforces the Stage 7C local-only allowlist, checks capability effects, creates an existing `WorkflowSupervisor`-backed workflow in `awaiting_approval`, validates its exact inputs and DAG, and persists an execution binding.
- `load_goal_execution(execution_id, ...)`: verifies the execution-record digest, source goal, resolution and registry snapshot, workflow contract/scope digests, current workflow approval digest, fixed step graph and task inputs.
- `run_goal_execution(execution_id, workflow_approval_code, confirm_local_read_only=True, ...)`: requires the separate explicit local-read-only confirmation and workflow approval code, revalidates the binding, and delegates to the existing statically registered workflow runner.

The module does not implement a second workflow engine. The existing workflow supervisor, workflow database, task contract, adapter dispatcher, local analyzers and independent verifier remain the sources of truth.

## 3. Two-step operator workflow

First, prepare the workflow:

```powershell
py -3.12 .\mythic.py goal prepare <goal_id>
```

Preparation creates an `awaiting_approval` workflow and prints its workflow-specific approval code. It does **not** start analysis. The durable goal-execution record stores only the SHA-256 digest of the approval code; the existing workflow database retains its own approval state and code according to the supervisor's existing schema.

After inspecting the task class, local-only adapter, workflow steps and limitations, the operator explicitly starts it:

```powershell
py -3.12 .\mythic.py goal run <execution_id> --approval-code "<workflow-approval-code>" --confirm-local-read-only
```

The `--confirm-local-read-only` switch is required by the parser and checked again by the execution function. The existing task-specific workflow then approves its own workflow record and runs its fixed read-only DAG. A goal statement by itself cannot trigger this operation.

Inspect its status and verification receipt:

```powershell
py -3.12 .\mythic.py goal execution-show <execution_id>
```

From WSL, prefix each command with `bash ./start-mythic.sh`.

## 4. Durable binding and failure handling

The execution receipt binds:

- goal ID and goal integrity digest;
- deterministic resolution ID and integrity digest;
- the registry snapshot digest;
- exact allowlisted task class, adapter identity/version and capability effect metadata;
- workflow ID, task-contract digest and immutable scope digest;
- approval-code SHA-256 (not plaintext);
- explicit local-only/read-only/no-network/no-target-mutation policy.

Preparation uses a write-ahead intent record. If the process stops while workflow creation is in progress, a subsequent call refuses to create a duplicate workflow automatically; the incomplete intent must be inspected and reconciled. A completed preparation is idempotently reused.

Before running, the coordinator revalidates the goal, resolution, current registry, workflow contract and workflow hash-chain state. The supervisor itself recomputes its workflow approval digest over the persisted step graph; changing a read-only step to `remote_mutation` invalidates that approval receipt. The coordinator additionally requires the fixed three-step graph and exact capability/input binding.

Failed, cancelled, interrupted-unknown or otherwise terminal non-ready workflows are not automatically replayed by Stage 7C. They remain visible through the durable workflow state for later explicit recovery design.

## 5. Independent verification semantics

The local workflows already contain their own independent verification step. Stage 7C requires:

- workflow state `completed`;
- all three steps succeeded;
- the event chain to validate;
- a durable success receipt for the `verify` step; and
- a `completion_verifier -> evidence_ledger` component handoff marked `independently_verified`.

This verifies the supported local analysis report against preserved inputs. It does **not** establish that a CTF challenge was solved, that an external service is vulnerable, or that an operator's broader objective has been met. The result reports `objective_truth_status=not_established_by_local_workflow_completion`.

## 6. Safety and non-execution guarantees

- No shell, subprocess, arbitrary import path or general-purpose code runner is exposed.
- Supplied source code and binaries are not executed by the two allowlisted analysis adapters.
- The workflows are local-only; no socket, target connection, ARTEX operation or network action is part of this coordinator.
- Source artifacts are read-only and preserved by the existing intake store.
- The generic CTF adapter inspects archive members under its bounded parser and does not extract members into the source tree.
- Every step is checked as idempotent/read-only before execution, and the supervisor validates its own fixed graph and approval digest.
- The separate approval code and explicit `--confirm-local-read-only` are required before execution.
- Remote-capable task classes are refused even when Stage 7B can resolve them in the broader registry.

## 7. Validation

The Stage 7C test module performs two complete local synthetic runs through the actual goal interface, deterministic resolver, workflow preparation, explicit approval gate, registered analyzer, independent verifier and workflow event ledger: a minimal ELF CTF artifact and a structurally valid Router Web ZIP/ext2 fixture using a controlled read-only `debugfs` response. It verifies that supplied bytes remain unchanged, sensitive fixture values are redacted from the Router Web report, repeat execution does not rerun completed steps, invalid codes/confirmation do not start work, remote-capable task classes are excluded, and a persisted read-only step cannot be reclassified as remote mutation.

Validation used the project's local `.venv` (Python 3.12.10, pytest 9.2.0):

| Check | Result |
|---|---:|
| Full `tests_defensive` suite, 26 December 2026 | **598 passed, 3 skipped** |
| Subtests | **102 passed** |
| Full-suite elapsed time | **216.37 seconds** |
| `tests_defensive/test_goal_execution.py` | **10 passed** |
| Touched-module Python compilation | Passed |
| `git diff --check` | Passed; only existing line-ending warnings from unrelated pre-existing files |
| Ruff | Not run; Ruff is not installed in the active project virtual environment |

The full defensive suite includes the Stage 7C tests along with the existing intake, planning, task registry, adapter, CTF, ARTEX, supervisor, telemetry, evidence and verification regressions. The three skipped tests are not counted as passes. Ruff is not installed in the active project virtual environment, so no Stage 7C Ruff success is claimed.

## 8. Remaining gaps

Stage 7C is not a universal execution engine. It can run only the two local analysis profiles above. It does not automatically recover uncertain workflows, and it does not activate network-backed CTF/ARTEX profiles. It also does not connect ChatGPT attachment objects or cloud-drive references directly; Stage 7A currently requires local paths.

The registered challenge-specific remote adapters have existing workflow approval and exact-scope restrictions, but still lack fresh live-target validation in the registry. This milestone does not claim that they are ready for live execution. Broadening the Stage 7C allowlist requires a separate review and validation milestone for each adapter; a passing unit suite is not a substitute for authorized lab integration evidence.

## 9. Next stage

Stage 7D will strengthen secure autonomy and recovery: approval freshness, workflow-to-goal continuation, cancellation, interrupted-state reconciliation, safe retry boundaries, and operator-visible progress. It must preserve the current distinction between local read-only analysis and any separately validated network-backed operation.
