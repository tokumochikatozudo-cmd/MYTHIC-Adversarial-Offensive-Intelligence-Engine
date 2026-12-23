# Stage 5B — Durable Workflow Supervision and ARTEX Submission Integration

**Date:** 2026-12-19
**Status:** Implemented and regression-validated at source level; production/live validation remains pending
**Workspace:** `<HISTORICAL_WORKSPACE_ROOT>`

## 1. Objective and boundary

Stage 5B introduces durable workflow state around the versioned task contracts
from Stage 5A. The immediate objective is to make task graphs, approvals,
checkpoints, retries, cancellation and uncertain outcomes persist safely across
process interruptions.

The durable supervisor is now connected to the existing one-shot ARTEX dispatch
path through `mythic_brain/workflow_dispatch.py`. This is a bounded, synchronous
single-step submission bridge for the existing `service_inventory` adapter, not
a general DAG worker runtime. It does not poll ARTEX task completion, supervise
the task's internal workers, or independently verify challenge deliverables.
The one-shot marker is now backed by a write-ahead no-replay intent in the
workflow database, committed before the marker and before the first ARTEX POST.
The database intent remains authoritative if the marker or mutable plan state is
lost.

Only the existing `service_inventory` class with its registered bounded ARTEX
adapter can be represented as a workflow. CTF artifact analysis and bug-bounty
scope review remain contract-only and are rejected before persistence.

## 2. Implementation

Added `mythic_brain/workflow_supervisor.py` and
`tests_defensive/test_workflow_supervisor.py`.

### 2.1 Durable store

- Local SQLite database at
  `%LOCALAPPDATA%\MYTHIC\orchestration\workflows.sqlite3` (or
  `~/.mythic/MYTHIC/orchestration/workflows.sqlite3` when `LOCALAPPDATA` is not
  available).
- Schema version 1; SQLite WAL mode, `synchronous=FULL`, foreign keys, a
  15-second busy timeout, and `BEGIN IMMEDIATE` for state-changing transactions.
- Separate workflow, step and event tables. Event rows have database triggers
  preventing update/delete and a per-workflow SHA-256 hash chain.
- The event stream is bounded to 10,000 events per workflow and each event
  payload is limited to 16 KiB. A workflow is limited to 64 steps.
- Contract, scope, task identity, graph, deadline and approval digest are checked
  when the workflow is read or changed. The event chain is verified before a
  transition. Manual edits that change the state to `ready` cannot bypass the
  operator approval receipt or a durable cancellation request.
- Workflow reads also compare mutable step states, attempt counts, local
  idempotency keys, retry deadlines, success digests and aggregate workflow state
  against the append-only transition receipts. These checks run before state
  transitions as well as on reads. Direct edits that falsely mark a pending step
  or workflow as successful, or shorten a retry backoff, are rejected.

The hash chain is tamper-evident, not a digital signature. An actor able to
rewrite the entire database and recompute every digest could forge a new local
history. File-system access control, backups and operational retention remain
deployment responsibilities.

### 2.2 DAG and approval integrity

- Step IDs are unique, bounded identifiers. Dependencies must exist and the
  graph must be acyclic.
- Every step capability must already be present in the immutable task contract
  and marked implemented in the registry. A caller cannot add capabilities.
- Effect classification is policy-bound by capability. In particular,
  `non_destructive_lab_inventory` is classified as `remote_mutation` because the
  existing ARTEX adapter creates an ARTEX company/task even though the
  target-side inventory is non-destructive. It cannot be reclassified as
  read-only to gain retry permission.
- The approval digest binds workflow ID, task-contract digest, scope digest,
  complete DAG and deadline. Approval requires the exact generated approval
  code and an explicit authorization confirmation.
- Replanning is append-only: it can add nodes and dependencies within the same
  contract/capability envelope, but cannot replace existing nodes or widen
  scope. A replan changes the graph digest, invalidates the prior approval and
  returns the workflow to `awaiting_approval`.

The approval confirmation is currently a Python API argument, not a separately
authenticated operator identity or hardened approval UI. Do not treat this
module alone as an authentication boundary.

### 2.3 Step lifecycle, retry and idempotency

- Step claims are transactional and use an unguessable per-claim lease token.
  Stale or incorrect tokens cannot complete, fail, heartbeat or acknowledge
  cancellation for a step.
- Each attempt receives a deterministic local idempotency key of the form
  `workflow_id:step_id:attempt`. The key is stored with the claim and is unique
  in the database. It is a local deduplication record; it is not yet propagated
  to an ARTEX server-side idempotency API.
- Concurrent running steps are capped at four.
- Automatic retry is allowed only when the step is classified `none` or
  `read_only`, explicitly marked idempotent, requests a retryable failure, and
  remains below its maximum attempt count.
- Retry backoff is exponential from five seconds and capped at 60 seconds.
  A claim before `not_before_at` is rejected. The maximum configured attempts
  per step is five.
- `remote_mutation` is forced to non-idempotent, one attempt and an
  operator-approved capability. A failed or interrupted remote mutation is
  marked `interrupted_unknown`, not `failed`, because a transport error does not
  prove that the remote action did not occur. It is never automatically replayed.
- A plan is reserved by at most one workflow using a unique SQLite plan-binding
  row and a matching append-only event. The binding is included in the workflow
  approval receipt. The event, unique reservation, plan approval digest and
  workflow lease must all agree before the ARTEX dispatch boundary is crossed.
- Immediately before the filesystem marker and before the first ARTEX POST,
  `dispatch_plan` commits an `artex_dispatch_intent_committed` write-ahead event
  to the workflow database. The event binds the exact plan ID, plan approval
  digest, binding digest, step attempt and local idempotency key. Once committed,
  it is a no-replay barrier even if the marker or mutable plan JSON is lost.
  A crash after this event but before the marker may leave a false-positive
  uncertain workflow; that conservative outcome is preferable to risking a
  duplicate remote mutation.
- New plan schema v3 binds a deterministic ARTEX company name derived from the
  complete plan UUID and the exact MYTHIC architecture-snapshot version/hash.
  ARTEX task creation checks the expected snapshot before creating the company.
  This deterministic company identity makes an interrupted multi-request
  company/task submission discoverable without issuing another POST.

### 2.4 Deadlines, cancellation and recovery

- Workflow deadlines are bounded by the task class runtime ceiling. A deadline
  prevents new claims and cancels pending steps.
- Cancellation is cooperative. Pending steps are cancelled immediately; active
  steps must acknowledge the request. An in-flight remote mutation becomes
  `interrupted_unknown` even when cancellation is acknowledged.
- Heartbeat age alone does not prove that a worker has stopped. Recovery
  therefore requires an explicit `confirm_process_stopped=True` assertion before
  running steps are moved to `interrupted_unknown`.
- An operator can reconcile an uncertain step as succeeded, failed or cancelled.
  Declaring success requires a SHA-256 evidence reference and an explicit
  operator confirmation. The module records the reference; it does not
  independently inspect or validate the referenced evidence.
- The ARTEX bridge does not accept a bare digest as proof of successful remote
  submission. `complete_step` and successful remote-mutation reconciliation
  require a receipt tied to the exact bound plan. The bridge obtains that receipt
  from read-only ARTEX endpoints and verifies task ID/name, exact company link,
  exact single-host scope, exactly one goal matching the approved objective,
  target gate, turbo setting, and
  the exact approved MYTHIC context snapshot digest.
- An uncertain step can be explicitly retried only if it is idempotent and
  non-mutating, has attempts remaining, is still within deadline, and no
  cancellation has been requested. This is an operator-authorized retry with
  backoff, not automatic crash replay. Remote mutations can never use this path.

## 3. State model

Workflow states include `awaiting_approval`, `ready`, `running`,
`cancellation_requested`, `completed`, `failed`, `cancelled`,
`needs_reconciliation`, and `deadline_exceeded`.

Step states include `pending`, `running`, `succeeded`, `failed`, `cancelled`,
and `interrupted_unknown`.

`interrupted_unknown` is intentionally non-terminal for operational purposes:
it blocks new claims until an operator resolves the external outcome or
authorizes a safe idempotent read-only retry. The supervisor never interprets a
network exception, process exit, or expired deadline as proof that a remote
mutation did not happen.

## 4. Cross-store ARTEX integration

Added `mythic_brain/workflow_dispatch.py` and extended the existing ARTEX adapter
and plan dispatcher.

### 4.1 Dispatch protocol

1. `workflow-create` loads one unexpired, unsubmitted schema-v3 plan, creates a
   one-step workflow, and binds the exact plan ID, approval digest, deterministic
   company name, target, task name and timeout before the workflow can be
   approved.
2. `workflow-dispatch` requires both the plan approval code and workflow approval
   code, plus an explicit authorized-lab confirmation. It approves the workflow,
   claims the remote-mutation step, and passes the workflow ID, lease token and
   supervisor instance into `dispatch_plan`.
3. `dispatch_plan` rejects schema-v3 calls that do not carry a current workflow
   lease. It validates the bound plan and current approval before authentication
   and again after authentication immediately before creating the one-shot
   dispatch intent. The write-ahead intent is committed to SQLite before the
   filesystem marker is created.
4. After persisting the marker and dispatching plan state, it rechecks the lease,
   deadline and cancellation event immediately before the first ARTEX POST. A
   cancellation observed at that point prevents the POST; a cancellation after
   the request is in flight cannot roll back the remote action and requires
   read-only reconciliation.
5. The existing ARTEX adapter performs the company/task creation. The bridge
   then reads ARTEX task detail, scope, goals and mounted MYTHIC context. It only
   records a succeeded submission step when every field matches the approved
   plan and the snapshot digest. The workflow's completion receipt is committed
   in the same SQLite transaction as the step transition and event.

Legacy schema-v1/v2 plans remain readable and retain the old direct-dispatch
path for compatibility. New schema-v3 plans cannot bypass the durable workflow
supervisor through `orchestrate dispatch` or a direct `dispatch_plan` call.

### 4.2 Crash windows and restart reconciliation

- **Before any durable dispatch intent:** if the old process is confirmed
  stopped, the plan is still `awaiting_approval`, and neither the write-ahead
  intent nor marker exists, the claim can be released for a safe pre-dispatch
  retry.
- **Intent committed, marker not written:** no ARTEX POST has yet been issued by
  this code path, but the durable no-replay barrier is already present. The
  workflow remains uncertain and recovery performs read-only ARTEX lookup; it
  is not automatically released for retry.
- **Marker written, plan still pre-dispatch:** the bridge uses the deterministic
  company name to locate remote state. It does not infer success from a missing
  inventory match. The SQLite write-ahead intent remains authoritative even if
  the marker file is missing.
- **Company created, task not found:** the workflow remains
  `needs_reconciliation`. The partial company is not deleted and no task is
  submitted again automatically.
- **Task created, local plan/workflow receipt missing:** the bridge locates the
  exact company and task, verifies the scope, goal, target gate, turbo state and
  mounted architecture snapshot, then records the original task reference. It
  never sends a second POST.
- **Duplicate, malformed, missing, or mismatched remote records:** reconciliation
  fails closed and leaves the step uncertain for operator inspection.

The `workflow_plan_bindings` table enforces one plan reservation per workflow
database. The matching append-only event is hash-chained; reads cross-check the
event payload against the unique reservation row. The workflow approval receipt
also binds that exact record.

`workflow-reconcile` requires `confirm_process_stopped=True`. It performs only
read operations against ARTEX. It cannot resume or repeat the original POST.
The absence of a company/task from a possibly incomplete remote inventory is
not treated as proof that no request committed.

## 5. Validation

The new focused test module covers:

1. Persistence across supervisor re-instantiation and event-chain verification.
2. Rejection of contract-only classes, unregistered capabilities and
   capability/effect misclassification.
3. DAG cycles, duplicate IDs, invalid retry contracts and step limits.
4. Dependency gating, lease fencing, completion and workflow terminal states.
5. Idempotent read-only retry backoff and distinct attempt keys.
6. No retry for remote mutations; failure/cancellation/interruption becomes
   `interrupted_unknown` and requires reconciliation.
7. Operator-authorized retry after crash only for safe idempotent read-only work.
8. Cooperative cancellation, deadline enforcement and uncertain remote work
   at deadline boundaries.
9. Scope-preserving append-only replanning and renewed approval.
10. Append-only event triggers, hash-chain tamper detection, manual state-edit
    resistance and the concurrent-step ceiling.
11. Write-ahead dispatch-intent durability when marker creation fails, and
    marker/plan-state loss after a successful remote submission.
12. Rejection of manually forged workflow/step completion state and preservation
    of `needs_reconciliation` when cancellation is requested after an uncertain
    remote mutation.
13. Rejection of extra ARTEX task goals beyond the exact single approved goal.
14. Cancellation after marker persistence but immediately before the first
    ARTEX POST prevents the request from being sent and preserves uncertainty.
15. Direct modification of a persisted retry deadline is rejected before a
    subsequent step claim can bypass the recorded backoff.

Final focused and full regression results:

| Check | Result |
|---|---:|
| Focused workflow-supervisor, ARTEX adapter, unified orchestrator and dispatch integration suites | **118 passed, 90 subtests passed** |
| Full MYTHIC defensive suite | **367 passed, 2 skipped, 102 subtests passed** |
| Ruff lint — orchestration modules and focused tests | Passed |
| Ruff lint — ARTEX adapter/CLI | Passed with pre-existing baseline-rule suppressions |
| Ruff format check — all changed Python files | Passed |
| Python compilation — all changed Python files | Passed |
| `git diff --check` | Passed; pre-existing line-ending conversion warnings only |

## 6. Explicit limitations and remaining work

1. **No generic DAG worker runtime.** The only wired execution adapter is the
   single `service_inventory` ARTEX submission step. Arbitrary multi-step DAGs,
   concurrent workers and autonomous replanning are not yet executed by a
   background runtime.
2. **No ARTEX task terminal-state lifecycle integration.** A workflow marked
   `completed` means the submission and configuration receipt were verified; it
   does not mean the ARTEX task itself reached a terminal state.
3. **No independent deliverable verifier.** The current read-back verifier checks
   task configuration and context, not the correctness/completeness of findings
   or challenge outputs. Stage 5C remains necessary.
4. **No server-side idempotency.** Local reservations, workflow leases,
   deterministic company names, the durable write-ahead intent and the one-shot
   marker prevent MYTHIC from deliberately replaying a plan, but they cannot
   guarantee exactly-once remote semantics. Ambiguous outcomes remain at-most-once
   and require reconciliation.
5. **No authenticated operator identity.** The current API records an explicit
   boolean attestation and approval code; a production UI/identity binding and
   OS-level access policy remain to be designed.
6. **No backup/retention/compaction policy.** The local SQLite store needs an
   operational backup and retention plan before long-running deployment.
7. **No production/live validation.** No ARTEX task, CTF target, bug-bounty
   asset, HTB target, production service or external database was contacted or
   changed during this stage.

## 6. Changed files

- `mythic_brain/workflow_supervisor.py` — new durable state engine.
- `mythic_brain/workflow_dispatch.py` — one-step ARTEX submission and restart bridge.
- `mythic_brain/unified_orchestrator.py` — schema-v3 plan binding and workflow-lease enforcement.
- `mythic_brain/artex_adapter.py` — deterministic company identity and strict read-only submission verifier/locator.
- `mythic.py` — workflow create/show/cancel/dispatch/reconcile CLI commands.
- `tests_defensive/test_workflow_supervisor.py` — focused state, fault and
  tamper-resistance regression tests.
- `tests_defensive/test_workflow_dispatch.py` — cross-store failure/restart tests.
- `tests_defensive/test_artex_adapter.py` — ARTEX scope, goal and context verification tests.
- `tests_defensive/test_unified_orchestrator.py` — schema-v3 lease and legacy compatibility tests.
- `MYTHIC_ARCHITECTURE.md` — Stage 5B architecture and limits.
- `ARTEX_INTEGRATION.md` — operator workflow, cancellation and restart-recovery commands.
- `README.md` — Stage 5B implementation note and explicit execution boundary.
- `STAGE_4J_AUTONOMOUS_ORCHESTRATION_GAP_AUDIT.md` — Stage 5B roadmap progress.
- `STAGE_5B_DURABLE_WORKFLOW_SUPERVISOR_REPORT.md` — this report.

## 7. Final disposition

Stage 5B now includes a regression-tested durable state engine and a bounded
one-step MYTHIC-to-ARTEX submission bridge with dual approval, unique plan
reservation, lease enforcement, exact remote read-back verification and
restart reconciliation. The write-ahead no-replay intent closes the marker-loss
window; state reads cross-check mutable rows against append-only transition
receipts; and a final pre-POST cancellation check prevents a cancellation already
observed by MYTHIC from starting the remote request. This closes the one-step
dispatch-integration gap at source level.

It is **not** a continuous autonomous tournament runtime. No live ARTEX task was
created in this stage, no production ARTEX container/database was restarted or
migrated, and no CTF/bug-bounty/HTB target was contacted. The next engineering
milestone is Stage 5C: independent, task-class-specific verification of ARTEX
deliverables and task terminal outcomes, followed by a generic worker/DAG runtime
and controlled benchmark validation.

## Subsequent milestone update — 2026-12-19

The next two connected milestones have since been implemented at source/test
level:

- **Stage 5C:** `workflow-verify` adds read-only independent completion
  verification for `service_inventory`, including content-addressed deliverable
  manifests and ARTEX source-record provenance. It does not expand the supported
  executor set or prove the factual truth of ARTEX observations. See
  `STAGE_5C_INDEPENDENT_COMPLETION_VERIFICATION_REPORT.md`.
- **Stage 5D:** immutable, human-reviewed adaptive runtime profiles now tune
  only bounded timeouts and evidence page size. Schema-v4 plans bind the profile
  and effective settings; five paired verified cases and explicit approval are
  required before activation. No production profile has been activated. See
  `STAGE_5D_CONTROLLED_ADAPTIVE_RUNTIME_REPORT.md`.

These later changes supersede the Stage 5B report's statement that independent
completion verification was still future work. They do not change the historical
Stage 5B test results or its no-live-deployment status.
