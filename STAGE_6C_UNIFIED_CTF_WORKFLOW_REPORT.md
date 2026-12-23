# Stage 6C — Unified CTF Workflow Integration

**Date:** 2026-12-20
**Status:** Source implementation and regression validation complete
**Live remote execution during this stage:** None; no HTB session was opened
**Integrated task profile:** HTB Dynamic Paths v1

## 1. Objective

Promote the successful Dynamic Paths adapter from a standalone challenge runner
into the durable MYTHIC task-contract and WorkflowSupervisor lifecycle. Preserve
the distinction between task registration, workflow approval, one-shot external
execution, independent result verification, and operator reconciliation.

This is not a universal or unrestricted network executor. Only the registered
Dynamic Paths profile is executable in this stage, and its endpoint remains
fixed to the exact operator-provided instance. Other challenge types remain
disabled until their own adapter, scope model, verifier and fault tests exist.

## 2. Architecture change

### Task contract and capability registry

`mythic_brain/task_registry.py` now registers:

- Task class: `ctf_dynamic_paths_execution`, version 1.
- `ctf_dynamic_paths_preflight`: local, read-only, idempotent.
- `ctf_dynamic_paths_session`: one bounded remote session, explicitly approved,
  non-idempotent and at-most-once.
- `ctf_dynamic_paths_verification`: local, read-only, idempotent independent
  verification.

The immutable contract binds challenge ID, intake ID, planning-preview ID and
exact endpoint. The policy-owned scope explicitly records one TCP connection,
no host discovery, no port scanning, no endpoint expansion, no automatic retry,
and no remote command execution. Contract creation is non-authorizing.

### Shared WorkflowSupervisor lifecycle

`mythic_brain/workflow_supervisor.py` now accepts the implemented CTF task class
and enforces its exact graph:

```text
preflight (read-only, idempotent)
       |
       v
execute (one remote session, non-idempotent, max_attempts=1)
       |
       v
verify (read-only, idempotent)
```

The same SQLite workflow store, approval digest, leases, heartbeat, cancellation,
deadline handling, append-only event history and hash-chain verification used by
the ARTEX workflow are reused. CTF execution does not use or fabricate an ARTEX
plan binding.

### Pre-network run binding

`ctf_dynamic_paths.run_dynamic_paths()` now accepts an optional outer workflow ID
and a run-created callback. After the immutable run plan and solver snapshot are
persisted—but before the solver opens the socket—the callback appends the exact
run ID, plan digest and endpoint to the WorkflowSupervisor event chain.

The actual execution telemetry now carries the outer `wf-...` identity, while
the run-local manifest retains its own `dp-...` identity. The verifier checks
that relationship. This closes the previous gap where the CTF adapter had its
own run ID but no durable association with the generic supervisor workflow.

### At-most-once execution and recovery

- The remote step is fixed to one attempt and cannot be declared idempotent.
- A failed or interrupted remote session becomes `interrupted_unknown` and the
  workflow moves to `needs_reconciliation`.
- Recovery can retry only idempotent local CTF preflight/verification stages.
- The remote CTF session is never automatically replayed.
- Successful reconciliation requires the exact pre-network run binding, a
  matching endpoint/workflow identity, and a fresh `verify_dynamic_paths_run()`
  pass over the preserved plan, solver, transcript, result and event history.
- The supervisor checks that the reconciliation receipt's run ID matches the
  pre-network binding; a caller cannot substitute another run.

## 3. Files changed

**New**

- `mythic_brain/ctf_workflow.py` — shared workflow creation, approval-gated
  execution, preflight, heartbeat, verification and reconciliation.
- `tests_defensive/test_ctf_workflow.py` — workflow lifecycle and failure tests.
- `STAGE_6C_UNIFIED_CTF_WORKFLOW_REPORT.md` — this report.

**Updated**

- `mythic_brain/task_registry.py`
- `mythic_brain/workflow_supervisor.py`
- `mythic_brain/workflow_runtime.py` — local CTF stages are eligible for the
  same interruption-recovery rules as other idempotent local stages.
- `mythic_brain/ctf_dynamic_paths.py` — outer workflow identity and pre-network
  run binding callback.
- `mythic.py` — `ctf workflow-create`, `ctf workflow-run`, and
  `ctf workflow-reconcile` commands.
- `README.md`
- `tests_defensive/test_task_registry.py`
- `tests_defensive/test_ctf_dynamic_paths.py`

## 4. Operator workflow

Create the durable workflow. This performs local intake/preview validation and
persists the graph; it does not contact HTB:

```powershell
py -3.12 mythic.py ctf workflow-create `
  --intake-id <intake-id> `
  --planning-preview-id <preview-id>
```

Inspect the generated workflow and approval digest:

```powershell
py -3.12 mythic.py orchestrate workflow-show wf-<32-hex-id>
```

Execute only after reviewing the exact contract and approval code:

```powershell
py -3.12 mythic.py ctf workflow-run wf-<32-hex-id> `
  --workflow-approval-code MYTHIC-WF-APPROVE-<digest> `
  --confirm-authorized-htb-instance
```

If MYTHIC stops, first confirm that the old process has stopped. The shared
recovery command can retry local idempotent work but leaves a remote CTF step
uncertain:

```powershell
py -3.12 mythic.py orchestrate workflow-recover wf-<32-hex-id> `
  --confirm-previous-process-stopped
```

If a run identity was persisted, reconcile only after independent verification
of its preserved artifacts:

```powershell
py -3.12 mythic.py ctf workflow-reconcile wf-<32-hex-id> `
  --note "Preserved run independently verified; no replay" `
  --confirm-preserved-run
```

The existing standalone `ctf dynamic-paths` command remains available for
backward compatibility. New orchestrated work should use the workflow commands.

## 5. Validation

| Validation | Result |
|---|---:|
| Full defensive suite | **471 passed** |
| Skipped | 2 |
| Subtests | 102 passed |
| Focused task/supervisor/CTF suite | **74 passed** |
| Ruff on all changed Python modules/tests | Passed |
| Python compilation | Passed |
| Existing Stage 6B Dynamic Paths run re-verification | Passed |
| CLI workflow-create help | Passed |
| `git diff --check` | Passed; only existing LF/CRLF warnings |

New tests cover exact endpoint/task-contract pinning, non-networking workflow
creation, approval gating, exact DAG enforcement, successful three-stage
execution through the shared supervisor, one-shot remote uncertainty/no replay,
local-only recovery, pre-network run binding, and evidence-bound reconciliation.
The adapter and verifier tests also confirm telemetry is attributed to the
outer supervisor workflow ID.

No remote CTF or ARTEX execution was performed during Stage 6C. The previously
completed Dynamic Paths run was independently re-verified after the code
changes; it remains intact.

## 6. Remaining integration boundary

1. **Crypto Blessed migration:** `crypto_blessed` still uses its dedicated
   standalone runner. It is not yet registered as a WorkflowSupervisor task
   class. It requires its own challenge-specific preflight, endpoint binding,
   run callback, telemetry identity and verifier integration before migration.
2. **Generic task runtime:** CTF currently has a registered workflow runner in
   `ctf_workflow.py` that shares the supervisor's persisted graph, leases and
   events. The general ARTEX `run_execution_workflow()` remains specialized to
   the service-inventory DAG. A future adapter-dispatch layer can unify both
   runners without turning the executor into an arbitrary command engine.
3. **Local integrity is tamper-evident, not hardware attested.** The event and
   content hashes do not defend against an attacker able to rewrite every local
   database and artifact and recompute all hashes.
4. **NariQ and ARTEX are not involved in this deterministic challenge profile.**
   Their live inference/integration release gates remain unchanged.

## 7. Engineering disposition

**Stage 6C is implemented and regression-validated for HTB Dynamic Paths.**
This is now a first-class, approval-gated task contract using MYTHIC's durable
workflow state machine, with a run identity committed before the external
session, plan-bound execution telemetry, independent verification and a
no-replay reconciliation path. It does not claim that every CTF class or every
MYTHIC executor has been generalized.
