# Stage 6D — Universal Registered Adapter Dispatch

**Date:** 2026-12-20
**Status:** Source implementation and full defensive regression validation complete
**Live CTF sessions started in this stage:** None
**Live ARTEX task submissions in this stage:** None

## 1. Objective

Remove the remaining execution-entry-point split between ARTEX and CTF profiles.
Provide one common runtime entry point and one static task-class-to-adapter
registry, migrate Crypto Blessed to the shared durable workflow lifecycle, and
make cross-component evidence handoffs explicit without turning advisory model
outputs into execution authority.

Universal means a common orchestration contract for independently registered
components. It does not mean arbitrary command execution, unrestricted target
access, dynamic imports selected by a model, or cross-profile authorization.

## 2. Implemented architecture

### Static adapter registry

New module: `mythic_brain/adapter_dispatch.py`.

The registry binds task-class ID/version to adapter ID/version, ordered
capabilities, execution kind and validation status. It validates itself against
`task_registry.py` on import and dispatch. Unknown, contract-only or mismatched
task classes fail closed. No model-supplied import path, executor name, command,
host or approval is accepted.

Registered execution profiles:

| Task class | Adapter | Shared supervisor | Validation status |
|---|---|---|---|
| `service_inventory` | ARTEX | Yes | Existing regression-tested adapter; live task creation not tested |
| `ctf_dynamic_paths_execution` | HTB Dynamic Paths | Yes | Previously live-completed and independently verified |
| `ctf_crypto_blessed_execution` | HTB Crypto Blessed | Yes | Unit/regression-tested; no live target validation |

### Common execution entry point

`workflow_runtime.run_execution_workflow()` now reads the immutable task class
from the persisted workflow and routes to the correct static adapter:

```text
persisted workflow task class
            |
            v
common run_execution_workflow()
            |
      static adapter map
       /      |       \
    ARTEX  Dynamic   Crypto
           Paths    Blessed
```

The former ARTEX-specific worker loop remains private to the ARTEX adapter. The
public runtime entry point now dispatches all three profiles. The
`adapter_dispatch.run_universal_workflow()` API and new CLI commands use this
same entry point rather than maintaining a second execution router.

### Crypto Blessed migration

New module: `mythic_brain/ctf_crypto_workflow.py`.

Crypto Blessed is now a registered task class with its own exact capability
triple and `preflight` → `execute` → `verify` graph. The original
`ctf_crypto_blessed.py` solver, archive/source integrity checks, isolated solver
environment, transcript, run report and independent verifier remain in place.

The migration adds:

- Durable SQLite workflow creation without network access.
- Exact endpoint and challenge identity pinned in the task contract.
- Explicit workflow approval and operator confirmation.
- One non-idempotent remote step with `max_attempts=1`.
- A pre-network run binding containing run ID, plan digest and endpoint.
- Outer workflow ID propagation into execution telemetry and preserved report.
- Independent verification before the workflow can complete.
- No-replay handling and reconciliation against the exact preserved run.

The existing standalone `ctf crypto-blessed` command remains available for
backward compatibility. New orchestrated work should use universal commands.

### Shared component handoffs

`WorkflowSupervisor.record_component_handoff()` and
`component_handoffs()` provide a typed, hash-chained interface for passing
artifact references between registered components. The event contains only
component IDs, artifact kind, SHA-256 and trust state—not artifact contents,
prompts, credentials or raw target values.

Registered handoff participants include OpenMythos, NariQ, MYTHIC orchestration,
intake, ARTEX and CTF adapters, evidence ledger, telemetry, completion verifier
and verified learning. Trust states distinguish advisory output, preserved
source provenance, adapter reports, source-bound measurements and independent
verification. Only `completion_verifier` may emit `independently_verified`.

Dynamic Paths and Crypto Blessed now record preflight → adapter, adapter →
verifier, and verifier → evidence-ledger handoffs. ARTEX dispatch records its
workflow receipt handoff to the ARTEX adapter. The handoff log preserves
provenance; it does not assert that every source claim is factually correct.

## 3. CLI additions

```powershell
py -3.12 mythic.py orchestrate adapter-catalog

# ARTEX service inventory
py -3.12 mythic.py orchestrate workflow-create-universal `
  --task-class service_inventory `
  --plan-id <plan-id>

# Dynamic Paths
py -3.12 mythic.py orchestrate workflow-create-universal `
  --task-class ctf_dynamic_paths_execution `
  --intake-id <intake-id> `
  --planning-preview-id <preview-id>

# Crypto Blessed
py -3.12 mythic.py orchestrate workflow-create-universal `
  --task-class ctf_crypto_blessed_execution `
  --intake-id <intake-id> `
  --planning-preview-id <preview-id>

# Inspect, then run with the exact approval code and profile confirmation
py -3.12 mythic.py orchestrate workflow-show <workflow-id>
py -3.12 mythic.py orchestrate workflow-run-universal <workflow-id> `
  --workflow-approval-code <workflow-code> `
  --confirm-authorized-htb-instance

# Reconcile an uncertain remote CTF session without replay
py -3.12 mythic.py orchestrate workflow-reconcile-universal <workflow-id> `
  --note "Preserved run independently verified" `
  --confirm-operator-reconciliation
```

ARTEX requires its additional plan-approval code and authorized-lab confirmation.
CTF profiles require exact spawned-instance confirmation. Reconciliation is
profile-routed and uses the selected adapter's independent verifier.

## 4. Local challenge intake performed

The supplied archive was found at `%USERPROFILE%\Downloads\crypto_blessed.zip`.
It was ingested locally through MYTHIC's intake pipeline and a non-authorizing
planning preview was created:

- Intake: `20261220T153748Z-216dcbf458`
- Planning preview: `20261220T153758Z-a1e881c7b5`
- Workflow: `wf-31feb65d615d44d2b068997da2c82efc`
- Final workflow state: `cancelled` after its 10-minute approval window elapsed
  before operator review
- Workflow event chain: valid
- Persisted graph: `preflight` → `execute` → `verify`
- Remote sessions started: zero

The workflow was created as a readiness check only. It was not approved or
executed; the expired approval window was closed through the normal durable
cancellation path. The approval code is intentionally not copied into this
report. A fresh workflow should be created when the operator is ready to review
and authorize a challenge session.

OpenMythos also classified a local, no-network crypto_blessed analysis request as
`local_defensive_review` with confidence 0.99245. This is advisory routing only;
it did not authorize the challenge session.

## 5. Live service readiness checks

### NariQ / OpenMythos

- OpenMythos environment, trained router checkpoint and taxonomy: ready.
- OpenMythos route inference: completed for the local CTF analysis request.
- NariQ loopback health endpoint: healthy.
- NariQ model listing: model reported loaded.
- One minimal NariQ inference smoke test with a 12-second timeout: timed out.
- Earlier Stage 6B attempts: two inference requests timed out at approximately
  90 seconds each.

No further inference retries were made. Health/model listing is not evidence of
successful generation; NariQ remains inference-unvalidated and must not be used
as a blocking dependency for the deterministic CTF workflow.

### ARTEX

- Loopback health: healthy.
- Readiness: ready.
- Database readiness: true.
- Read-only overview: successful.
- Observed service identity: `mythic-service`.
- Granted service scopes: `inventory:read`, `tasks:read`.
- Task-creation permission on this service identity: not present.
- Operator-profile task-creation permission: not verified in this stage.

No ARTEX task was created, started, paused or modified. A live task submission
must wait until the authorized operator identity and its required server-side
permission are independently verified.

## 6. Validation

| Validation | Result |
|---|---:|
| Full `tests_defensive` suite | **487 passed** |
| Skipped | 2 |
| Subtests | 102 passed |
| Focused task/supervisor/ARTEX/CTF/dispatch/handoff suite | **112 passed** |
| Ruff on all changed non-legacy modules and tests | Passed |
| Python compilation of changed runtime/CLI modules | Passed |
| CLI parser/help and adapter catalog | Passed |
| OpenMythos local route smoke test | Passed |
| ARTEX health/readiness/overview | Passed, read-only |
| NariQ generation smoke test | Timed out; recorded as unverified |
| `git diff --check` | Passed; only existing LF/CRLF warnings |

`mythic.py` still has repository-wide legacy Ruff findings (mostly long existing
CLI/help lines and broad exception handling). The new code passed the targeted
module checks; the legacy findings were not mass-reformatted because that would
create unrelated changes.

## 7. Remaining release gates

1. **NariQ generation:** Diagnose server scheduling, model execution and
   resource behavior, then obtain a successful bounded inference measurement.
   Until then, health-only status must not be presented as inference readiness.
2. **ARTEX write identity:** Provision or verify an operator identity with the
   exact server-side task-creation permission required by the approved adapter.
   The observed service principal is read-only and was not used for submission.
3. **Crypto Blessed live validation:** Run only after the operator reviews the
   exact current spawned instance and approves the persisted workflow. Then
   independently verify the preserved report and telemetry.
4. **Additional profiles:** Bug-bounty active testing and arbitrary challenge
   execution are not registered. Each requires its own scope, capability graph,
   independent verifier and fault-injection tests.
5. **Learning activation:** Verified handoffs can feed evidence and reviewed
   learning candidates; no automatic policy, target-scope or adapter activation
   is enabled.

## 8. Engineering disposition

**Stage 6D source implementation and defensive regression validation are complete
for the three registered execution profiles.** The architecture now has a common
runtime entry point, static adapter registry, shared durable supervisor,
profile-specific independent verification, content-addressed component handoffs
and preserved Crypto Blessed workflow migration.

This does not claim unrestricted arbitrary execution or successful live NariQ
generation/ARTEX task creation. Those two service-level gates are explicitly
measured and remain open. Existing workspace changes and submodule state were
preserved; no production ARTEX deployment, PostgreSQL migration or remote CTF
session was changed during this stage.
