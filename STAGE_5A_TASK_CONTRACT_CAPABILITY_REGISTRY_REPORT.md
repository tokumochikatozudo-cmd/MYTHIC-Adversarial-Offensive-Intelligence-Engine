# Stage 5A — Universal Task Contract & Capability Registry

**Date:** 2026-12-19
**Status:** Implemented and regression-validated
**Workspace:** `<HISTORICAL_WORKSPACE_ROOT>`

## 1. Objective

Stage 5A establishes a common, versioned contract for MYTHIC assignments and a
central capability registry. Its purpose is to stop the orchestration layer
from treating every incoming assignment as the same fixed ARTEX task, while
also preventing a model, caller or malformed plan from inventing capabilities,
changing scope, or claiming that an unimplemented adapter exists.

The word *universal* describes the shared task-envelope format and registry
mechanism. It does not mean that every conceivable task is accepted or that
every registered task class is executable.

## 2. Implemented architecture

### 2.1 Registry module

Added `mythic_brain/task_registry.py`.

The module contains:

- Frozen `TaskClass`, `Capability`, and `InputField` definitions.
- Runtime-immutable `TASK_CLASSES` and `CAPABILITIES` mappings.
- Separate implementation and validation statuses, so a registered class,
  implemented adapter, regression-tested path, and live-validated workflow are
  not conflated.
- `validate_registry()` checks at import time for dangling capability references,
  unsupported scope/execution modes, invalid input schemas, duplicate inputs or
  capabilities, invalid resource limits, unimplemented executor claims, and
  missing approval requirements for network or target-mutating capabilities.
- `get_task_class()` for deterministic class resolution.
- `create_task_envelope()` for generating a contract from registered inputs.
- `validate_task_envelope()` for recomputing all policy-owned fields and
  rejecting changes to scope, capabilities, executor, limits, approval,
  required outputs, or verification checks.
- `registry_catalog()` for a JSON-safe operational view of task classes and
  capabilities.

Callers may supply only the inputs declared by the selected class. They cannot
provide their own capability list, execution adapter, resource ceilings,
approval status, expected outputs, or completion checks.

### 2.2 Registered task classes

| Task class | Scope | Implementation status | Validation status |
|---|---|---|---|
| `local_artifact_review` | Verified local intake | Existing static planner; no autonomous executor | Unit/regression tested; no autonomous execution |
| `ctf_artifact_analysis` | Supplied challenge artifacts and written rules only | Contract only; no executor | Not implemented |
| `bug_bounty_scope_review` | Supplied program policy, asset-scope and evidence documents only | Contract only; no active-testing adapter | Not implemented |
| `service_inventory` | One explicitly authorized RFC1918 IPv4 lab host | Existing bounded ARTEX adapter | Unit/regression tested; no live tournament validation |

The CTF contract explicitly sets `network_access=false`. The bug-bounty contract
explicitly sets `active_testing=false`. They describe offline analysis and scope
review, not active challenge execution or testing of program assets. This avoids
presenting a policy/schema declaration as a working security-testing engine.

### 2.3 Capability registry

Registered capabilities are:

- `local_artifact_intake`
- `static_artifact_review`
- `evidence_provenance_validation`
- `ctf_artifact_analysis`
- `bug_bounty_scope_review`
- `non_destructive_lab_inventory`

Each capability records its implementation status/reference, validation status,
network-access effect, target-mutation effect, and operator-approval requirement. A class may
reference only known capabilities. Network access or target mutation requires
operator approval; the current CTF and bug-bounty document-only classes cannot
reference network or target-mutating capabilities.

### 2.4 Contract structure

Each generated envelope contains:

- Contract schema version, MYTHIC-generated task ID and timezone-aware creation
  timestamp.
- Task class ID and class version.
- Registry-owned objective and validated inputs.
- Deterministically derived scope.
- Capability references, execution-adapter status, and explicit validation status.
- Explicit validation status, distinct from implementation status.
- Resource ceilings (`max_runtime_seconds`, `max_input_bytes`, `max_artifacts`).
- Human-approval requirements and an explicit assertion that the contract alone
  does not authorize execution.
- Required outputs and independent verification checks.
- Initial state `proposed`.

Input validation rejects unknown/missing keys, invalid identifiers, duplicate or
oversized artifact-reference lists, incorrect primitive types, non-RFC1918
targets, special-purpose IPv4 addresses, and a missing service-inventory
authorization attestation. Inputs are normalized before they are placed in the
contract.

## 3. Unified orchestrator integration

`mythic_brain/unified_orchestrator.py` now derives its dispatchable
`TASK_PROFILES` from the registry. Only classes declaring the existing ARTEX
adapter are exposed to the current dispatcher; the CTF and bug-bounty classes
cannot be dispatched through it.

New orchestration plans use schema version 2 and include a task contract in the
immutable approval-digest field set. The loader validates the contract against
the registry and verifies that its class and single-host scope match the plan.
Changing the contract, capability list, target, or goal invalidates the saved
plan and its approval digest.

Schema-v1 orchestration plans remain readable using their original immutable
field set. A regression test constructs a legacy record and verifies that the
new loader can still read it. New plans are schema v2.

The existing two-model triage, explicit operator approval, one-shot dispatch
marker, ARTEX adapter, and server-side scope controls remain in place. Model
output cannot choose a new task class or add capabilities.

## 4. CLI additions

### Inspect the registry

```powershell
py -3.12 mythic.py brain catalog
```

### Create a CTF artifact-analysis contract preview

```powershell
@'
{"challenge_id":"final-ctf-01","rules_ref":"rules-v1","artifact_refs":["artifact-01","artifact-02"]}
'@ | Set-Content -Encoding ASCII "$env:TEMP\mythic-ctf-contract-inputs.json"
py -3.12 mythic.py brain contract --task-class ctf_artifact_analysis --inputs-file "$env:TEMP\mythic-ctf-contract-inputs.json"
```

### Create a bug-bounty policy/scope contract preview

```powershell
@'
{"program_id":"program-01","policy_ref":"policy-v1","asset_scope_ref":"scope-v1","evidence_refs":["evidence-01"]}
'@ | Set-Content -Encoding ASCII "$env:TEMP\mythic-bounty-contract-inputs.json"
py -3.12 mythic.py brain contract --task-class bug_bounty_scope_review --inputs-file "$env:TEMP\mythic-bounty-contract-inputs.json"
```

`brain contract` accepts either `--inputs-file` or `--inputs-json`. The file
path must be local, resolve to a regular file, and contain no more than 64 KiB
of UTF-8 JSON. The contract command validates and prints a preview only; it does
not persist a workflow, contact a target, create an ARTEX task, or authorize
execution.

## 5. Changed files

- `mythic_brain/task_registry.py` — new registry and contract validation.
- `mythic_brain/unified_orchestrator.py` — registry-backed profile selection,
  schema-v2 task-contract binding, and schema-v1 compatibility.
- `mythic.py` — `brain catalog` and `brain contract` commands.
- `tests_defensive/test_task_registry.py` — new registry, input, scope, and
  tamper-resistance tests.
- `tests_defensive/test_unified_orchestrator.py` — contract persistence,
  digest-integrity and legacy schema compatibility tests.
- `README.md` — operator commands, limitations and Stage 5A development log.
- `MYTHIC_ARCHITECTURE.md` — Stage 5A system-boundary and contract description.
- `STAGE_4J_AUTONOMOUS_ORCHESTRATION_GAP_AUDIT.md` — roadmap renumbered to
  Stage 5A onward, per project-owner decision.

## 6. Validation results

| Check | Result |
|---|---:|
| Full MYTHIC defensive suite | **310 passed, 2 skipped, 102 subtests passed** |
| Ruff lint — registry, orchestrator, new and modified tests | Passed |
| Ruff lint — `mythic.py` with pre-existing `F841` ignored | Passed |
| Ruff format check — new registry and registry tests | Passed |
| Python compile — CLI, registry and orchestrator | Passed |
| `git diff --check` | Passed; existing CRLF conversion warnings only |
| `brain catalog` CLI | Passed; all four classes, six capabilities, implementation statuses and validation statuses displayed |
| CTF contract CLI preview | Passed; artifact-only scope and contract-only execution status verified |
| Bug-bounty contract CLI preview | Passed; program-documents-only scope and no active testing verified |
| Orchestrator schema-v2 plan and dispatch regression | Passed in full suite |
| Legacy schema-v1 plan read compatibility | Passed in full suite |

The repository has a pre-existing Ruff `F841` unused local (`script`) in
`mythic.py` outside the Stage 5A change. The CLI file was linted with only that
existing finding ignored; no new finding was reported. Existing formatting
differences in the larger pre-existing orchestrator and CLI files were not
reformatted wholesale to avoid unrelated working-tree churn.

## 7. Explicit limitations and handoff

Stage 5A is a contract/registry foundation, not the completed autonomous task
runner. Specifically:

1. CTF artifact analysis has no execution adapter yet.
2. Bug-bounty program-scope review has no execution adapter or active-testing
   workflow yet.
3. Local artifact review has an existing deterministic planner, but no
   MYTHIC-level autonomous executor.
4. Resource ceilings for contract-only classes are metadata until a supervisor
   and adapter enforce them. The existing ARTEX service-inventory path retains
   its own bounded timeout and target controls.
5. Required-output and verification declarations are not yet run by a common
   independent completion verifier.
6. Task envelopes are generated and validated, but a durable multi-step task
   supervisor, checkpoint/recovery state machine, and execution-event history
   belong to Stage 5B.

No ARTEX task was created. No external CTF target, bug-bounty asset, HTB target,
production service, or database was contacted or changed. Existing user changes
were preserved; no commit, reset, clean or destructive Git operation was run.

## 8. Stage disposition

**Stage 5A is implemented and regression-validated.** The next stage is **Stage
5B — Durable Workflow Supervisor**, which should consume these versioned task
contracts and add persistent DAG execution, checkpoints, idempotency, bounded
retry/recovery, cancellation, event history, and scope-preserving replanning.
Stage 5B must not make contract-only task classes executable until their
adapters, policy checks, and completion verifiers are independently tested.
