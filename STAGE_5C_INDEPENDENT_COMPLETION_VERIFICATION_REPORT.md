# Stage 5C — Independent Completion Verification

**Date:** 2026-12-19
**Status:** Implemented and regression-validated at source level; live ARTEX task verification not performed
**Scope:** Post-submission task state, approved-scope consistency, evidence completeness, artifact integrity, source provenance, and durable verification receipts.

## 1. Executive decision

Stage 5B's `workflow.completed` state is deliberately unchanged: it means the
ARTEX submission and configuration receipt were verified. Stage 5C adds a
separate, read-only completion check after ARTEX reaches a terminal state. This
prevents the orchestrator from conflating a successful POST with a finished and
independently checked deliverable.

The verifier is currently implemented only for the bounded `service_inventory`
task class. It does not make the registered CTF or bug-bounty contract-only
classes executable, and it does not claim that source observations are
factually true merely because their provenance and hashes validate.

## 2. Implementation

### `mythic_brain/completion_verifier.py`

The verifier accepts the immutable task contract, durable workflow binding,
approved plan, fresh ARTEX submission receipt, ARTEX task evidence snapshot,
deliverable manifest, and local artifact root. It performs no network calls and
does not mutate the workflow or ARTEX.

It validates:

1. The task contract remains registry-valid and uses the implemented bounded
   `service_inventory` adapter.
2. The workflow ID, plan ID, approval digest, deterministic company identity,
   task ID, and submission receipt match.
3. ARTEX task and outcome IDs/statuses agree; `done` is required for verified
   completion. `failed`, `timeout`, and non-terminal states remain distinct.
4. The ARTEX task is linked to exactly the approved company, has target gate
   enabled, Turbo disabled, and retains exactly one approved objective.
5. The ARTEX scope is exactly the approved single private host. Allowed egress
   to a different host blocks verification.
6. Activity, findings, intents, exploration graph, retests, and egress streams
   explicitly report complete, untruncated state. Incomplete source views never
   become a verified result.
7. The independent submission receipt matches company, task name, target,
   objective hash, target gate, Turbo setting, and architecture-context hash.

### Deliverable manifest

Manifest schema version 1 requires exactly these top-level fields:

- `schema_version`, `workflow_id`, `task_id`, `task_class_id`,
  `task_class_version`
- `outputs`, `claims`, `limitations`

Exactly three output types are mandatory:

| Output type | Required content |
|---|---|
| `service_inventory` | JSON object with exact target, `collection_complete=true`, and a services array. Each service has a non-empty name, integer port 1–65535, protocol `tcp`/`udp`, and optional string version. |
| `scope_observation` | JSON object whose approved and observed target match, `scope_match=true`, and observed scope contains exactly the approved host. |
| `evidence_references` | JSON object containing ARTEX record references for activity, finding, graph-node, or intent records. Each reference is checked against the exact record ID and canonical record digest from the captured ARTEX bundle. |

Each output entry has `output_id`, `output_type`, relative POSIX `path`,
`sha256`, and `size_bytes`. Claims have unique IDs, non-empty text, and
references to known output IDs. Every output must be cited. The manifest must
also disclose explicit limitations.

Path traversal, absolute paths, symlink/junction components, duplicate JSON
keys, non-standard JSON constants, oversized files, duplicate output paths,
unknown claim references, missing ARTEX source records, duplicate source IDs,
and content/hash mismatches fail closed. Artifact paths are confined to the
operator-supplied root; each output is capped at 5 MiB and the manifest at 256
KiB.

### Workflow integration and persistence

`verify_dispatch_completion()` in `workflow_dispatch.py`:

- requires an already verified Stage 5B submission workflow;
- uses the separate ARTEX service identity and read-only verification/list
  endpoints only;
- obtains the activity page size from the plan-bound adaptive runtime settings;
- does not start, pause, resume, retry, or alter the ARTEX task;
- persists the result as a content-addressed immutable JSON report under
  `%LOCALAPPDATA%\MYTHIC\completion-verification\<workflow_id>`.

The new CLI is:

```powershell
py -3.12 mythic.py orchestrate workflow-verify wf-<32-hex-id> `
  --manifest C:\path\to\completion-manifest.json `
  --artifact-root C:\path\to\completion-artifacts
```

## 3. Result semantics

| Result | Meaning |
|---|---|
| `completed_verified` | Deterministic task-contract, identity, exact-scope, completeness, artifact-integrity, and source-provenance checks passed. Human review is still required. |
| `completed_unverified` | ARTEX reports terminal completion, but a deliverable or evidence-completeness check did not pass. |
| `partial` | ARTEX has not reached terminal `done`. |
| `failed` | ARTEX reports terminal failure. |
| `timed_out` | ARTEX reports terminal timeout. |
| `blocked` | Task identity, objective, approved scope, submission receipt, or policy boundary conflicts with the plan. |

The report includes a digest of the complete task snapshot, manifest digest,
artifact digests, claim/limitation counts, and check results. It does not store
the full ARTEX task bundle in the report. For schema-v4 plans it also records
the pinned runtime profile ID/hash and exact effective settings; these fields
allow Stage 5D to distinguish baseline runs from explicit candidate trials.

`completed_verified` is intentionally narrow: it proves that the submitted
deliverables match their manifest and that cited source records exist with the
recorded digests. It does not independently prove that ARTEX's sensors or worker
observations were truthful, that a service was really present, or that a claim
is semantically correct. It is not a substitute for human review or independent
reproduction.

## 4. Validation

Added coverage in:

- `tests_defensive/test_completion_verifier.py`
- `tests_defensive/test_workflow_dispatch.py`

The tests cover successful verification, active/non-terminal tasks, failed and
timed-out tasks, scope expansion, out-of-scope allowed egress, mismatched
submission receipts, inconsistent task/outcome state, incomplete ARTEX streams,
artifact hash tampering, path traversal, uncited outputs, missing/altered source
record digests, duplicate manifest keys, immutable report persistence, and
integration through the read-only ARTEX client boundary. The workflow remains
unchanged by verification.

## 5. Explicit limitations

1. Only `service_inventory` has a completion verifier. CTF and bug-bounty classes
   remain contract-only and are rejected by this verifier.
2. No live ARTEX task was created or checked during this implementation. The
   production task inventory was not modified.
3. ARTEX observations remain external claims. Hashes and source IDs establish
   integrity/provenance, not truth.
4. The manifest is operator-supplied. Its hash binds the exact files, but the
   manifest author is not cryptographically authenticated by this module.
5. The verification report is content-addressed and immutable through the
   application path, but local hashes are tamper-evident rather than a signature
   against an attacker able to rewrite all local files and recompute hashes.
6. The workflow supervisor remains a one-step submission bridge; no generic DAG
   worker runtime or background terminal-state poller is introduced here.

## 6. Changed files

- `mythic_brain/completion_verifier.py`
- `mythic_brain/workflow_dispatch.py`
- `mythic.py`
- `tests_defensive/test_completion_verifier.py`
- `tests_defensive/test_workflow_dispatch.py`
- `MYTHIC_ARCHITECTURE.md`
- `ARTEX_INTEGRATION.md`
- `README.md`
- `STAGE_5C_INDEPENDENT_COMPLETION_VERIFICATION_REPORT.md`

## 7. Disposition

Stage 5C is implemented and locally regression-tested for the supported task
class. It closes the gap between a verified ARTEX submission receipt and a
separate deterministic completion check. It does not claim live challenge
success or factual verification of ARTEX observations.
