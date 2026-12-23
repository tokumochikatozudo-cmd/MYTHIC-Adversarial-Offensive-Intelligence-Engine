# Stage 4J — Autonomous Orchestration Readiness Audit

**Date:** 2026-12-19
**Status:** Architecture audit completed; two bounded hardening fixes implemented
**Scope:** MYTHIC, OpenMythos, PentestGPT, ARTEX integration, task lifecycle,
evidence, verification, runtime performance, and repository reproducibility

## 1. Executive decision

MYTHIC has a meaningful defensive control plane, local intake/planning pipeline,
specialist review components, a narrow model-assisted ARTEX handoff, and a
substantial evidence/learning subsystem. It is **not yet a general autonomous
task-execution platform or tournament-ready end-to-end system**.

The current architecture is best described as a supervised integration of
specialist components around ARTEX, not as a general agent that can accept any
assignment and guarantee completion. ARTEX is the execution engine; MYTHIC
currently supplies a narrow, fixed task-creation path and read-only evidence
collection. The local `brain intake`/`brain plan` workflow creates bounded,
human-reviewable plans but does not execute those plans.

No system can honestly guarantee perfect results for arbitrary tasks. The
engineering target should instead be: supported task classes, explicit
capability contracts, bounded authority, resumable execution, independently
verifiable deliverables, and truthful partial/failure states.

## 2. Architecture and trust boundaries

### 2.1 MYTHIC control plane

- `mythic.py` exposes defensive assessment, model/runtime status, intake and
  planning, ARTEX evidence operations, feedback review, learning lifecycle, and
  the unified orchestrator CLI.
- `mythic_brain/intake.py` inventories local artifacts, stores content-addressed
  blobs, extracts metadata, and records scope/dependency/quality signals.
- `mythic_brain/planning.py` deterministically builds dependency-checked plans
  from verified intake records. Its task contract is static review; it does not
  execute the generated graph.
- `mythic_brain/orchestrator.py` invokes OpenMythos and PentestGPT as isolated
  review workers. The PentestGPT local-model path receives redacted source
  excerpts and has no shell/tool execution capability.
- `mythic_brain/unified_orchestrator.py` performs a narrow OpenMythos/NariQ
  triage, persists an expiring approval-bound plan, and dispatches one fixed
  ARTEX profile after an explicit operator approval.

### 2.2 Specialist components

- **OpenMythos** is currently a small supervised intent router, not a general
  language model or autonomous planner. Its reported held-out validation set is
  synthetic and small; its route is triage metadata, never authorization.
- **NariQ** is the local language-model inference backend used for bounded
  intent advice. It is not the execution engine and cannot grant permissions.
- **PentestGPT** is currently used as an independent, read-only source reviewer
  in MYTHIC's local integration. It is not wired as a general executor.
- **ARTEX** owns task decomposition/execution, worker/tool lifecycle, sandbox,
  target scope, and egress enforcement. MYTHIC's bridge uses individually
  allowlisted API routes rather than arbitrary URL/API passthrough.

### 2.3 Identity and authorization

The live ARTEX overview reports a separate `mythic-service` principal with
`inventory:read` and `tasks:read`. That identity is read-only. The fixed task
creation path requires the operator identity, an exact approval code, and an
explicit authorization attestation. ARTEX remains authoritative for its
server-side permissions, scope and egress controls. Model output cannot widen
scope or grant execution permission.

This separation is a strength and must be preserved when adding task classes.
Autonomy should increase through better planning, execution supervision and
verification—not by removing authorization boundaries or giving models
unrestricted credentials.

## 3. Current live state observed

Read-only status checks on 2026-12-19 reported:

| Component | Observed state |
|---|---|
| MYTHIC runtime | Healthy |
| OpenMythos environment/router | Ready; checkpoint and taxonomy compatible |
| PentestGPT environment | Ready |
| NariQ server/model | Healthy and listed |
| ARTEX health/readiness | Healthy/ready; engine idle |
| ARTEX active task | None |
| ARTEX task inventory | Empty |
| ARTEX company inventory | Empty |
| ARTEX assets / traffic | 0 / 0 |

Therefore, the current session establishes local code/test readiness and service
connectivity, **not successful live challenge execution**. No CTF or bug-bounty
target was scanned, contacted, or modified in this audit.

## 4. Confirmed architecture gaps

### P1 — No general task-class registry or dispatch contract

`unified_orchestrator.py` currently defines only `service_inventory`, for one
operator-declared RFC1918 IPv4 host. Its goal is fixed and non-destructive.
The local intake/planning system supports several artifact domains, but those
plans are static review proposals and have no executor registry. A task outside
the one ARTEX profile cannot be routed to an appropriate end-to-end workflow.

**Required correction:** introduce versioned task envelopes and a capability
registry. Each task class must declare accepted inputs, output artifacts,
permitted tools, execution environment, scope schema, resource limits,
approval requirements, retry policy, and completion criteria. Unsupported task
classes must be reported as unsupported rather than guessed or silently mapped.

### P1 — No MYTHIC-level workflow supervisor/replanner

ARTEX owns its internal task planner and workers. MYTHIC's evidence watcher is
read-only and imports evidence; it does not supervise a MYTHIC task graph,
reconcile every interrupted step, or autonomously replan a multi-stage
assignment. Resume and planner recovery remain ARTEX-side operator actions.

**Required correction:** add a persisted supervisor around the approved task
contract. It should observe state, checkpoint progress, classify failures,
replan only inside the original permission envelope, apply bounded idempotent
retries, and escalate any action that would change scope or authority.

### P1 — No independent deliverable-completion gate

`task_evaluation.py` measures terminal ARTEX status, activity completeness,
planner errors, tool-result pairing, quality counters and review outcomes. It
explicitly treats ARTEX status/findings/activity as source claims, not
independent verification. A task marked `done` is not, by itself, proof that
the requested assignment or challenge objective was correctly completed.

**Required correction:** each task class needs an explicit completion contract:
required outputs, evidence references, validation procedures, coverage
requirements, and rejection conditions. The final state must distinguish
`completed_verified`, `completed_unverified`, `partial`, `failed`, `timed_out`,
and `blocked`. A model's assertion of success must never satisfy the verifier.

### P1 — No empirical tournament-performance evidence

The live ARTEX inventory is empty. Existing regressions are local synthetic
tests; they do not measure challenge-solving success, bug-bounty scope accuracy,
false-positive rates, time-to-result, recovery behavior, or report quality on
representative tournament assignments.

**Required correction:** build a reproducible benchmark corpus and isolated
authorized lab scenarios. Record task-level success against independently
prepared expected outputs, evidence quality, false positives, time, resource
use, and recovery behavior. Do not infer field performance from unit tests.

### P1 — NariQ latency is a material tournament blocker

The release report records a small NariQ smoke inference at 759,140 ms
(12 minutes 39 seconds), approximately 0.20–0.23 prompt tokens/second. The
configured model is approximately 26.9B parameters / 6.75 GB, while the host's
RTX 3050 Ti has 4 GB VRAM and the CUDA inference runtime was not validated.
The service is healthy, but that is not equivalent to responsive inference.

**Required correction:** benchmark candidate inference configurations on the
actual host, measure end-to-end planning latency, and provide an explicit,
operator-selected fast/quality profile. Any provider/model change must be
visible, versioned and validated; never silently substitute a model. The
orchestrator's current 900-second timeout is consistent with the observed
latency but does not solve the performance problem.

### P2 — OpenMythos routing is narrow and synthetic-data dependent

The live metadata identifies a 198,345-parameter, three-class intent classifier
trained from a curated synthetic corpus. Its reported validation accuracy is
82.76% on 58 held-out examples. The confusion matrix contains both authorized
and out-of-scope misclassifications. This is suitable only as a routing hint;
it is not general task understanding, and it must not become a security gate or
authorization oracle.

**Required correction:** evaluate routing against a larger, independently
curated task corpus with calibration and out-of-distribution tests. Deterministic
policy and explicit operator authorization must remain authoritative.

### P2 — Verified learning is deliberately not active adaptation

Stage 4G–4I create provenance-checked, reproducible, human-reviewed advisory
records. Accepted local candidates are not consumed by prompts, routing,
planning, policy, permissions or ARTEX dispatch. This is an appropriate safety
boundary, but it means the current system does not yet adapt its runtime behavior
from verified lessons.

**Required correction:** if runtime adaptation is later approved, introduce a
separate reviewed policy/configuration release process with offline evaluation,
version pinning, rollback, and a no-permission-escalation invariant. Do not
automatically promote descriptive correlations into executable instructions.

### P2 — Repository reproducibility needed submodule metadata

The superproject tracked `OpenMythos` and `PentestGPT` as gitlinks but had no
`.gitmodules` mapping. This prevented a clean clone from resolving the nested
repositories through the standard submodule workflow. The missing mapping was
added and the local submodule configuration initialized. The recorded gitlink
commits match the current nested HEADs.

`OpenMythos` still has uncommitted changes in `example.py`,
`open_mythos/main.py`, and `tests/test_main.py`; the superproject and MYTHIC
source also contain extensive pre-existing uncommitted work. No commit, reset,
clean, or destructive Git operation was performed. Reproducible release
publication remains blocked until the owner reviews and commits the intended
nested and parent changes.

## 5. Bounded hardening implemented in this audit

1. Added `.gitmodules` entries for the existing OpenMythos and PentestGPT
   repositories and initialized their local submodule configuration.
2. Tightened `create_plan()` timeout validation to reject floats and booleans.
   Previously, a value such as `60.0` passed the creation range check but was
   later rejected by dispatch's exact-integer validation, creating a plan that
   could never be dispatched. Both ARTEX and model timeout inputs now require
   actual integers in their permitted ranges.
3. Added regression cases for fractional, floating-point and boolean timeout
   values. Validation occurs before either model is called.

No ARTEX task, company, finding, scope, credential, database, production
service, external target, or active HTB environment was changed.

## 6. Regression results

| Check | Result |
|---|---:|
| Full MYTHIC defensive suite after changes | 285 passed, 2 skipped, 102 subtests |
| Focused unified-orchestrator tests | 20 passed, 29 subtests |
| OpenMythos suite | 76 passed |
| PentestGPT suite | 129 passed; 4 Windows symlink-dependent tests deselected; Docker test directory excluded |
| Ruff lint on changed Python module/tests | Passed |
| Ruff format check on changed test module | Passed |
| `git diff --check` | Passed (line-ending warnings only) |
| `git submodule status` | Both gitlinks resolve to their recorded commits |
| ARTEX read-only tasks/companies/overview | Passed; inventory empty; engine idle |
| MYTHIC/NariQ/OpenMythos runtime status | Passed; inference latency remains a blocker |

The full Ruff format check for `unified_orchestrator.py` still reports
pre-existing formatting differences elsewhere in that file. The changed lines
were formatted manually; the file was not broadly reformatted to avoid
introducing unrelated churn into the already-dirty working tree.

## 7. Recommended next implementation sequence (renumbered as Stage 5)

### Stage 5A — Versioned task contract and capability registry

Define task classes for local artifact analysis, source review, isolated CTF
lab assignments, and program-scoped bug-bounty assessment. Each class must
declare exact inputs, outputs, tools, scope, resource limits, and verification
criteria. CTF and bug-bounty policies must be distinct: a challenge's isolated
lab boundary is not interchangeable with a program's published asset scope and
exclusions.

### Stage 5B — Durable workflow supervisor

Implement a persisted DAG/state machine with leases, checkpoints, idempotency
keys, bounded retries, backoff, deadlines, cancellation, crash recovery, and
operator-visible event history. Replanning may rearrange steps but cannot widen
the signed/approved permission envelope.

**Implementation update (2026-12-19):** The local durable state-machine
foundation is now implemented in `mythic_brain/workflow_supervisor.py` and
covered by `tests_defensive/test_workflow_supervisor.py`. It includes
contract/scope/graph-bound approval, transactional claims, bounded retries with
backoff, at-most-once remote-mutation handling, cancellation/deadlines,
operator-confirmed crash reconciliation, scope-preserving replanning, and a
hash-chained append-only event log.

**Integration update (2026-12-19):** `mythic_brain/workflow_dispatch.py` now
connects the single `service_inventory` submission step to the existing
`dispatch_plan` boundary. Schema-v3 plans require a current approved workflow
lease; a unique plan reservation and append-only binding event prevent a plan
from being attached to multiple workflows. Both plan and workflow approval
codes are required. Restart reconciliation reads ARTEX task/company state and
verifies exact company identity, task identity, one-host scope, fixed goal,
target gate, turbo setting and the approved MYTHIC context digest. It never
replays a plan with a dispatch marker. Partial or ambiguous remote artifacts
remain `needs_reconciliation` rather than being guessed into success.

**Crash-boundary hardening (2026-12-19):** The supervisor now commits a
write-ahead `artex_dispatch_intent_committed` event to SQLite before the
filesystem marker and before the first ARTEX POST. This closes the marker-loss
case: even if the marker and mutable plan state disappear, the durable event
forces read-only reconciliation and blocks a second POST. A crash after intent
but before marker may conservatively remain uncertain; it is not automatically
released for retry. Workflow reads now verify step states, attempt counts,
idempotency keys, retry deadlines, success digests and aggregate workflow state
against the append-only transition history. Additional fault-injection tests cover
marker loss, crash-after-intent, false completion edits, shortened retry backoff,
and cancellation with an
already uncertain remote mutation, plus cancellation after marker persistence
but immediately before the first ARTEX POST. ARTEX read-back also rejects
additional task goals beyond the single approved objective.

This closes the **one-step ARTEX submission integration** gap, not the complete
autonomous execution lifecycle. No general DAG worker or background ARTEX
terminal-state poller is connected. A workflow's `completed` state means the
submission and its configuration receipt were verified, not that the ARTEX task
or challenge objective is complete. See
`STAGE_5B_DURABLE_WORKFLOW_SUPERVISOR_REPORT.md` for the Stage 5B boundary.

### Stage 5C — Independent completion verifier

**Implementation update (2026-12-19):** Implemented for the bounded
`service_inventory` task class in `mythic_brain/completion_verifier.py` with the
read-only `workflow-verify` command. The verifier checks exact task/company/
objective/scope identity, submission receipt, terminal ARTEX state, evidence
stream completeness, content-addressed output manifests, claim references and
ARTEX source-record digests. It distinguishes verified, unverified, partial,
failed, timed-out and blocked outcomes. `completed_verified` still requires
human review and does not prove ARTEX observations are factually true. Other
task classes remain unsupported. See
`STAGE_5C_INDEPENDENT_COMPLETION_VERIFICATION_REPORT.md`.

### Stage 5D — Controlled adaptive runtime profiles

**Implementation update (2026-12-19):** Added immutable, human-reviewed runtime
profiles with bounded NariQ timeout, ARTEX timeout and evidence activity page
size. Promotion requires at least five paired baseline/candidate runs, two
intact `completed_verified` reports per pair, matching task class/objective/
scope, no error or material latency regression, source-report revalidation,
explicit review, activation and rollback. Schema-v4 plans pin the profile and
effective settings into their approval digest; schema-v1/v2/v3 remain readable.
This is bounded configuration adaptation, not model-weight training or
unrestricted self-modification. Performance metrics are operator-supplied and
must be checked against the cited runs. No live paired benchmark was collected
and no production profile was activated. See
`STAGE_5D_CONTROLLED_ADAPTIVE_RUNTIME_REPORT.md`.

### Stage 5E — Tournament validation and release engineering

Run repeatable local/authorized scenarios across supported task classes, verify
every completion gate, capture real paired performance measurements, test
interrupted execution and evidence recovery, then freeze and publish clean
parent/submodule commits. A live target test must use an identified in-scope
challenge or program asset and its explicit rules.

## 8. Final disposition

The existing MYTHIC foundation is locally healthy and its regression suites
pass. Stage 5A supplies versioned contracts and capability declarations; Stage
5B supplies durable supervision and a bounded ARTEX submission bridge; Stage 5C
adds independent completion verification for `service_inventory`; Stage 5D
adds controlled adaptive runtime profiles. The repository is not yet a general
autonomous tournament product. Remaining work includes a generic worker/DAG
runtime, background ARTEX terminal-state supervision, broader class-specific
verifiers, authenticated operator identity, real paired benchmark evidence,
production deployment validation, and release engineering.

**Stage 4J audit and bounded hardening are complete. No claim of live CTF or
bug-bounty completion is made.**

The project owner subsequently designated the next sequence as Stage 5A onward.
Stage 5A implementation is recorded in
`STAGE_5A_TASK_CONTRACT_CAPABILITY_REGISTRY_REPORT.md`; Stage 5C and 5D are
recorded in their respective implementation reports.
