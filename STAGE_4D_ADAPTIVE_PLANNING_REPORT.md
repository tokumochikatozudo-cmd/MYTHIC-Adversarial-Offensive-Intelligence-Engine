# Stage 4D — Adaptive Planning

**Date:** 2026-12-19

**Status:** Implemented and verified; awaiting approval for Stage 4E

**Scope:** Deterministic, local, non-executing plan previews derived from verified Stage 4C intake

## 1. Result

Stage 4D adds a planning layer between artifact intake and any later review workflow.
It consumes a Stage 4C intake only after the intake record and every preserved
artifact blob pass integrity verification. It then generates a deterministic,
domain-aware, dependency-ordered work breakdown and saves a checksummed plan
preview.

The plan is **not** an execution plan for a target, a scanner command list, an
agent invocation, an approval token, or an ARTEX task. It is a human-facing
proposal describing bounded static defensive-review work. No task runner or
approval/dispatch command was added.

## 2. Files changed

- `mythic_brain/planning.py` — deterministic planning templates, intake validation,
  task-graph generation and validation, content-hash references, local plan-store
  controls, plan persistence, and resume verification.
- `mythic.py` — added `brain plan` and `brain plan-show` commands.
- `tests_defensive/test_planning.py` — 15 focused planning tests.
- `README mythic.md` — added Stage 4D architecture, operating contract, commands,
  limits, development log entry, and manual-book documentation.
- `STAGE_4D_ADAPTIVE_PLANNING_REPORT.md` — this implementation and verification
  record.

No runtime dependency was added. Planning uses the Python standard library and
the existing Stage 4C intake loader.

## 3. Planning contract

### 3.1 Intake verification and readiness gates

- `create_plan()` reloads the source intake with `load_intake()` before planning.
  The intake JSON digest and every preserved top-level/archive-member blob are
  rechecked.
- The intake schema, readiness state, policy flags, issue lists, domain metadata,
  dependency candidates, and artifact references are type-checked before use.
- A clean intake (`ready_for_planning_review` and no issue flags) produces
  `proposed_for_human_review`.
- Any non-ready status or any issue flag produces `needs_operator_review`.
- `P01` (scope and evidence-completeness review) is always proposed. A gated plan
  adds `P02` (operator disposition of intake gaps). Artifact mapping, dependency
  review, specialist tasks, correlation, and final evidence validation remain
  `blocked` until a corrected intake is created and reviewed.
- The planner does not waive missing files, contradictory instructions, excluded
  artifacts, malformed manifests, or unresolved dependency candidates.

### 3.2 Task graph

The planner emits a topologically ordered task graph:

| Task ID | Role | Purpose |
|---|---|---|
| `P01` | Intake integrity review | Confirm local scope, completeness, and known gaps |
| `P02` | Operator gap resolution | Explicitly disposition issues before substantive review; only present when gated |
| `P03` | Artifact inventory review | Map preserved paths, formats, hashes, and coverage |
| `P04` | Dependency/build review | Review manifests and unresolved import candidates; no package installation |
| `D01`–`D06` | Domain review | One task per detected domain, or one general static-review task when undetermined |
| `P05` | Cross-domain correlation | Reconcile observations and provenance across review domains |
| `P06` | Human evidence validation | Prepare the evidence-cited reporting and verification handoff |

Recognized domain templates cover cryptography, reverse engineering, digital
forensics, programming, web security, and data analysis. The task capability label
is a routing hint only; no specialist or agent is started. Each task carries its
purpose, expected output, dependencies, priority, readiness status, gate condition,
and explicit execution/network/source-mutation prohibitions.

Task generation is deterministic for the same intake and planner-policy version.
Task IDs are stable within a plan, not globally unique across different plans.

### 3.3 Uncertainty and evidence provenance

- The plan records the source intake ID and exact intake integrity digest.
- Artifact references include only relative path, SHA-256, content-addressed blob
  reference, and whether the item is a top-level artifact or archive member.
  Raw source content is not copied into the plan record.
- Detected domains, complexity/uncertainty heuristics, missing referenced files,
  and unresolved dependency candidates are carried into the scope summary.
- An unresolved Python import remains a candidate, not proof of a missing runtime
  package. Dependency review does not install packages or resolve from the network.
- If no domain is recognized, the plan uses a general static-review task and
  preserves the `undetermined` domain signal.

## 4. Persistence and resumption

Commands:

```powershell
python mythic.py brain plan --intake-id <intake-id>
python mythic.py brain plan-show <plan-id>
```

Plan JSON records are stored under `%LOCALAPPDATA%\MYTHIC\plans\records` by
default. The plan schema is version `1`; deterministic planning policy version is
`4D.1`. A plan ID uses the same timestamp-plus-random-suffix form as intake IDs.

`plan-show` verifies:

1. Plan ID, schema version, planning-policy version, record size, and SHA-256 digest.
2. Task ID uniqueness, task-state values, non-execution flags, and topological
   dependency ordering.
3. The source intake's record digest and every preserved artifact blob hash/size.
4. That saved artifact references, scope summary, readiness, policy/resource flags,
   and task graph still match the verified intake and current deterministic policy.

The plan record is capped at 8 MiB, references at most 1,024 preserved items
(512 top-level artifacts plus 512 archive members), and inherits the 128 MiB
aggregate intake-preservation limit. The task graph is capped at 24 tasks.

The SHA-256 plan/intake digests are unsigned. They detect accidental or
uncoordinated changes but do not prove source authenticity, operator identity, or
that an attacker with write access did not replace a record and recompute its hash.

## 5. Safety and change boundary

Every generated task and plan policy explicitly sets:

- Code execution: **false**.
- Network access: **false**.
- Source mutation: **false**.
- Dynamic testing: **false**.
- Model inference: not required and not invoked.
- Agent/specialist startup: none.
- Scanner startup: none.
- ARTEX task creation/dispatch: none.
- Approval state: `not_approved`.
- Execution authorization: `false`.

No plan approval, execution, or ARTEX-dispatch command was added. `proposed` task
status is a planning state only; it does not authorize a tool, process, or target
action.

## 6. Verification

| Check | Result |
|---|---:|
| Focused planning tests | 15 passed |
| Full MYTHIC defensive suite | 207 passed, 2 skipped, 92 subtests passed |
| OpenMythos suite | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed, 26 deselected |
| Python compile checks | Passed |
| Ruff lint for new planning module and tests | Passed |
| Ruff format check for new planning module and tests | Passed |
| `git diff --check` | Passed |
| CLI clean-intake plan → `plan-show` | Passed; six-task preview, `proposed_for_human_review` |
| CLI incomplete-intake plan → `plan-show` | Passed; `needs_operator_review`, substantive tasks blocked |

The 26 PentestGPT exclusions comprise 22 Docker/live tests and four Windows
symlink-privilege-dependent tests (three direct skill-link setup tests and one
dependent setup-once test). The Windows environment does not grant the privilege
needed for those symlink operations. No PentestGPT source or tests were changed to
hide these limitations.

The 15 focused tests cover clean/incomplete readiness, multiple domains, unknown
domain fallback, dependency uncertainty, task DAG order and bounds, artifact hash
references, archive-member provenance, deterministic task generation, plan resume,
plan/intake/blob tampering, rehashed execution-policy tampering, network plan-store
rejection, and contradictory instruction gates.

## 7. Workspace note

`mythic.py` already contained extensive uncommitted defensive-workflow changes
before Stage 4D. During CLI integration, Ruff formatting was also applied to that
file, producing a broad formatting-only diff in addition to the Stage 4D command
changes. The file compiles and the CLI smoke tests pass. The existing uncommitted
workflow logic was not intentionally redesigned in this stage; the broad diff is
recorded here rather than concealed. Ruff lint was run and passed on the new
planning module and focused tests; the entire pre-existing `mythic.py` file has
older lint findings outside this stage's scope.

## 8. Handoff

**Stage 4D is complete. Stage 4E — Controlled Experiments has not started.** The
next stage should test whether plan quality and task ordering are stable under
controlled, repeatable local fixtures. It must continue treating plans as
proposals and keep all experiments non-executing unless a later, separately
approved stage defines a safe and bounded execution boundary. Await explicit user
approval before proceeding.
