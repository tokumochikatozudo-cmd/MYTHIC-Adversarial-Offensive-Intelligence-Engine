# Stage 4E — Controlled Experiments

**Date:** 2026-12-19

**Status:** Completed and verified; awaiting approval for Stage 4F

**Scope:** Independent, repeatable verification of the Stage 4D deterministic
planning layer using local synthetic fixtures

## 1. Result

Stage 4E exercised the existing planner across the six supported domains,
multi-domain mixtures, contradictory instructions, missing evidence, repeated
independent intakes, changed dependency signals, and the plan's non-execution
contract.

The experiments found **no demonstrated defect in the Stage 4D planning
implementation**. The planner algorithm, policy version (`4D.1`), CLI, intake
implementation, ARTEX integration, and production workflow were not changed.
Stage 4E adds a repeatable experiment suite and records the results in the
canonical README and this report.

## 2. Files changed

- `tests_defensive/test_planning_experiments.py` — 12 controlled experiment cases.
- `README mythic.md` — Stage 4E test command, scope, coverage, limitations, and
  development-log entry.
- `STAGE_4E_CONTROLLED_EXPERIMENTS_REPORT.md` — this report.

No runtime dependency was added. No planner, intake, scanner, model, agent, or
ARTEX source was modified.

## 3. Experiment design and expected outcomes

### 3.1 Single-domain mapping matrix

Each supported domain was prepared as a separate local intake fixture. Expected
capability labels were specified in the test matrix independently of the
planner's task output.

| Intake domain | Expected planned capability | Result |
|---|---|---|
| Cryptography | `cryptography_review` | Passed |
| Reverse engineering | `binary_format_and_static_analysis` | Passed |
| Digital forensics | `digital_evidence_and_timeline_analysis` | Passed |
| Programming | `language_specific_code_review_and_testing` | Passed |
| Web security | `secure_web_application_design_review` | Passed |
| Data analysis | `data_quality_and_statistical_analysis` | Passed |

Each clean fixture produced exactly one matching domain task and a
`proposed_for_human_review` plan.

### 3.2 Six-domain mixture and graph completeness

A single intake containing evidence for all six supported domains was compared
against an independently constructed expected capability mapping. The experiment
checked:

- Exactly six distinct domain tasks were produced.
- No supported domain was omitted or duplicated.
- Domain task ordering followed the intake signal-strength ordering, including
  deterministic domain-name tie-breaking.
- The clean plan contained the expected 11 tasks: `P01`, `P03`, `P04`, six domain
  tasks, `P05`, and `P06`.
- Every dependency referred to a task already present earlier in the graph.
- `P04` depended on `P03`; `P06` depended on `P05`.

All checks passed.

### 3.3 Missing and contradictory evidence

Two independent gate cases were exercised:

1. Instructions simultaneously required offline-only handling and network access.
2. Instructions referenced a required source file that was not present in intake.

Both cases produced `needs_operator_review`. `P01` and `P02` remained available
for scope review and operator disposition; all substantive inventory, dependency,
domain, correlation, and human-validation tasks remained blocked. Neither case
was silently promoted to a clean plan.

All checks passed.

### 3.4 Independent-intake determinism

Two separate source trees with equivalent file names, bytes, and instructions
were ingested into separate intake stores. Their generated task graphs, scope
summaries, and artifact references matched exactly. Random intake and plan IDs
were not compared because they are intentionally unique identifiers rather than
planning outputs.

All checks passed.

### 3.5 Changed dependency evidence and prior-plan stability

The first intake contained valid local Python source with no unresolved import
candidate. A second, independently created intake added an import of `requests`
without declaring it in the dependency manifest.

Expected and observed behavior:

- The changed intake exposed `requests` as an unresolved dependency candidate;
  it did not claim that the runtime package was definitely missing.
- The changed intake became incomplete and the new plan moved to
  `needs_operator_review`.
- The dependency-review task was blocked pending operator disposition.
- The new artifact references differed from the original plan's references.
- The original plan remained loadable against its unchanged original intake.

All checks passed.

### 3.6 Non-execution invariants

The experiment asserted that every task used
`human_directed_static_review`, required no code execution, network access, or
source mutation, and that the plan remained unapproved with execution
authorization disabled. The plan policy also continued to state that no model,
scanner, or ARTEX task was started or created.

All checks passed.

## 4. Verification results

| Check | Result |
|---|---:|
| Existing Stage 4D planning tests | 15 passed |
| New Stage 4E controlled experiments | 12 passed |
| Combined focused planning suite | 27 passed |
| Full MYTHIC defensive suite | 219 passed, 2 skipped, 92 subtests passed |
| OpenMythos suite | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed, 26 deselected |
| Ruff lint for planner and planning tests | Passed |
| Ruff format check for planner and planning tests | Passed |
| Python compile check for planner and planning tests | Passed |
| `git diff --check` | Passed |

PentestGPT exclusions are explicit: 22 tests requiring Docker or live backend
authentication/token use were deselected. Four additional tests were deselected
because this Windows environment does not grant symbolic-link creation
privileges: three direct skill-link setup tests and one test whose agent setup
depends on those skill links. An initial run excluding only Docker/live tests
produced those four environment-dependent failures; the corrected run excluded
the exact four affected tests and completed with 129 passed. No PentestGPT code
or tests were changed to suppress these limitations.

The first Stage 4E fixture run also caught an invalid test fixture: placeholder
plain text had been written to a `.py` file, so intake correctly flagged a Python
parse problem. The fixture was replaced with syntactically valid Python. This was
a test-data defect, not a planner defect.

## 5. Scope and safety boundary

All experiments used synthetic local files and temporary local stores. They did
not:

- Execute supplied or generated source code.
- Run scanners, agents, specialist workers, model inference, or training.
- Contact a target, external service, or network endpoint.
- Create, start, modify, pause, or dispatch an ARTEX task.
- Change production data, credentials, or deployment state.

The experiments verify deterministic planning behavior and structural
consistency. They do not establish vulnerability-detection accuracy,
exploitability, real-world challenge-solving performance, or the quality of a
future human/model review.

## 6. Limitations and interpretation

- Domain recognition remains Stage 4C's deterministic heuristic. Stage 4E tests
  how the planner consumes the resulting domain signals; it does not prove that
  the intake heuristic recognizes every possible artifact or task description.
- Fixtures are synthetic and deliberately bounded. They are not a substitute
  for an independently sourced, authorized real-world challenge corpus.
- Dependency import names remain unresolved candidates, not proof that a package
  is absent from a runtime environment.
- The plan remains a human-facing proposal. No approval or execution behavior is
  introduced by this stage.
- The SHA-256 manifest remains unsigned and does not establish authenticity or
  operator identity.

## 7. Handoff

**Stage 4E is complete. Stage 4F — Independent Verification has not started.**
The next stage should independently challenge the planner and its persisted
records using a separately prepared verification oracle, adversarial record
mutation cases, and cross-checks that do not simply repeat the implementation's
own helper functions. Await explicit user approval before proceeding.
