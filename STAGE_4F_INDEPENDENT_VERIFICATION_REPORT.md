# Stage 4F — Independent Verification

**Date:** 2026-12-19

**Status:** Completed and verified; awaiting approval for Stage 4G

**Scope:** Independent validation of persisted MYTHIC planning records, integrity
checks, task-graph semantics, and non-execution policy

## 1. Executive result

Stage 4F used a test-only canonical JSON/SHA-256 oracle that is independent of
the private digest helpers in both planning and intake. The tests deliberately
changed saved records and recomputed a valid digest before attempting to reload
them. This distinguished semantic validation from ordinary checksum detection.

The independent tests exposed **four plan-loader gaps** and **three matching
source-intake loader gaps**, all corrected:

1. JSON boolean `true` was accepted as schema version integer `1` because Python
   considers `True == 1`.
2. The persisted plan `objective` was not checked against the fixed static-review
   objective.
3. The persisted `created_at` field was not checked for valid timestamp syntax or
   a UTC offset.
4. Unknown top-level fields were accepted even though schema version `1` has a
   defined record structure.

The intake loader had corresponding weaknesses: boolean/floating-point schema
version coercion, missing timestamp validation, and acceptance of unknown
top-level fields. Those checks were corrected in `mythic_brain/intake.py` too.

The independent rehashed task-graph mutation test also confirmed that a modified
dependency list is rejected by comparison with the freshly generated graph from
the verified intake.

## 2. Files changed

- `mythic_brain/planning.py` — strict record schema, schema type, timestamp, and
  objective validation.
- `mythic_brain/intake.py` — strict intake record schema, schema type, and UTC
  timestamp validation before preserved-blob verification.
- `tests_defensive/test_planning_independent.py` — independent digest oracle and
  rehashed metadata/task-graph mutation tests.
- `README mythic.md` — Stage 4F behavior, verification command, limitations, and
  development log.
- `STAGE_4F_INDEPENDENT_VERIFICATION_REPORT.md` — this report.

No runtime dependency was added. No change was made to `mythic.py`, planner policy
version (`4D.1`), OpenMythos, PentestGPT, ARTEX, or production services.

## 3. Independent verification method

The new test module implements its own canonical digest routine using Python's
JSON serializer with sorted keys, compact separators, UTF-8 encoding, and SHA-256.
It does not import or call either implementation's digest helper. The harness
creates valid local intake and plan records, edits the persisted JSON, recomputes
the digest independently, and then asks the public `load_plan()` or `load_intake()`
path to validate it.

This method is important because a simple byte edit without rehashing would only
test the checksum. Rehashing the modified record tests whether the loader checks
the meaning and permitted structure of the record after its digest is valid.

## 4. Findings and corrections

### 4.1 Boolean schema-version coercion

**Before:** `record.get("schema_version") != 1` allowed JSON `true` because the
decoded Python value `True` compares equal to integer `1`.

**Correction:** Require `type(schema_version) is int` and then compare it with the
supported schema version. Boolean values are rejected.

### 4.2 Unchecked objective

**Before:** An attacker able to edit a plan and recompute its unsigned digest could
change the objective text while the loader accepted the record. The current
objective is descriptive, but it is semantically important metadata and could be
misinterpreted by a later consumer.

**Correction:** The objective is now a named constant used both when creating the
plan and when validating a loaded record. Any other value is rejected.

### 4.3 Unchecked creation timestamp

**Before:** Arbitrary text or a timestamp without timezone information could be
accepted as `created_at` if the record digest was recomputed.

**Correction:** `created_at` must be a parseable ISO timestamp with an explicit
zero UTC offset. Malformed, naive, or non-UTC timestamps are rejected.

### 4.4 Unknown top-level fields

**Before:** Additional top-level JSON fields could be inserted and accepted after
recomputing the digest.

**Correction:** The loader now requires the exact supported schema-version-1 field
set. A future field addition must be accompanied by an explicit schema-version
change and corresponding migration/compatibility behavior.

### 4.5 Rehashed task-graph mutation

The final task's dependency list was changed and the record digest was recomputed
independently. The loader rejected it because the stored task graph did not match
the graph regenerated from the verified intake and current deterministic policy.
No correction was needed for this case.

### 4.6 Upstream intake schema and timestamp validation

Independent rehashed intake records demonstrated that `load_intake()` also
accepted JSON booleans or floating-point values as schema version `1`, did not
validate `created_at`, and accepted unrecognized top-level fields.

**Correction:** The intake loader now requires the exact supported version-1 field
set, an actual integer schema version, and a parseable timestamp with an explicit
zero UTC offset before it verifies preserved artifact blobs. This closes the
schema-coercion and metadata-shape gaps at the source-record boundary.

## 5. Verification results

| Check | Result |
|---|---:|
| Independent planning/intake tests | 12 passed |
| Combined focused planning suite | 39 passed |
| Full MYTHIC defensive suite | 231 passed, 2 skipped, 92 subtests passed |
| OpenMythos suite | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed, 26 deselected |
| Ruff lint for planner and planning tests | Passed |
| Ruff format check for planner and planning tests | Passed |
| Python compilation | Passed |
| `git diff --check` | Passed |
| CLI intake → plan → plan-show round-trip | Passed; clean six-task plan |

PentestGPT exclusions remain explicit: 22 Docker/live tests and four Windows
symlink-privilege-dependent tests were deselected. The latter require symbolic-link
creation privileges unavailable in this environment. The same four failures were
observed in the earlier unfiltered environment run; no PentestGPT source or tests
were modified to hide them.

The CLI round-trip used a temporary local source fixture and an isolated
`LOCALAPPDATA` directory. It created an intake, created a plan, reopened the plan
through `brain plan-show`, and confirmed `approval_state=not_approved` and
`execution_authorized=false`. The temporary fixture and store were removed after
verification.

## 6. HTB environment boundary

The operator reported that the Hack The Box environment remained ready and
running. Stage 4F did not query, scan, connect to, or modify an HTB machine. The
stage's objective was independent persistence and authorization validation, which
was fully testable using local synthetic fixtures. A live HTB workflow test is a
separate activity and requires a clearly identified in-scope machine, explicit
authorization, and a bounded test plan. Environment readiness alone does not
identify the target or define permitted actions.

## 7. Integrity-model limitation

The plan and intake records still use unsigned SHA-256 digests. These detect
accidental corruption and edits that are not followed by a matching digest
recalculation. They do not prove origin, operator identity, or authenticity against
an actor with write access to both records and blobs. The new checks enforce the
supported record schema and semantics; they do not turn the digest into a
signature. Trusted filesystem permissions and storage controls remain necessary
for that threat model.

The exact field-set rule intentionally makes schema evolution explicit: adding a
persisted field requires a schema-version increment and corresponding tests.

## 8. Safety and change boundary

All verification used local synthetic fixtures and temporary stores. It did not:

- Execute supplied source or generated commands.
- Run scanners, agents, specialist workers, model inference, or training.
- Contact any target, external service, or network endpoint.
- Interact with the active HTB environment.
- Create, start, modify, pause, or dispatch an ARTEX task.
- Change production services, databases, credentials, or deployment state.

## 9. Handoff

**Stage 4F is complete. Stage 4G — Verified Learning has not started.** The next
stage should verify that any future learning/evaluation inputs are evidence-backed,
reproducible, versioned, and incapable of changing permissions or execution policy.
It should distinguish observed outcomes from inferred lessons, require human
acceptance for durable learning, and test rollback/version provenance. Await
explicit user approval before proceeding.
