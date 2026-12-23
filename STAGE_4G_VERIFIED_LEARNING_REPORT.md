# Stage 4G — Verified Learning

**Date:** 2026-12-19
**Status:** Implemented and locally verified; awaiting next-stage approval
**Scope:** Evidence-backed analysis-only lesson candidates, reproducible evaluation,
human decision history, and rollback controls

> **Follow-up:** Stage 4H independently audited this implementation and advanced
> the candidate persistence format to schema/content version 2. The v1 format and
> its compatibility/migration behavior are retained for existing records. The
> current transaction, concurrency, audit-mirror, and ARTEX integration design is
> documented in `STAGE_4H_INDEPENDENT_LEARNING_AUDIT_REPORT.md`; this Stage 4G
> report records the original milestone implementation and test results.

## 1. Executive result

Stage 4G adds a separate local verified-learning register. It accepts a bounded
JSON evidence dataset with baseline and candidate cohorts, checks the dataset's
structure and provenance fields, preserves an immutable observation snapshot,
and deterministically recomputes descriptive outcome metrics whenever a candidate
is loaded.

The lesson text is operator-authored. MYTHIC does not infer a causal lesson from
outcome counts alone. Only a candidate with a higher observed success rate in the
candidate cohort receives `verification_status=reproduced_improvement` and can be
accepted. This means the record is valid and the descriptive comparison reproduces
from the saved observations; it does not mean the lesson caused the difference,
that the result is statistically significant, or that it generalizes to other
workloads.

Acceptance is a human CLI decision and stores advisory knowledge only. The new
register is not connected to model prompts, training, routing, planning policy,
permissions, execution authorization, ARTEX dispatch, or network workflows.

## 2. Files changed

- `mythic_brain/verified_learning.py` — dataset validation, deterministic
  evaluation, candidate persistence, integrity checks, decision-event chain,
  human acceptance/rejection, and revocation.
- `tests_defensive/test_verified_learning.py` — synthetic evidence fixtures,
  lifecycle tests, independent rehash/tampering tests, and history rollback tests.
- `mythic.py` — six `brain learn-*` commands.
- `README mythic.md` — schema, command usage, operating boundaries, limitations,
  and development log.
- `STAGE_4G_VERIFIED_LEARNING_REPORT.md` — this report.

No runtime dependency was added. No ARTEX, OpenMythos, PentestGPT, scanner,
production database, credential, or deployment code was changed by this stage.

## 3. Dataset and evidence contract

The input is a local JSON file, maximum 2 MiB, with exactly these top-level fields:

- `schema_version`: integer `1` (booleans and floats are rejected).
- `dataset_id`: bounded identifier.
- `created_at`: parseable ISO timestamp with explicit zero UTC offset.
- `source_label`: non-empty source description.
- `workload_fingerprint`: lowercase SHA-256 digest identifying the workload the
  operator considers comparable across cohorts.
- `observations`: 10–200 records, with at least five records in each cohort.

Each observation has an exact field set: unique `observation_id`, `cohort`
(`baseline` or `candidate`), `outcome` (`success` or `failure`), `evidence_ref`,
and a bounded `evidence_excerpt`. The excerpt's SHA-256 digest is persisted and
recomputed on load. The canonical parsed-dataset digest is also persisted and
recomputed from the stored source snapshot.

The workload fingerprint is supplied by the operator. MYTHIC cannot independently
prove that the cohorts were genuinely equivalent or that a source reference points
to authentic external evidence. Evidence references are provenance labels; this
feature does not fetch external records. Preserve the original source material in
trusted storage and review the excerpts before accepting a candidate.

## 4. Evaluation semantics

The evaluator recomputes, per cohort:

- Observation, success, and failure counts.
- Observed success rate.
- Wilson 95% interval for the observed success rate.
- Candidate-minus-baseline success-rate difference.

If the candidate cohort's observed success rate is greater, the evaluation result
is `observed_improvement` and candidate verification status is
`reproduced_improvement`. Otherwise the result is `not_supported`; such a candidate
cannot be accepted.

These are descriptive metrics. The minimum five observations per cohort is a
structural floor, not a statistically sufficient sample-size guarantee. Overlapping
intervals, selection bias, unmeasured confounders, workload drift, and operator
misclassification can all invalidate a proposed interpretation. The evaluator
does not estimate causality, perform randomized assignment, or claim a general
model capability improvement.

## 5. Human lifecycle, versioning, and rollback

Candidate records use explicit schema and candidate-content versions. A revised
lesson is a new candidate; accepted candidate content is not edited in place.
New candidates begin in `proposed` state.

Allowed transitions:

| Current state | Decision | Next state | Condition |
|---|---|---|---|
| proposed | accept | accepted | Candidate verification status is `reproduced_improvement` |
| proposed | reject | rejected | Human decision |
| accepted | revoke | revoked | Human rollback decision |

Rejected and revoked candidates are terminal. Decision events are separate,
numbered JSON files. Each event hashes its content and the preceding event digest.
The candidate record stores the expected event count and head digest; missing,
truncated, reordered, malformed, or hash-mismatched event history fails closed.
The loader also rejects an acceptance event for a candidate whose recomputed
verification status is not `reproduced_improvement`.

Revocation does not erase the acceptance event. It appends a `revoked` event and
updates the candidate's event-head pointer. This is application-level append-only
history, not a tamper-proof audit service.

## 6. Security boundaries and limitations

- Candidate scope is fixed to `analysis_only`.
- Policy metadata explicitly disables automatic adoption, prompt injection,
  routing changes, policy changes, permission changes, execution authorization,
  ARTEX dispatch, network access, and source mutation.
- No consumer currently reads accepted candidates. They are durable records for
  later human review, not active instructions.
- SHA-256 digests are unsigned. They detect accidental corruption and edits that
  are not followed by digest recomputation; they do not authenticate an operator
  or protect against an actor with write access to all records and event files.
- The event-head pointer helps detect missing event files, but the candidate and
  pointer remain locally writable. Use filesystem permissions and trusted backups
  for stronger tamper resistance.
- Evidence excerpt hashes establish consistency of the saved excerpt, not its
  authenticity or correspondence to the cited external source.
- A lesson string is stored as inert text. It is never interpreted as a command or
  inserted into a model prompt by this implementation.

## 7. CLI

```powershell
python mythic.py brain learn-propose --evidence-file .\evidence.json --lesson "Analysis-only lesson text."
python mythic.py brain learn-verify <candidate-id>
python mythic.py brain learn-show <candidate-id>
python mythic.py brain learn-accept <candidate-id> --note "Human evidence review completed."
python mythic.py brain learn-reject <candidate-id> --note "Evidence did not support adoption."
python mythic.py brain learn-revoke <candidate-id> --note "Supporting evidence became stale."
```

Default storage is `%LOCALAPPDATA%\MYTHIC\verified-learning`. `learn-verify`
reloads the saved record and recomputes the evaluation. `learn-show` displays the
record and its complete decision history.

## 8. Verification results

| Check | Result |
|---|---:|
| New verified-learning tests | 16 passed |
| Focused Stage 4D–4G suite | 55 passed |
| Full MYTHIC defensive suite | 247 passed, 2 skipped, 92 subtests passed |
| OpenMythos suite | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed, 26 deselected |
| Ruff lint (new module and test) | Passed |
| Ruff format check (new module and test) | Passed |
| Ruff format check (`mythic.py`) | Passed after formatting the new CLI block |
| Targeted CLI syntax/name lint | Passed; existing `E401` import findings were excluded |
| Python compilation (new module, tests, CLI) | Passed |
| `git diff --check` | Passed |
| CLI proposal → verify → accept → show → revoke → show | Passed |

PentestGPT exclusions: 22 Docker/live tests and four Windows symlink-privilege-
dependent tests were deselected. The four include three direct skill-symlink tests
and one agent preparation test that indirectly creates the same directory
symlinks. An unfiltered run in this Windows environment reproduced `WinError 1314`
for those symlink operations; no PentestGPT source or tests were modified.

The complete Ruff lint profile was not clean for the pre-existing `mythic.py`
file: it reports unrelated legacy findings elsewhere in that large CLI module.
The new CLI block was formatted, compiled, exercised end-to-end, and passed the
targeted syntax/name checks; the new learning module and test file passed their
complete configured Ruff lint and format checks.

The CLI round-trip used a temporary synthetic dataset and isolated temporary
`LOCALAPPDATA` store. It created a candidate, reloaded/recomputed it,
recorded human acceptance, inspected the accepted record, appended revocation,
and confirmed the final `revoked` state. The temporary dataset and store were
removed after the check.

## 9. External environment boundary

All Stage 4G tests used local synthetic observations. No HTB target was contacted,
scanned, or modified. No ARTEX service or database was contacted. No task was
created, started, modified, or dispatched. No model inference, training, source
execution, or external network access was performed by the new learning workflow.

## 10. Handoff

**Stage 4G implementation and local verification are complete.** The next gate is
independent review of the new persistence/lifecycle contract and a decision about
whether any accepted analysis-only lessons should ever be consumed by a separate
human-reviewed component. Automatic prompt injection, model training, policy
changes, and execution authority remain explicitly outside this stage.

## Stage 4I follow-up

Stage 4I supersedes the original schema-v1 input contract for new proposals.
New `learn-propose` operations require a provenance-checked schema-v2 dataset;
existing Stage 4G/4H persisted candidate records remain readable. See
`STAGE_4I_EVIDENCE_PROVENANCE_REPORT.md` for the current artifact, workload-context,
and evidence-quality requirements.
