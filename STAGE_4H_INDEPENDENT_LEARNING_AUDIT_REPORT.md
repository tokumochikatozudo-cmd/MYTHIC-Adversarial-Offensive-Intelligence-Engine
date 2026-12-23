# Stage 4H — Independent Learning Audit & Integration Design

**Date:** 2026-12-19
**Status:** Implemented and locally verified
**Scope:** Independent audit of Stage 4G persistence, lifecycle, concurrency,
malformed-input handling, recovery, and the ARTEX learning boundary

## 1. Executive decision

Stage 4H found and corrected concrete defects in Stage 4G's decision persistence
and input validation. Candidate schema/content version 2 now commits the candidate
state and its hash-chained decision history in one atomic record replacement.
Per-candidate operating-system locks serialize decisions across threads and
processes. Numbered event sidecars remain as redundant audit mirrors and can be
repaired without changing the candidate's decision state.

Valid Stage 4G schema-version-1 records remain readable and migrate to version 2
when repaired or when their next decision is recorded. A single trailing v1 event
file beyond the candidate's committed head is treated as an uncommitted write,
including a truncated JSON file; its raw-byte digest is checked before explicit
recovery removes it.

**Integration decision: keep the Stage 4G/4H register separate from ARTEX's native
RSI lesson lifecycle. Do not automatically promote or inject these generic local
lessons into ARTEX.** Their data models, evidence requirements, scopes, and runtime
semantics are materially different. A future transfer must be a separately reviewed
ARTEX-native proposal with human-authenticated evidence and explicit server-side
adoption.

## 2. Independent findings and corrections

### Finding 4H-01 — Split decision commit could strand a candidate

**Original behavior:** Stage 4G wrote a numbered event file and then updated the
candidate's event-count/head pointer. An interruption between those writes left a
valid event on disk but a candidate whose pointer did not match. The normal loader
then rejected the candidate, with no supported recovery operation.

**Reproduction:** A local probe forced the candidate update to fail after the event
write. The event file remained and `load_candidate` rejected the record with a
head-pointer mismatch.

**Correction:** Candidate schema/content version 2 embeds the complete decision
event list in the candidate record. The candidate record is now the transaction
commit point: one atomic replacement commits both state and event history. The
event sidecars are redundant mirrors, not the source of truth for the transition.

### Finding 4H-02 — Concurrent decisions were not serialized

**Risk:** Two independent callers could both read `proposed` and race to write
conflicting decisions.

**Correction:** Added per-candidate locks using a process-local thread lock plus
OS file locking (`msvcrt` on Windows and `fcntl` on POSIX). The lock covers the
read/validate/transition/atomic-write sequence. A two-process race test confirms
that only one of two simultaneous acceptance attempts commits; the other reloads
the committed state and is rejected as a duplicate transition.

### Finding 4H-03 — Malformed enum values could escape as `TypeError`

**Reproduction:** A cohort field containing a JSON array reached set membership
before its type was checked and raised `TypeError` instead of a controlled
validation error.

**Correction:** Cohort, outcome, event type, and transition type are checked for
string type before membership validation. Malformed values now fail with
`LearningError` or the adapter's documented validation exception.

### Finding 4H-04 — Ambiguous JSON was accepted

**Reproduction:** The default JSON parser accepted duplicate object keys and kept
the last value. Non-standard constants such as `NaN` were also accepted by the
default decoder.

**Correction:** Added strict JSON decoding that rejects duplicate keys and
non-standard constants. Dataset and candidate reads are bounded while reading,
not only by a pre-read file-size check. Event sidecar reads also enforce a fixed
size limit.

### Finding 4H-05 — Stage 4G sidecar interruption needed a migration path

**Risk:** Existing v1 records could have one event file written before the old
candidate head pointer advanced. A process interruption during the old direct
event-file write could also leave a truncated trailing JSON file.

**Correction:** The v1 loader now validates the committed event prefix against the
stored head pointer. It can identify exactly one trailing event file beyond that
committed prefix as uncommitted, including malformed/truncated JSON. Recovery
records the raw-byte digest and removes the file only after rechecking that digest.
Committed event corruption, missing committed events, multiple unexpected files,
or a mismatched head still fail closed. `learn-repair` migrates the verified
committed history to v2 without adding a decision.

### Finding 4H-06 — ARTEX receipt validation had type-confusion gaps

The native ARTEX lesson-adoption receipt compared the returned `lesson_id` to the
requested ID using equality but did not require an exact integer type. In Python,
`True == 1`, so a boolean could satisfy a request for lesson ID 1. The feedback
adoption path also used set membership on a returned proposal ID and could raise
`TypeError` for an unhashable malformed response.

**Correction:** Native adoption receipts now require exact positive integer IDs.
Feedback adoption validates the optional returned proposal ID by exact type and
value. Unhashable `kind` and `scope` payload values are rejected as ordinary input
validation errors before any request is sent.

## 3. Candidate schema version 2 and transaction model

- Evidence dataset schema remains version 1.
- Candidate schema and candidate-content versions are now 2.
- Decision-event schema remains version 1.
- Candidate v2 records embed the ordered decision event list. The candidate
  integrity digest covers the event list and the rest of the record.
- Each event still carries a sequence number, decision type, timestamp, note,
  previous-event digest, and its own SHA-256 digest.
- A per-candidate lock serializes concurrent transitions. Reads use atomic record
  replacement and therefore observe either the previous complete record or the
  next complete record.
- The atomic writer flushes the temporary file before replacement. POSIX directory
  metadata synchronization is attempted after replacement; unsupported directory
  fsync operations are treated as best-effort rather than falsely reporting that
  an already committed state was not written.

The numbered files under `events/<candidate-id>/` are redundant audit mirrors.
`load_candidate` compares any existing mirror files against the committed embedded
history. A missing mirror is reported as `audit_mirror_status=incomplete` without
discarding a valid committed decision. A corrupted or conflicting mirror fails
closed rather than being silently overwritten.

`learn-repair <candidate-id>` reconstructs missing mirror files, removes recognized
temporary mirror files left by an interrupted atomic write, and migrates valid v1
records. It does not add, accept, reject, or revoke a lesson. A later transition
also repairs an incomplete mirror after reloading the committed candidate.

## 4. ARTEX integration boundary

The repository contains distinct learning-related concepts:

1. **MYTHIC task-evaluation candidates** are descriptive signals such as repeated
   planner errors, tool-handler failures, and feedback rejections. They are
   recommendations for human review, not adopted lessons.
2. **Stage 4G/4H verified-learning candidates** are local operator-authored lesson
   text accompanied by operator-supplied baseline/candidate observations and
   descriptive metrics. Acceptance stores advisory knowledge only.
3. **ARTEX native RSI lessons** have explicit `positive`, `negative`, or `caution`
   kinds; cue/action content; task/company/category scope; evidence support; and
   server-managed candidate/adoption state. ARTEX issues adoption receipts and
   supports revocation.

ARTEX's task-usage records distinguish selection from actual prompt inclusion and
identify the consumer role. Its evaluation path compares exposed lessons with
shadow selections under matched task/model context and excludes revoked, retired,
changed, or otherwise invalid adoption states. This is a materially stronger and
different runtime contract than Stage 4G's operator-defined binary success/failure
cohorts.

Repository search found no runtime consumer of `verified_learning` outside the
explicit `brain learn-*` CLI handlers. ARTEX does not import or automatically read
the local candidate register.

**Decision:** no automatic adapter, API call, prompt injection, or conversion from
an accepted Stage 4G candidate into an ARTEX lesson. If an operator later wants to
reuse a finding, the evidence must be independently reviewed and submitted through
the ARTEX-native candidate/feedback process with explicit semantics and scope.
The Stage 4H adapter changes are validation hardening only; they do not contact or
modify an ARTEX service.

## 5. Files changed

- `mythic_brain/verified_learning.py` — candidate schema v2, atomic event history,
  thread/process locks, strict JSON parsing, bounded reads, v1 migration and
  recovery, audit-mirror verification and repair.
- `tests_defensive/test_verified_learning.py` — malformed JSON/type tests,
  interrupted atomic replacement, interrupted mirror writes, thread/process race,
  missing/temporary mirror repair, v1 migration, valid orphan recovery, and
  truncated legacy event recovery.
- `mythic_brain/artex_adapter.py` — exact type validation for native/feedback
  adoption receipts and malformed feedback payloads.
- `tests_defensive/test_artex_adapter.py` — boolean-as-integer receipt regression
  test and malformed payload/receipt tests.
- `mythic.py` — `brain learn-repair` command and audit-mirror status in verification
  and transition output.
- `README mythic.md` — current v2 contract, repair command, and Stage 4H log.
- `STAGE_4G_VERIFIED_LEARNING_REPORT.md` — follow-up notice linking the v2 audit.
- `STAGE_4H_INDEPENDENT_LEARNING_AUDIT_REPORT.md` — this report.

No dependency was added. No ARTEX server, database, production service, HTB target,
scanner, task, or external endpoint was contacted or modified.

## 6. Verification results

| Check | Result |
|---|---:|
| Focused learning + ARTEX adapter tests | 72 passed, 61 subtests passed |
| Full MYTHIC defensive suite | 266 passed, 2 skipped, 94 subtests passed |
| OpenMythos suite | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed, 26 deselected |
| New verified-learning module and tests — full Ruff lint | Passed |
| Targeted correctness lint on changed ARTEX adapter/test and CLI | Passed |
| Ruff format check on changed Python files | Passed |
| Python compilation of changed Python files | Passed |
| `git diff --check` | Passed |
| CLI proposal → verify → accept → repair → revoke → show | Passed |

PentestGPT exclusions remain unchanged from the previous regression runs: 22
Docker/live tests and four Windows symlink-privilege-dependent tests were
deselected. No PentestGPT source or tests were changed.

The CLI lifecycle test used a temporary synthetic dataset and isolated temporary
`LOCALAPPDATA` store. It removed an event mirror file, ran the real `learn-repair`
CLI command, confirmed the mirror was restored, then revoked the candidate and
verified its final state. The temporary dataset and store were removed.

The complete configured Ruff profile is not clean across the repository's large
legacy `mythic.py`, `artex_adapter.py`, and `test_artex_adapter.py` files; it still
reports 46 legacy findings outside the new verified-learning module/test and the
Stage 4H changes. The new learning module and test pass their full Ruff checks.
Targeted correctness lint, formatting, compilation, and diff checks passed for all
changed Python files.

## 7. Residual limitations and safeguards

- SHA-256 digests are unsigned. They detect accidental corruption and edits that
  are not followed by recomputation, but do not authenticate an operator or defend
  against an actor who can rewrite the candidate and every mirror and recompute
  all hashes. Trusted filesystem permissions and backups remain necessary.
- OS file locks serialize cooperating processes. They are not a security boundary
  against a privileged actor who can bypass the application or rewrite storage.
- Candidate record replacement is atomic on the supported local filesystem path;
  file flush and POSIX directory fsync improve durability, but no software-level
  protocol can promise survival of every hardware, filesystem, or power-loss event.
- A missing sidecar is recoverable. A conflicting or malformed sidecar is not
  silently overwritten; inspect and preserve it before any manual intervention.
- A v1 record with missing/corrupted committed events or multiple unexpected
  trailing files remains fail-closed. Recovery is limited to one trailing event
  file beyond a valid committed head.
- Evidence references remain provenance labels. The register does not fetch,
  authenticate, or independently inspect external evidence sources. The workload
  fingerprint and cohort comparability remain operator-supplied assumptions.
- `reproduced_improvement` remains a descriptive replay result, not causal proof,
  statistical significance, or a general capability claim.
- Accepted candidates remain inert advisory records. No training, prompt injection,
  routing, policy, permission, execution, or ARTEX-dispatch consumer exists.

## 8. Handoff

**Stage 4H is complete and locally verified.** The verified-learning register now
has a recoverable transaction model, cross-process decision serialization, strict
input parsing, v1 compatibility, and a documented non-integration boundary with
ARTEX. Any future work that connects these records to ARTEX must be separately
designed and approved; direct automatic promotion remains out of scope.

## Stage 4I follow-up

Stage 4I advances newly created candidate records to schema/content version 3.
The Stage 4H schema-v2 candidate format remains readable and transitionable;
Stage 4G schema-v1 records remain migratable. New proposals now require a
schema-v2 evidence manifest with content-addressed source and extraction artifacts,
derived workload fingerprints, and an explicit quality gate. See
`STAGE_4I_EVIDENCE_PROVENANCE_REPORT.md` for the current contract and verification.
