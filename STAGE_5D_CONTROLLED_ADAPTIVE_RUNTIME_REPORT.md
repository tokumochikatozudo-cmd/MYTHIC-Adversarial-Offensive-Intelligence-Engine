# Stage 5D — Controlled Adaptive Runtime Profiles

**Date:** 2026-12-19
**Status:** Implemented and regression-validated at source level; no live paired benchmark or production profile activation
**Scope:** Measured configuration adaptation, immutable profile releases, plan reproducibility, explicit review, activation, and rollback.

## 1. Executive decision

MYTHIC now has a controlled adaptation path for a small set of non-authority
runtime settings. It does not rewrite model weights, prompts, task contracts,
capabilities, authorization, credentials, scope, egress, tool access, or
execution permissions. It does not self-approve or automatically activate a
candidate.

The purpose is to let MYTHIC learn from measured outcomes without allowing a
performance optimization to silently expand what the system is permitted to do.

## 2. Allowed runtime settings

The profile schema contains exactly three integer fields:

| Setting | Allowed range | Runtime effect |
|---|---:|---|
| `model_timeout_seconds` | 30–1,800 | Bounds the NariQ planning/triage call. |
| `artex_timeout_seconds` | 60–3,600 | Sets the approved ARTEX task deadline, still capped by the task class's registry maximum. |
| `evidence_activity_page_size` | 100–1,000 | Bounds the activity page requested during read-only completion verification. |

No additional keys are accepted. Boolean values are not accepted as integers.
The locked policy digest covers immutable scope, capabilities, credentials,
tool access, egress, operator approval, execution permissions, and the rule
that model output is not authorization.

## 3. Benchmark design

### Paired verified runs

A benchmark requires at least five independent pairs (ten task-completion
reports). Each measurement case contains:

- a unique `case_id`;
- baseline and candidate workflow IDs, task IDs, and report SHA-256 values;
- baseline and candidate latency measurements in milliseconds;
- baseline and candidate error counts.

Each referenced report is re-read from
`%LOCALAPPDATA%\MYTHIC\completion-verification\<workflow_id>\<report_sha256>.json`
and must have a valid internal report digest, `completed_verified` status,
passing checks, and the required human-review/source-claim flags. Baseline and
candidate reports must share the same task class/version, objective hash, and
exact scope hash. Workflow IDs, task IDs, report hashes, and case IDs must be
unique.

Each report also carries the runtime profile ID/hash and effective settings
from its schema-v4 plan. Both runs must pin the same current base profile; the
baseline run must use the profile's exact base settings, and the candidate run
must use the proposed settings as explicit bounded overrides. This binds the
benchmark labels to the actual plan settings rather than trusting a label in
the measurement file.

### Promotion gates

A benchmark passes only when:

1. At least five paired cases are present.
2. Every report is intact and `completed_verified`.
3. Every baseline/candidate pair has identical task class, objective, and exact
   scope fingerprints.
4. Candidate errors do not exceed baseline errors in any case or in aggregate.
5. Candidate latency is not more than 25% slower than baseline in any case.
6. Candidate median latency is no worse than baseline median latency.
7. There is a measured improvement in median latency or total errors.
8. The candidate settings and benchmark are bound to the currently active
   profile digest.

The benchmark retains the full measurement cases and source report digests.
Before candidate creation, review, and activation, MYTHIC re-reads the source
reports and recomputes the benchmark metrics. Tampered reports, altered
measurement cases, a changed baseline, or a benchmark whose metrics do not
reproduce block the lifecycle.

**Measurement limitation:** latency and error counts in the benchmark input are
operator-supplied measurements. The completion reports prove the paired task
class/objective/scope and deterministic completion gates; they do not
cryptographically authenticate the supplied performance numbers. The reviewer
must check those numbers against the actual runs. This implementation does not
yet automatically instrument NariQ latency, ARTEX wall time, or verification
fetch time into a trusted telemetry pipeline.

## 4. Candidate and release lifecycle

`mythic_brain/adaptive_runtime.py` implements:

1. `load_active_profile()` — returns the immutable baseline or verifies the
   active profile and pointer; corruption fails closed.
2. `build_benchmark_report()` — verifies paired source reports and evaluates
   measured performance without changing runtime.
3. `create_profile_candidate()` — persists the benchmark and an immutable
   proposed candidate bound to the current profile digest. It can optionally
   pin an accepted Stage 4G verified-learning candidate (candidate integrity,
   source dataset digest and workload fingerprint); the reference is rechecked
   before review/activation and a later revocation blocks promotion.
4. `review_profile_candidate()` — writes one immutable approved/rejected local
   reviewer attestation. A second decision cannot overwrite the first.
5. `activate_profile()` — requires explicit approval and the same current base
   profile, then writes an immutable profile and updates the active pointer.
6. `rollback_active_profile()` — explicitly restores the previous profile and
   appends a hash-chained rollback event.

The profile store is `%LOCALAPPDATA%\MYTHIC\adaptive-runtime`. Profile files,
candidate files, benchmark reports and review decisions are immutable through
the application path. The active pointer records activation/rollback events,
their prior event hashes, the source/target profile IDs, reviewer attestation,
reason, and timestamp. Rollback history is bounded to 50 entries.

The reviewer string is a local attestation, not an OS-authenticated identity or
cryptographic signature. Local hashes and event chains are tamper-evident, not
tamper-proof against an actor able to rewrite every local record and recompute
all hashes. Revocation after a profile has already been activated does not
automatically deactivate it; the operator must use the explicit rollback path.

## 5. Plan/runtime integration

Unified-orchestrator plans now use schema version 4. The immutable plan digest
binds:

- active profile ID and profile digest;
- the profile's base settings;
- effective settings actually used for this plan;
- explicit operator override flags.

`create_plan()` reads the active profile before calling NariQ. If a timeout or
evidence page size is explicitly supplied for a trial, that override is bounded
and recorded separately from the active profile. `workflow-verify` uses the
plan-bound evidence page size, not a later active-profile value. Historical
schema-v1/v2/v3 plans continue to load with their original immutable fields.

This preserves reproducibility: activating or rolling back a profile does not
silently change an already approved plan.

## 6. CLI workflow

```powershell
py -3.12 mythic.py orchestrate adaptive-profile-show
py -3.12 mythic.py orchestrate adaptive-profile-benchmark `
  --settings .\candidate-settings.json `
  --measurements .\paired-measurements.json `
  --output .\benchmark-report.json
py -3.12 mythic.py orchestrate adaptive-profile-propose `
  --settings .\candidate-settings.json `
  --benchmark .\benchmark-report.json `
  --rationale "Measured improvement across five comparable paired runs" `
  --learning-candidate-id <accepted-stage-4g-candidate-id>
py -3.12 mythic.py orchestrate adaptive-profile-review adapt-<32-hex-id> `
  --decision approved --reviewer "local-operator" --note "Reviewed source reports and measurements"
py -3.12 mythic.py orchestrate adaptive-profile-activate adapt-<32-hex-id>
py -3.12 mythic.py orchestrate adaptive-profile-rollback `
  --reviewer "local-operator" --reason "Follow-up validation found a regression"
```

The settings JSON must contain exactly:

```json
{"model_timeout_seconds":900,"artex_timeout_seconds":900,"evidence_activity_page_size":500}
```

The measurement JSON is a list of at least five paired cases. See
`ARTEX_INTEGRATION.md` for the exact input shape and report-reference format.
The learning-candidate flag is optional. If supplied, the referenced Stage 4G
candidate must be accepted with a reproduced improvement; its integrity and
accepted state are rechecked before review and activation. Omit it if no such
candidate exists. The lesson remains provenance/rationale only and is not
automatically translated into runtime settings.

## 7. Validation

Added coverage in `tests_defensive/test_adaptive_runtime.py` and extended
`tests_defensive/test_unified_orchestrator.py` / `test_workflow_dispatch.py`.
Tests cover:

- baseline defaults, strict allowlist and numeric bounds;
- minimum paired sample size, unique task/workflow/report identities, and
  matching objective/scope cohort;
- failed or tampered completion reports;
- latency/error regressions and policy gates;
- candidate integrity, benchmark persistence and benchmark recomputation;
- explicit review, immutable decision, rejection, activation and stale-baseline
  refusal;
- active pointer/event-chain tampering, rollback, and multi-release rollback
  ordering;
- plan profile binding, explicit overrides, and schema-v3 compatibility.

## 8. Explicit limitations

1. No real tournament or live ARTEX paired benchmark data was collected in this
   implementation. Test fixtures are synthetic and isolated in temporary dirs.
2. No adaptive profile was activated in the production profile store. The
   production default remains the fixed baseline unless the operator completes
   the benchmark/review/activation workflow.
3. Latency/error measurements are operator-supplied and need independent
   verification. Source reports anchor task identity and completion, not the
   numerical performance telemetry.
4. The reviewer identity is not authenticated by Windows identity, a signed
   approval token, or a separate administrator role.
5. The system does not train model weights, rewrite prompts, discover new
   capabilities, or autonomously expand its task classes. This is bounded
   configuration adaptation only. An accepted Stage 4G lesson may be attached
   as provenance, but free-text lessons are not automatically translated into
   settings; the operator still chooses a candidate and proves it through
   paired benchmarks and review.
6. A generic multi-step DAG worker runtime and broad CTF/bug-bounty execution
   remain unimplemented. The ARTEX bridge is still limited to
   `service_inventory`.
7. Production ARTEX container/PostgreSQL deployment and live validation remain
   separate pending work.

## 9. Changed files

- `mythic_brain/adaptive_runtime.py`
- `mythic_brain/unified_orchestrator.py`
- `mythic_brain/workflow_dispatch.py`
- `mythic.py`
- `tests_defensive/test_adaptive_runtime.py`
- `tests_defensive/test_workflow_dispatch.py`
- `tests_defensive/test_completion_verifier.py`
- `MYTHIC_ARCHITECTURE.md`
- `ARTEX_INTEGRATION.md`
- `README.md`
- `STAGE_5D_CONTROLLED_ADAPTIVE_RUNTIME_REPORT.md`

## 10. Disposition

Stage 5D is implemented and locally regression-tested. MYTHIC can now propose,
review, activate, pin, and roll back bounded runtime settings based on paired
verified task reports and operator-supplied measurements. It is not autonomous
self-modification, and no real adaptive profile has yet been released.
