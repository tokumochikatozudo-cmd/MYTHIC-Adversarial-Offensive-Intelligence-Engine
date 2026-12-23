# Stage 6E — Universal Interoperability and Operational Readiness

**Date:** 2026-12-21
**Status:** Source implementation and defensive regression validation complete
**Live CTF sessions started:** None
**Live ARTEX task submissions:** None
**Production ARTEX/PostgreSQL changes:** None

## 1. Objective

Strengthen Stage 6D's common adapter runtime so registered components can
exchange provenance-bound artifacts and measurements, tolerate advisory-model
outages without inventing results, and execute against the current operator-
spawned CTF instance rather than a stale endpoint embedded in source code.

Universal interoperability means one common workflow and handoff contract for
registered adapters. It does not mean arbitrary command execution, arbitrary
target access, automatic authorization, or cross-profile permission inheritance.

## 2. Dynamic CTF instance binding

New module: `mythic_brain/ctf_instance.py`.

The previous Dynamic Paths and Crypto Blessed profiles contained old instance
addresses and ports in their task contracts, adapter defaults and supervisor
validation. These values are now removed as authorization anchors.

Both profiles now require the current operator-supplied endpoint at workflow
creation. The common validator accepts exactly one literal public IPv4 address
and one TCP port; hostnames, private/loopback/documentation addresses, malformed
ports and out-of-range ports are rejected.

The normalized endpoint is bound into:

- Immutable task inputs and scope.
- Contract and workflow approval digests.
- Preflight and pre-network run binding.
- The supervisor's CTF run-binding event.
- Adapter execution receipts and independent-verification receipts.
- Reconciliation against the exact preserved run.

The supervisor compares every later endpoint reference with the original
contract. A respawned instance therefore requires a new workflow and approval.
The standalone CTF CLI commands no longer default to an old address or port.

## 3. Typed component handoff contract

`WorkflowSupervisor.record_component_handoff()` now enforces an immutable
allowlist of component routes and trust-state transitions. The route graph is
also exposed by `orchestrate adapter-catalog`.

Currently executable handoff paths include:

| Source | Destination | Trust state | Binding requirement |
|---|---|---|---|
| OpenMythos | MYTHIC orchestrator | Advisory, unverified | Exact persisted plan assessment digest |
| NariQ | MYTHIC orchestrator | Advisory, unverified | Exact persisted plan assessment digest |
| Intake | Dynamic Paths / Crypto Blessed | Source provenance preserved | Successful preflight receipt and matching digest |
| Dynamic Paths / Crypto Blessed | Completion verifier | Adapter report, unverified | Successful execution receipt and report digest |
| Completion verifier | Evidence ledger | Independently verified | Successful verifier receipt bound to exact report digest |
| MYTHIC orchestrator | ARTEX adapter | Source provenance preserved | Successful dispatch receipt |
| ARTEX adapter | Evidence ledger | Source provenance preserved | Exact ARTEX read-back receipt, target gate and Turbo state |
| Execution telemetry | Evidence ledger | Source-bound measurement | Persisted workflow-specific telemetry artifact and digest |

Unknown routes, mismatched trust states, failed steps, mismatched receipts and
unbound artifacts are rejected. Only the completion verifier can issue an
independently-verified handoff, and its receipt must identify the exact report
hash it verified. The handoff ledger contains hashes and typed metadata, not
prompts, credentials or full artifact contents.

OpenMythos and NariQ plan assessments are now recorded as digest-bound advisory
references when ARTEX workflows are created. ARTEX submission and read-back
receipts are explicitly handed from the orchestrator to ARTEX and from ARTEX to
the evidence ledger.

The `verified_learning` component remains a separate human-gated pipeline. It
requires comparable cohorts (at least ten observations) and explicit review;
one successful CTF run is not automatically converted into a learning rule.
No automatic prompt, policy, scope or runtime-profile change was introduced.

## 4. Workflow-scoped telemetry preservation

`execution_telemetry.summarize_trusted_telemetry()` now supports a workflow
filter only after validating the complete global ledger hash chain. It records
both the global event count and the selected workflow event count, preventing a
subset from hiding gaps or tampering in the source ledger.

CTF workflow completion now:

1. Verifies the full telemetry ledger.
2. Selects only events bound to the exact outer workflow ID.
3. Produces a deterministic workflow summary.
4. Persists the summary under a SHA-256 content-addressed artifact path.
5. Records a `measurement_source_bound` handoff to the evidence ledger.

The supervisor verifies the artifact's file hash, internal summary digest,
workflow identity, nonzero selected-event count and non-eligibility for automatic
adaptive decisions. Missing telemetry is reported as unavailable or no
workflow-bound observations; it is never converted into a zero-duration
benchmark or fabricated performance baseline.

## 5. NariQ outage handling

NariQ remains an advisory reasoning service, not an execution authority. Its
previous inference timeouts should not prevent MYTHIC from constructing an
otherwise valid deterministic plan, but an outage must not be represented as a
successful inference.

Transport/runtime failures now produce an explicit `status=unavailable` plan
assessment with `intent=not_assessed`, `profile=none` and the
`inference_unavailable` risk marker. The plan remains bound to the normal
deterministic task profile, target, scope, policy, architecture snapshot and
approval digest.

ARTEX dispatch from such a plan requires the additional
`--confirm-nariq-unavailable` flag after the operator manually reviews the exact
plan and scope. This is separate from the existing plan approval, workflow
approval and authorized-lab confirmation. Malformed model responses, out-of-
scope classifications and model-reported risk flags remain blocking. Supplying
the outage flag for a successful NariQ assessment does not bypass any check.

## 6. Local environment checks

Read-only checks performed during this stage:

| Component | Observed result |
|---|---|
| OpenMythos environment/checkpoint | Ready; trained checkpoint and taxonomy compatible |
| NariQ service health/model listing | Server healthy; model reported loaded |
| NariQ generation | Not re-tested; previous timeouts remain unresolved |
| ARTEX health/readiness | Healthy and ready |
| ARTEX database | Ready |
| ARTEX runtime | Idle; no active task |
| ARTEX authenticated identity | `mythic-service`, scopes `inventory:read`, `tasks:read` |
| ARTEX task-creation permission | Not present on the observed service identity |
| `Downloads/crypto_blessed.zip` | Present, 2,665 bytes |

The current NariQ health check does not prove inference readiness. No further
generation request was sent. The ARTEX identity was inspected through read-only
status/overview calls; no operator credential was used and no task was created.

The previous HTB endpoint shown in an earlier session was not reused. No current
spawned endpoint was supplied during this stage, so no live CTF connection was
attempted. Local CTF workflow tests use controlled fixtures and do not claim a
new live challenge solve.

## 7. Validation

| Validation | Result |
|---|---:|
| Full `tests_defensive` suite | **492 passed** |
| Skipped | 2 |
| Subtests | 102 passed |
| Focused endpoint/dispatch/handoff/telemetry suite | Passed |
| Changed-module Ruff checks | Passed |
| `mythic.py` Ruff F/I checks | Passed |
| Python compilation of changed runtime modules | Passed |
| Adapter catalog serialization | Passed |
| Universal workflow CLI help | Passed |
| Architecture snapshot size | 21,031 bytes; below 24 KiB |
| Architecture snapshot load/hash | Passed |
| `git diff --check` | Passed; only existing LF/CRLF warnings |

## 8. Release gates that remain external

1. **NariQ inference performance:** The server reports a loaded model, but
   successful bounded inference has not been demonstrated after prior timeouts.
   The new explicit outage path keeps deterministic workflows usable without
   overstating NariQ readiness.
2. **ARTEX write identity:** The observed service principal is read-only. A
   separately authorized operator identity with the required server-side
   task-creation permission must be verified before a live submission test.
3. **Crypto Blessed live execution:** A fresh operator-spawned endpoint and
   explicit workflow approval are required before a remote run. The prior
   expired readiness workflow was not reused.
4. **Dynamic Paths endpoint migration:** The new dynamic endpoint contract passed
   local regression tests; a fresh live instance is still required to validate
   the migrated code against the challenge service.
5. **Verified learning:** Candidate generation still requires a valid,
   provenance-checked comparable cohort and human acceptance. No one-run
   automatic learning or adaptation is enabled.
6. **Additional task classes:** Bug-bounty active testing and arbitrary shell
   execution are not registered adapters. They require separate contracts,
   capability boundaries, approval paths, verifiers and validation.

## 9. Engineering disposition

**Stage 6E source implementation and defensive regression validation are
complete for the registered Stage 6D execution profiles.** The implementation
now has dynamic instance binding, digest-bound advisory handoffs, receipt-bound
trust transitions, workflow-scoped content-addressed telemetry summaries and
explicit NariQ outage handling.

This does not claim arbitrary unrestricted execution, a successful live NariQ
generation, ARTEX write permission, or a new live Crypto Blessed/Dynamic Paths
run. Those release gates remain accurately separated from source-level and
fixture-level validation. Existing workspace changes and external service
state were preserved; no production ARTEX or PostgreSQL mutation occurred.
