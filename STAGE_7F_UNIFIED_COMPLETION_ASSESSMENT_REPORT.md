# Stage 7F — Unified Evidence-Bound Completion Assessment

**Status:** Implemented and validated against the full local defensive regression suite.

**Scope:** Shared completion semantics for the two Stage 7C local read-only workflows.

**Execution boundary:** Assessment-only; no adapter invocation, network access, target interaction or source mutation.

## 1. Problem addressed

The previous goal-execution completion check was too permissive. It required a completed workflow, succeeded steps, a verification receipt with a matching adapter version and the presence of one `independently_verified` handoff. It did not verify all three step receipts, did not bind the verifier receipt to the analyzer's exact report digest, did not require all three typed handoffs, and did not require the current operator approval to remain valid at assessment time.

Stage 7F introduces one reusable, deterministic assessment for the local read-only goal-execution profiles. It is a control-plane evidence check, not another task-specific analyzer and not a replacement for the report verifier that runs inside each workflow.

## 2. Registered profiles

The assessment supports only the two task classes already admitted by Stage 7C:

- `ctf_static_artifact_review` — adapter version 2, static report artifact kind `static_analysis_report`.
- `ctf_router_web_firmware_analysis` — adapter version 1, report artifact kind `execution_report`.

The binding, adapter ID, adapter version, task-class version and ordered capability list are checked against the code-owned `ADAPTER_BINDINGS` registry and the assessor's explicit profile map. The assessor does not accept a caller-supplied module path, handler, capability list or task definition. Unknown or mismatched profiles fail closed.

## 3. Completion requirements

The result is `independently_verified` only when every requirement below is satisfied:

1. The persisted workflow is `completed`, its append-only event chain verifies, and its current approval event remains valid for the persisted contract and scope.
2. The workflow contains exactly the registered `preflight -> analyze -> verify` steps. Each step is succeeded, idempotent and classified `read_only`, with the expected registered capability.
3. The three step receipts have exact field sets, expected adapter IDs and versions, schema version 1, a valid SHA-256 output digest and the matching `sha256:` output reference. Router Web's analysis receipt must also contain a well-formed `rweb-` run ID; static CTF receipts cannot carry undeclared fields.
4. The independent verifier receipt includes `source_artifact_sha256` equal to the analysis step's exact output digest. This ties verification to the report being handed off, not merely to a report with the same task name.
5. Exactly three typed handoffs exist with schema version 1: intake to adapter (`source_provenance_preserved`), adapter to completion verifier (`adapter_report_unverified`), and completion verifier to evidence ledger (`independently_verified`). Each handoff must match its exact field set, step, endpoints, artifact kind, trust state and receipt-bound digest.

The assessor returns stable failure codes for unmet conditions. It does not upgrade a partial or ambiguous record into a successful result.

## 4. User-visible status semantics

`goal run` uses the same assessment for the initial run and for repeated calls on an already-completed workflow:

- `completed_independently_verified` — the current call completed the workflow and the full evidence chain passed.
- `already_completed_independently_verified` — the workflow was already complete and its evidence chain still passes.
- `completed_unverified` — the supervisor says the workflow is complete, but the full assessment does not pass. No analysis is replayed automatically.
- Existing nonterminal, cancelled, failed, deadline and retry-backoff states remain distinct.

An independently verified workflow does not establish objective truth. For example, a local static CTF report can be faithfully reproduced while the remote challenge remains unsolved. The result always retains `objective_truth_status=not_established_by_local_workflow_completion`.

## 5. Implementation

| Path | Change |
|---|---|
| `mythic_brain/completion_assessment.py` | Added the shared, registry-bound completion assessor and stable failure codes. |
| `mythic_brain/goal_execution.py` | Replaced the weak single-receipt/presence check with the shared assessment; made both initial and repeated run statuses report `completed_unverified` when terminal workflow evidence fails assessment. |
| `mythic_brain/completion_assessment.py` | Enforced exact profile-to-registry binding, strict step-receipt schemas, Router Web run-ID validation and exact typed-handoff schemas. |
| `mythic_brain/ctf_text_encoding.py` | Redacted quoted multi-word secret assignments completely from decoded previews. |
| `tests_defensive/test_completion_assessment.py` | Added valid-profile tests for both registered adapters and negative cases for stale receipts, malformed run IDs, changed report digests, missing/altered handoffs, invalid approval, invalid event chain and wrong task/step identity. |
| `tests_defensive/test_goal_execution.py` | Added a regression proving both initial and repeated calls return `completed_unverified` after failed assessment. |
| `tests_defensive/test_ctf_text_encoding.py` | Added quoted multi-word secret-redaction regression. |

This increment does not widen the Stage 7C task allowlist and does not expose ARTEX, live CTF, shell, plugin or arbitrary workflow execution to the goal interface.

## 6. Focused validation

The final combined Stage 7E/7F focused set passed **131 tests, 1 skipped** after compilation of touched implementation and test modules. The dedicated Router Web firmware/workflow tests passed **8 tests**. `git diff --check` passed. Coverage includes both local completion profiles, the full CTF static-artifact workflow, recovery after an orphan report, receipt-version enforcement, text-encoding evidence replay, strict run-ID/schema checks, and completion-assessment negative cases.

The final full `tests_defensive` suite passed **647 tests, 4 skipped, and 102 subtests** in **383.63 seconds**. The three skipped tests are reported as skips, not passes. Python compilation and `git diff --check` passed. Ruff is not installed in the active project virtual environment and is not reported as passing.

## 7. Boundaries and remaining risks

- The assessor validates the supervisor's local event history and typed receipts. SHA-256 and a local hash chain provide integrity checks, not signed non-repudiation or proof that the underlying observations are factually correct.
- The assessor relies on the registered task-specific workflow verifier having executed independently. It does not itself reopen/reanalyze each report; that remains the responsibility of the `verify` step and its adapter-specific verifier.
- The current goal-execution allowlist remains exactly two local read-only workflows. Other registered task families need their own evidence profiles and authorization model before integration.
- A false or stale operator attestation about a stopped process remains an operational risk in Stage 7D recovery; the current implementation does not provide OS-enforced process termination telemetry.
- Live or remote target success, exploit effectiveness, and challenge completion remain outside this stage's claim.

## 8. Publication and repository state

This increment is local-only. No files are staged, committed or pushed as part of this stage. Existing user changes in the working tree are preserved.
