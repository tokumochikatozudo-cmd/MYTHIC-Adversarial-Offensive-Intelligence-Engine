# Stage 6F — Cross-Workflow Result Binding and Validation Truth

**Date:** 2026-12-21
**Status:** Source patch and defensive validation
**Live CTF sessions started:** None
**Live ARTEX task submissions:** None
**Production ARTEX/PostgreSQL changes:** None

## 1. Audit finding

The Stage 6E review exposed two correctness issues in the Dynamic Paths
integration:

1. The Dynamic Paths challenge report contains both a challenge-local `workflow_id`
   (the run ID) and the outer MYTHIC `orchestration_workflow_id`. The supervisor
   had already persisted the outer workflow's run ID, endpoint and execution
   receipt, but the orchestration wrapper did not compare the preserved report
   to all of those values before accepting independent verification.
2. The task registry and adapter catalog still advertised
   `live_challenge_completed_and_independently_verified` for Dynamic Paths even
   though Stage 6E changed its endpoint-binding contract and explicitly left
   validation of that migration pending.

The first issue could allow an otherwise integrity-valid report from a different
outer workflow to be attached to the current workflow if it were presented
through a faulty or compromised verifier boundary. The second issue overstated
what the current source revision had actually demonstrated.

## 2. Implementation

### 2.1 Dynamic Paths report-to-workflow binding

Before the `verify` step can complete or emit an independently-verified evidence
handoff, the orchestration wrapper now requires all of the following:

- Preserved report `run_id` equals the supervisor's pre-network CTF run binding.
- Preserved report `orchestration_workflow_id` equals the exact outer MYTHIC
  workflow ID.
- Preserved report digest equals the `report_sha256` in the successful execution
  step receipt.
- Preserved report endpoint equals the exact endpoint in the immutable run
  binding.

The comparison deliberately uses `orchestration_workflow_id`, not the
challenge-local `workflow_id`, because the latter is the Dynamic Paths run ID.
This preserves the existing challenge report schema while enforcing the outer
workflow boundary.

If any comparison fails, the verification step cannot succeed and no
independently-verified handoff is emitted. The local verification step remains
retryable under the existing supervisor policy; the one-shot remote execution
step is not replayed.

### 2.2 Validation status consistency

Dynamic Paths capability, task-class and adapter-catalog status now report
`unit_and_regression_tested_no_live_target_validation` for the current source
revision. The earlier live run is historical evidence for the prior code, not
proof that the Stage 6E dynamic endpoint migration has been live-validated.

`validate_adapter_bindings()` now rejects an adapter whose validation status
differs from its task-class evidence. This prevents the catalog from silently
advertising a stronger readiness level than the registered task class.

## 3. Regression coverage

- Positive fixture: a report bound to the exact run, workflow, endpoint and
  execution receipt completes the existing Dynamic Paths workflow test.
- Negative fixture: a report with a different outer workflow ID is rejected;
  the verification step does not succeed and no independently-verified
  handoff is created.
- Adapter catalog test: Dynamic Paths and Crypto Blessed do not claim live
  target validation in the current source state.
- Drift test: a deliberately overstated adapter validation status is rejected.
- Task registry test: Dynamic Paths current validation status is explicitly
  non-live.

## 4. Files changed

- `mythic_brain/ctf_workflow.py`
- `mythic_brain/task_registry.py`
- `mythic_brain/adapter_dispatch.py`
- `tests_defensive/test_ctf_workflow.py`
- `tests_defensive/test_task_registry.py`
- `tests_defensive/test_adapter_dispatch.py`
- `README.md`
- `MYTHIC_ARCHITECTURE.md`
- `ARTEX_INTEGRATION.md`

## 5. Validation

| Validation | Result |
|---|---:|
| Focused CTF, adapter dispatch and task-registry tests | **42 passed** |
| Full `tests_defensive` suite | **494 passed** |
| Skipped | 2 |
| Subtests | 102 passed |
| Ruff on changed Python modules/tests | Passed |
| `mythic.py` Ruff F/I checks | Passed |
| Python compilation of changed runtime modules | Passed |
| Adapter catalog serialization | Passed; Dynamic Paths reports non-live status |
| `git diff --check` | Passed; existing LF/CRLF warnings only |

No live network session or external service mutation was performed for this
patch.

## 6. Remaining release gates

- Fresh live Dynamic Paths execution against the migrated endpoint-binding code.
- Fresh live Crypto Blessed execution against an operator-spawned instance.
- Successful bounded NariQ inference after its previous timeouts.
- Separately authorized ARTEX write identity before a live task submission.
- Verified-learning cohort review and human acceptance.

## 7. Disposition

Stage 6F closes a concrete cross-workflow evidence-binding gap and removes an
unsupported live-readiness claim. It does not claim that the remaining external
integration gates have been satisfied. Existing workspace state and external
services were preserved.
