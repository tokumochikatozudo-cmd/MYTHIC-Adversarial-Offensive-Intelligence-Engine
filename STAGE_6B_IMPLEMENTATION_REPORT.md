# Stage 6B — Trusted Execution-Boundary Telemetry

**Date:** 2026-12-20
**Result:** Local telemetry pipeline implemented and regression-tested
**Live NariQ / ARTEX coverage:** Pending service availability and an authorized integration window

## Executive result

Stage 6B adds a local, append-only measurement ledger and instruments the execution boundaries that can produce objective timing data. Measurements are emitted by MYTHIC's adapters, not accepted from model-generated statements or free-form benchmark files.

Captured boundaries:

1. **OpenMythos route:** elapsed time for the actual default OpenMythos route call. Injected test route functions are deliberately excluded.
2. **NariQ inference:** elapsed time, request/response byte counts, HTTP status and server-reported token counts from the local NariQ HTTP client. Prompt and response bodies are never stored.
3. **Other local model inference:** Ollama is recorded under a separate boundary and cannot be mistaken for NariQ.
4. **ARTEX HTTP:** request duration, method plus normalized route template, response status/size, and task identity where available. Request/response bodies, authorization headers, credentials and target values are not stored.
5. **ARTEX evidence retrieval:** aggregate duration and serialized bundle size for a successfully assembled task evidence bundle. Individual API requests remain separately measured.
6. **MYTHIC workflow step:** duration and output size for registered local adapter execution and artifact persistence.
7. **Completion verifier:** end-to-end duration and report size for the independent service-inventory completion-verification path.

Plan, workflow, task and task-class identifiers are carried through a scoped context where available. No user prompt, model output, API payload, secret, password, token or target address is included in telemetry event bodies.

## Persistence and integrity

`mythic_brain/execution_telemetry.py` stores events in `%LOCALAPPDATA%\\MYTHIC\\orchestration\\execution-telemetry.sqlite3` (or the standard MYTHIC home fallback).

- SQLite transactions use `BEGIN IMMEDIATE`, WAL mode, a 15-second busy timeout and `synchronous=FULL`.
- Each event has a global monotonic sequence, unique event ID, UTC capture time, bounded schema and SHA-256 link to the previous event.
- Database triggers reject ordinary `UPDATE` and `DELETE` operations.
- Readers validate the complete chain and refuse partial summaries when the ledger exceeds the bounded 10,000-event read window.
- Link/junction components in the database path are rejected.
- The summary accepts only known boundary/provider combinations and requires the appropriate plan/workflow identity binding. Injected, unknown-provider, and standalone unbound diagnostics remain visible in the total count but are excluded from benchmark-grade measurements.
- Rounded-to-zero legacy timing records are excluded from statistics. New zero-millisecond readings are normalized to the 1 ms telemetry resolution; negative or malformed values are rejected.

**Integrity limitation:** a local hash chain is tamper-evident against accidental edits and partial record alteration; it is not a digital signature, hardware-backed attestation, or protection against an administrator rewriting the entire database and recomputing the chain. This distinction is explicit in every summary.

## Summary and adaptive-runtime boundary

Run:

```powershell
py -3.12 mythic.py orchestrate telemetry-show
py -3.12 mythic.py orchestrate telemetry-show --include-events
```

The summary reports event counts, trusted-source counts, unbound/invalid exclusions, per-boundary success/error counts, median and p95 successful duration, and whether the minimum five-observation sample gate has been reached.

`adaptive_decision_eligible` is deliberately **always false** in this Stage 6B summary. Five events at one boundary do not constitute a paired workload benchmark, prove objective quality, establish comparable scope/configuration, or authorize a profile change. The existing adaptive-profile workflow still requires paired verified completion reports and explicit human review. Wiring telemetry into a new paired benchmark contract is a separate follow-on; Stage 6B does not silently upgrade legacy operator-supplied latency numbers into trusted measurements.

## Failure behavior

- Successful NariQ, ARTEX HTTP, evidence-bundle, workflow-step and verifier operations do not silently claim trusted telemetry if the required event cannot be persisted; telemetry persistence errors fail the corresponding operation closed where the boundary is authoritative.
- A local worker's original failure remains the primary error if its secondary failure-event write also fails; the telemetry-write failure is attached as an exception note.
- ARTEX request failures are recorded at the HTTP boundary where the request reached the adapter. A failed evidence-bundle assembly still leaves its individual API request events available; the aggregate evidence event is emitted only for a successfully assembled bundle.
- No telemetry operation changes ARTEX task state, scope, credentials, approval, target-gate or execution permissions.

## Files changed

- Added `mythic_brain/execution_telemetry.py`.
- Instrumented `mythic_brain/ollama_client.py`, `mythic_brain/artex_adapter.py`, `mythic_brain/unified_orchestrator.py`, `mythic_brain/workflow_runtime.py` and `mythic_brain/workflow_dispatch.py`.
- Added `orchestrate telemetry-show` to `mythic.py`.
- Added `tests_defensive/test_execution_telemetry.py`.
- Added an autouse `tests_defensive/conftest.py` fixture so mocked transports write only to per-test temporary ledgers and cannot contaminate the operator's persistent telemetry history.
- Updated README and ARTEX integration operator documentation.

## Validation and remaining gates

Automated validation:

| Check | Result |
|---|---:|
| Full defensive suite | **441 passed** |
| Skipped tests | 2 |
| Subtests | 102 passed |
| Focused telemetry tests | 14 passed |
| Python compilation | Passed |
| Ruff on new telemetry and affected non-legacy modules | Passed |
| Ruff import/context-safety checks on ARTEX adapter | Passed |
| Ruff format check on new telemetry module/tests | Passed |
| CLI help validation | Passed |
| `git diff --check` | Passed (only existing LF/CRLF working-copy warnings) |

Automated tests use fake HTTP/model transports and temporary SQLite databases; they do not contact ARTEX or a target. They cover hash-chain sequencing, append-only triggers, tampering, identity propagation, privacy boundaries, provider allowlisting, forged/unbound measurement rejection, legacy zero-duration exclusion, minimum sample gates, NariQ HTTP instrumentation and ARTEX HTTP instrumentation.

### Local NariQ smoke-test result

The local NariQ health and model-list endpoints responded successfully and reported a loaded model. Two subsequent benign chat-completion smoke-test attempts both timed out at the configured 90-second request limit (recorded durations: approximately 90,062 ms and 90,063 ms). No completion was returned. These direct diagnostics were not tied to an approved plan ID, so the benchmark-grade summary correctly excludes them as unbound events; they remain visible in the raw, hash-chained ledger. This establishes that the service is reachable and reports a loaded model, but it does **not** establish usable inference throughput. No further inference retry was attempted.

The current operator ledger verifies its complete chain and contains 312 historical events, but **zero currently qualify as plan/workflow-bound benchmark observations**. The existing records are unbound diagnostics/test-era events or unknown-source events and are intentionally excluded. The new autouse test fixture prevents future mocked transports from appending to the operator ledger.

Successful, plan-bound NariQ inference and live ARTEX/evidence measurements must still be captured on the owner's running local services. The current NariQ timeout requires separate diagnosis before it can supply useful baseline throughput. Until successful, identity-bound measurements exist, no claim is made about actual hardware inference latency, ARTEX response-time distribution, or end-to-end workflow performance. Production ARTEX/PostgreSQL deployment remains outside this stage.

**Acceptance:** Stage 6B source implementation is complete for the instrumented boundaries. Live service validation and telemetry-backed paired adaptive benchmarking remain release gates; no automatic adaptation is enabled.
