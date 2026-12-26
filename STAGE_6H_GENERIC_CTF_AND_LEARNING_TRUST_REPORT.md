# Stage 6H — Generic offline CTF analysis and learning trust boundaries

**Date:** 2026-12-23

**Workspace:** `D:\MYTHIC-Workspace\MYTHIC`
**Status:** Source implementation and full defensive regression suite completed. No live target interaction was performed.

## 1. Problem addressed

Stage 6G connected the console to one registered TunnelMadness workflow, but the generic `ctf_artifact_analysis` task still had no executable adapter. Other supplied CTF artifact sets could still fall back to model-only explanations unless they had a challenge-specific implementation.

The adaptive-learning path had a separate trust problem. It verified source-artifact identity, extracted-text provenance and reproducibility of the submitted observations. It then recomputed success/failure metrics from operator-supplied labels. Reproducibility of those calculations did not establish that the labels themselves were true. The old candidate schema did not make that distinction sufficiently prominent.

Stage 6H addresses these two problems as separate architectural boundaries.

## 2. Generic offline CTF artifact-review adapter

Added the registered task class `ctf_static_artifact_review` with three capabilities:

1. `ctf_static_artifact_preflight`
2. `ctf_static_artifact_analysis`
3. `ctf_static_artifact_verification`

The task is connected to the common task registry, universal adapter dispatcher, workflow supervisor, workflow runtime, interactive agent router and CLI. The task contract binds an intake ID, a non-authorizing planning preview and a challenge label. Its scope explicitly sets local-artifact-only, no network, no code execution and no archive extraction.

### Bounded file-format coverage

The parser recognizes and extracts limited structural metadata from:

- ELF32/ELF64 headers, sections and bounded symbol names.
- MZ/PE headers and architecture metadata.
- Classic PCAP global headers and PCAPNG signatures.
- ZIP central-directory metadata, including unsafe path and symlink indicators; no members are extracted.
- GZIP and SQLite signatures.
- PDF header/page-marker observations.
- PNG dimensions and JPEG signature metadata.
- UTF-8 text hints and bounded printable-string observations.
- Unknown files remain explicitly `binary_unknown`.

Limits include 64 artifacts, 2 MiB of detailed per-file analysis and a 48 MiB total preserved-artifact budget. Printable evidence is bounded. Secret-like values and flag-like static strings are redacted. A static string resembling a flag is not treated as a recovered result.

The analyzer re-hashes the exact byte buffer consumed by each parser. ZIP central-directory parsing uses that same verified buffer, closing the preflight-to-analysis path substitution gap.

### Execution and verification

The workflow follows:

```text
verified intake + non-authorizing plan
                  |
               preflight
                  |
           static analysis
                  |
      immutable report + receipt
                  |
      independent source reread
                  |
       report reproduction check
                  |
       verified evidence handoff
```

It never executes a supplied file, extracts an archive, starts a subprocess, opens a network socket or changes source artifacts. Unsupported file families are reported with explicit limitations and need a reviewed specialist parser before deeper analysis.

The deterministic console route requires explicit CTF context, an analysis/review action, offline/static intent and one or more resolvable local paths. It does not attach a remote endpoint even when one is mentioned in the conversation.

## 3. Verified workflow-completion ledger

Added `mythic_brain.workflow_outcome_ledger` and two CLI operations:

- `orchestrate workflow-outcome-record <workflow_id>`
- `orchestrate workflow-outcomes-list`

The ledger accepts only completed workflows covered by a static verifier allowlist. Before recording, it checks:

- Supervisor state is completed and all workflow steps succeeded.
- Task contract identity, contract digest and scope digest match the supervisor record.
- Supervisor event count and hash-chain state are valid.
- The final DAG step is the task class's registered read-only verifier.
- The verifier receipt is committed in the supervisor's success event.
- The verifier's source-artifact digest matches the `completion_verifier → evidence_ledger` handoff with `independently_verified` trust state.

Records are append-only in SQLite, protected by update/delete triggers, idempotent by workflow ID and connected through a separate SHA-256 hash chain. A later read revalidates the whole ledger.

**The attestation's meaning is deliberately narrow:** a registered verifier accepted a particular report bound to particular source evidence. The ledger does not claim the external objective is universally true, establish that experiment labels are correct, prove causality, or authorize training or policy changes.

## 4. Learning candidate schema v4

New learning candidates now include:

- `outcome_evidence_status = not_independently_verified`
- `evaluation_semantics = descriptive_reproduction_of_operator_supplied_labels`

The legacy `verification_status` continues to describe whether the arithmetic reproduces the submitted labels; the new fields prevent this from being mistaken for authentication of those labels.

Human acceptance remains an analysis-only disposition. Candidate policy still prohibits automatic prompt injection, policy changes, route/permission changes or execution authorization changes. The workflow verifier ledger is **not** automatically converted into a success/failure label or fed into learning.

Schema versions 1, 2 and 3 remain readable. The v4 reader validates the two new trust fields and rejects records that re-label supplied outcomes as independently verified.

## 5. Regression results

Full defensive suite:

**552 passed, 2 skipped, 102 subtests passed**

**61.94 seconds**

Additional focused checks:

- Generic static artifact, task registry, dispatcher and supervisor integration passed.
- Full preflight → analysis → independent verification workflow passed in an isolated temporary supervisor database.
- Verifier-to-evidence-ledger handoff and idempotent outcome-ledger recording passed.
- SQLite update attempts against the outcome ledger were rejected.
- A deliberate ledger-content tamper after removing the test trigger was detected by hash-chain verification.
- Candidate-v4 status/semantics tampering with a recomputed record digest was rejected.
- Legacy schema 1/2/3 compatibility and transition tests passed.
- Source-buffer TOCTOU tampering test passed.
- Python compilation passed for the modified runtime modules.
- CLI help for both outcome-ledger commands loaded successfully.

No live CTF target was contacted and no supplied binary was executed.

## 6. Remaining limitations

1. **This is offline static triage, not a general challenge solver.** It identifies file families, limited metadata and source-linked textual evidence. Deeper disassembly, decompilation, packet decoding, cryptanalysis and challenge-specific solution logic still need reviewed specialist adapters.
2. **Active CTF adapters remain challenge-specific.** TunnelMadness and the other registered single-session profiles retain their own exact endpoint and no-replay contracts. The generic offline review task accepts no endpoint.
3. **Outcome labels remain unverified until an independent outcome oracle exists.** A durable workflow verifier receipt is not a substitute for a ground-truth benchmark, independently witnessed experiment or validated external objective.
4. **No automatic model improvement is enabled.** Stage 6H strengthens evidence and candidate semantics; it does not claim that MYTHIC now trains itself safely or continuously. A future stage should introduce a controlled benchmark/oracle with held-out cases, independently sourced expected results, reproducibility checks and human-reviewed promotion gates.

The next logical milestone is a **verified benchmark and outcome-oracle subsystem**, not unrestricted model-driven execution or automatic policy self-modification.
