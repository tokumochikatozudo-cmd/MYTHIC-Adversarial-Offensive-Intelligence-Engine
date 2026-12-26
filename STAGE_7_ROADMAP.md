# Stage 7 — Universal, Novice-First Task Execution

**Canonical roadmap:** the stage titles and subtitles in this document are fixed. Implementation reports may use a narrower technical title, but they must map back to one of these stages and must not silently rename or redefine it.

## Foundational rule: design for a first-time user

Assume the person operating MYTHIC has **zero prior knowledge of MYTHIC, command-line interfaces, cybersecurity tooling, workflow engines, task IDs, adapters, or approval tokens**. The architecture—not the user—must absorb that complexity.

The intended ordinary interaction is:

1. The person describes the outcome they need in everyday language.
2. When the task depends on supplied material, they point MYTHIC to the relevant file or folder using a local path, or provide the material through a supported connected input surface.
3. MYTHIC identifies the task, validates the inputs, checks the real registered capabilities, and determines what can actually be done.
4. MYTHIC explains the planned work, exact scope, risks, limitations and approval requirement in plain language. It asks a concise clarifying question only when an essential fact is genuinely missing or ambiguous.
5. After the required human approval, MYTHIC manages the supported workflow: preparation, execution, progress, checkpointing, recovery, evidence collection, independent verification and final reporting.
6. The person receives a clear result: what was completed, what evidence supports it, what remains unfinished, what MYTHIC could not do, and the simplest next action.

The person must not have to discover internal task names, copy goal/resolution/execution IDs, transfer approval codes between commands, manually sequence subsystem commands, or understand the internal architecture just to use a supported capability. Technical controls remain strict internally; their complexity is not pushed onto a novice operator.

### Non-negotiable system behavior

- **Intent is not authority.** A natural-language request never grants permission or expands scope. Human approval is obtained in ordinary language against a concrete, reviewable action summary.
- **Only real capabilities count.** A task definition, model suggestion, skill name or adapter manifest is not proof of an implemented and tested executor. MYTHIC must match against current, code-owned, validated capability evidence.
- **No silent downgrade.** If only partial support exists, MYTHIC must explain the supported subset and its limits. It must not describe partial triage as a complete solution.
- **Continuous orchestration, not uncontrolled autonomy.** Once approved, MYTHIC should manage its registered workflow end-to-end, including progress and bounded recovery, without requiring the user to operate internal steps. Any new authority, target, scope or material change returns to the appropriate approval gate.
- **Completion means evidence against the requested objective.** A process ending, a report being generated, or a workflow receipt passing integrity checks does not automatically mean the user's challenge or task is solved. Objective-specific success criteria and independent verification are required.
- **Understandable by default.** Progress, approvals, failures, unsupported work and final results are expressed in plain language. Internal IDs, hashes and implementation vocabulary are available for diagnostics, not required for ordinary use.
- **Portable and predictable.** The same goal contract and user-level behavior should work across supported Windows, WSL and Linux entry points. File discovery is bounded, explainable and never scans unrelated disks or guesses silently.

## Fixed Stage 7 titles and subtitles

### Stage 7A — Universal Goal Interface
**Subtitle: Foundation**

Eliminate command-centric interaction. Introduce normalized goal contracts, automatic file resolution and beginner-friendly task submission.

### Stage 7B — Universal Capability Resolver

Connect goal understanding to actual adapter manifests, task prerequisites and evidence-based capability matching.

### Stage 7C — Adaptive Execution Engine

Continuous task scheduling, checkpointing, recovery, bounded replanning and durable execution.

### Stage 7D — Secure Autonomy

Central policy engine, sandbox enforcement, risk classification, authority management and permission escalation.

### Stage 7E — Solver Development and Validation

Validated solution generation, specialist execution, representative unseen-task testing and reusable skills.

### Stage 7F — Universal Completion Verification

Independent outcome verification, deliverable management, transparent progress and final reporting.

### Stage 7G — User Experience and Reliability

Unified interface, understandable progress, simple approvals, failure explanations and cross-platform testing.

## Current implementation mapping (26 December 2026)

| Stage | Current implementation evidence | Current boundary / remaining work |
|---|---|---|
| 7A | Natural-language goal contracts, bounded local path/file resolution, preserved input provenance and planning preview. | Direct ChatGPT attachment/cloud-file ingestion is not wired into the local MYTHIC runtime. |
| 7B | Deterministic matching against task contracts, capability records and validated static adapter bindings. | Matching does not invent a solver when the registry has no implemented executor. |
| 7C | Durable supervised workflow execution, leases, checkpoints/receipts, cancellation and bounded recovery. | The current guided local-only allowlist contains three profiles: CTF static artifact review, Router Web firmware analysis and Python project static review. Other registered workflows are not automatically admitted. |
| 7D | Existing approval, scope, execution-effect, policy, event-chain and recovery gates, including report re-verification before Python-review crash reconciliation. | This does not yet mean every execution surface is sandboxed or every permission escalation is centrally unified. Those gaps need explicit evidence and work. |
| 7E | Offline CTF text-encoding hypotheses plus a registered Python project static-review solver using four bounded AST rules, preserved-source hashes, line-linked evidence and independent report reproduction. Python source handling uses the declared PEP 263 encoding (including UTF-8 BOM) consistently during intake dependency inspection and AST analysis, with strict decoding. | Both are bounded static analyzers, not general-purpose solution generation, specialist coverage for every challenge family, confirmed vulnerability verdicts, or unseen-task benchmark completion. Python matches require human review. Invalid/unrecognized source encodings produce explicit incomplete coverage rather than replacement-decoded analysis. |
| 7F | Evidence-bound completion assessment for all three currently guided Stage 7C local profiles. | It verifies the registered report/evidence chain; it does not prove a remote challenge or arbitrary objective is solved. Universal objective-level verifiers and deliverable management remain future work. |
| 7G | Guided natural-language execution for three supported local profiles, a plain-language approval summary, hidden internal IDs/codes, live step-state feedback, simple resubmission after declined approval, human-review explanations for Python static findings, and novice-oriented failure explanations. All three profiles have guided end-to-end fixture coverage. | Cross-platform full execution, connected attachment ingestion, resumable task inbox, broader workflow coverage and comprehensive reliability tests remain future work. |

Stage 7G must not be used to conceal missing Stage 7E solver coverage or missing Stage 7F objective verifiers. Improving the experience around an unsupported task means explaining the gap honestly and collecting useful input—not pretending the task was completed.

**Stage 7G validation snapshot (26 December 2026):** dedicated guided-workflow tests **7 passed**; full `tests_defensive` regression **654 passed, 4 skipped, 102 subtests passed** in 175.93 seconds. The full suite ran on Windows/Python 3.12. WSL startup/help/clean-exit smoke testing also passed; full guided goal execution under WSL and native Linux parity are not claimed.

**Subsequent Stage 7E Python-review increment (26 December 2026):** added the third local profile to the same resolver, supervisor, recovery, completion-assessment and novice-facing guided path. Its report records preserved-source coverage limits and intake advisories; dependency/manifest warnings alone do not block the source-only AST review, while other intake issues remain blocking. Dedicated Python review tests: **8 passed**. Expanded Python review/scanner/execution focused set: **71 passed, 2 skipped**. Full `tests_defensive` regression: **673 passed, 5 skipped, 102 subtests passed** in **186.00 seconds**. Python compilation, Git diff, whitespace and documentation-link checks passed. Ruff was not installed; full guided execution under WSL/Linux was not performed.

**Stage 7E Python source-encoding integrity follow-on (26 December 2026):** corrected the mismatch between Python source decoding during intake dependency inspection and the registered AST analyzer. Both now share one PEP 263-aware strict decoder; UTF-8 BOM is supported, and invalid declared encodings are surfaced as parse/coverage failures instead of silently replacing bytes. Regression fixtures cover Latin-1 source with non-ASCII identifiers, UTF-8 BOM, malformed UTF-8 and an end-to-end guided Python project review. This is a correctness/coverage fix to the existing Stage 7E capability, not a new permission or execution profile. Its validation is recorded in `STAGE_7E_PYTHON_SOURCE_ENCODING_INTEGRITY_REPORT.md` and the current README snapshot.

## Acceptance test for every later increment

An implementation is not complete merely because modules compile or unit tests pass. For its claimed scope, it must demonstrate an ordinary-user journey from a natural-language request and relevant input to a real registered action, durable progress/evidence, an independent outcome check, and a plain-language final result. The report must state the exact task profiles tested, fixtures versus live targets, passed/skipped/failed checks, and every material limitation. No commit or publication is implied by a local implementation milestone.
