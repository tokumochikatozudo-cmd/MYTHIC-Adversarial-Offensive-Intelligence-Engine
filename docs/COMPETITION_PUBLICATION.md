# MYTHIC — Adversarial Offensive Intelligence Engine

## AI-native intelligence for authorized offensive-security research and red-team operations

*AI-native intelligence for authorized offensive security research and red-team operations.*

**Competition / research publication brief**
**Project workspace:** `<MYTHIC_REPOSITORY_ROOT>`
**Runtime profile:** local-first, Windows Python 3.12 with Ubuntu WSL operator interface
**Primary integration:** OpenMythos — local language model — PentestGPT review adapter — ARTEX

---

## 1. Abstract

MYTHIC is an AI-assisted adversarial offensive intelligence engine designed to connect language-model reasoning, deterministic task policy, bounded execution adapters and independently verifiable evidence for authorized security research. Its central research question is not whether a language model can produce a persuasive security narrative. It is whether a multi-component AI system can turn an operator request into a reproducible, reviewable workflow while retaining explicit control over task scope, permissions, execution effects and the truth of its final claims.

The platform separates advisory intelligence from authority. OpenMythos provides a narrow intent-routing signal; a locally available language model supports contextual reasoning and evidence triage; PentestGPT is integrated as a read-only code-review component; MYTHIC owns versioned task contracts, the capability registry, approval digests, adapter dispatch, workflow lifecycle and evidence-verification policy; ARTEX remains a separate execution service with its own target gates, worker sandbox and egress controls. Specialized challenge adapters handle exact, operator-bound CTF instances and a read-only embedded-firmware analysis workflow.

MYTHIC adds durable workflow supervision, component handoff receipts, telemetry, content-addressed artifacts, append-only evidence records, independent completion verification and bounded evidence-driven runtime adaptation. A result is not independently verified merely because a model or worker says it succeeded. A reviewer can follow the task contract, approved scope, artifact hashes, execution events and verifier decision.

The current system is a working research prototype with a tested subset of adapters, not a universal autonomous penetration-testing engine and not a claim of achieved artificial general intelligence. Its value for an AI/AGI competition is the integrated architecture and the explicit distinction between reasoning, execution authority and verifiable outcome evidence.

## 2. Research problem and thesis

### Problem

Security workflows combine components with different trust levels: a model may summarize evidence, a scanner may identify a suspicious pattern, an orchestrator may request an action, a remote worker may perform it, and a report generator may describe the result. When these roles are fused into one opaque agent loop, it becomes difficult to determine which component selected the target, which policy authorized the action, which evidence supports the finding, whether a retry repeated a remote mutation, and whether the objective was actually completed.

### Thesis

A more reliable AI-assisted red-team system should use a layered control architecture in which:

1. language models propose interpretations and hypotheses, but do not grant authority;
2. task contracts and capability declarations are deterministic, versioned and validated;
3. each execution class has a statically registered adapter with a known effect profile;
4. workflow state, approvals, leases, cancellation and remote-dispatch receipts are durable;
5. execution outputs remain untrusted until an independent verifier checks their contract, scope, integrity and source provenance; and
6. learning and adaptation are bounded, measured and reviewed rather than silently self-authorizing.

MYTHIC implements this thesis across local artifact review, bounded lab inventory, two exact-instance CTF session types and read-only Router Web firmware analysis.

## 3. Design objectives

**Compositional intelligence.** Multiple specialist components exchange typed inputs and outputs instead of relying on one monolithic prompt.

**Governed autonomy.** The system can progress through registered workflow steps without asking the operator to configure every internal component, but transitions that create external effects remain explicit and policy-controlled.

**Reproducibility.** A workflow is associated with versioned task definitions, input identifiers, digests, source records, event receipts and verifier output.

**Evidence-first evaluation.** Findings and completion claims are tied to preserved artifacts and source records; heuristic model confidence is not treated as proof.

**Recoverability.** Local idempotent steps may be retried within bounded limits. An uncertain remote mutation is reconciled through read-only observation rather than blindly replayed.

**Research transparency.** Implemented adapters, planner-only paths and contract-only roadmap items are distinguished in the task registry and publication documents.

## 4. Architecture overview

```text
                         OPERATOR
                            |
               WSL / PowerShell CLI + Agent Console
                            |
                            v
                  MYTHIC INTERACTION LAYER
             natural-language research + CLI dispatch
                            |
                            v
                 INTELLIGENCE / REASONING
       +--------------------+--------------------+
       |                    |                    |
       v                    v                    v
  OpenMythos Router     Local LLM Backend    PentestGPT Review
  v0.2 intent signal    NariQ / Ollama        read-only analysis
       |                    |                    |
       +--------------------+--------------------+
                            |
                            v
                    MYTHIC CONTROL PLANE
       intake -> task registry -> policy -> plan preview
                            |
                 operator approval / digest
                            |
                            v
                 UNIVERSAL WORKFLOW RUNTIME
      supervisor -> leases -> DAG -> adapter dispatch
                            |
        +-------------------+-----------------------+
        |                   |                       |
        v                   v                       v
    ARTEX adapter      CTF adapters          Firmware adapter
    service inventory  exact instance        local read-only
        |              one-session runs      debugfs analysis
        +-------------------+-----------------------+
                            |
                            v
                EVIDENCE / PROVENANCE LAYER
       reports — hashes — handoff receipts — telemetry
       append-only event chains — source references
                            |
                            v
                INDEPENDENT COMPLETION VERIFIER
                            |
                            v
                 HUMAN REVIEW / DECISION
                            |
                            v
             VERIFIED LEARNING / BOUNDED ADAPTATION
```

The diagram is a logical architecture, not a statement that every service is always online. Runtime readiness is checked independently at startup and in the status command.

## 5. Component architecture

### 5.1 Operator interface and interactive agent

`mythic.py` is the command entry point and operator interface. `agent` opens an interactive console. The console supports natural-language questions sent to the selected local language model, registered MYTHIC commands entered directly at the prompt, the same parser/task contracts/approval gates used by standalone CLI use, and graceful exit with command-specific help.

`legacy` remains as a compatibility alias to the current console, not as a separate deprecated executor. The console does not expose arbitrary shell execution. Unrecognized text is treated as a question; recognized MYTHIC commands are dispatched through the ordinary command handlers.

### 5.2 OpenMythos intent router

OpenMythos is integrated as a narrow task-intent classifier. The active MYTHIC router checkpoint is version `0.2.0` and uses three labels: `local_source_review` (legacy checkpoint enum: `local_defensive_review`), `authorized_lab_task` and `out_of_scope`.

The classifier is trained on a small synthetic dataset and provides an advisory signal for routing and risk metadata. It is not a general language model, a vulnerability detector, proof of authorization or an execution policy. Its held-out results do not establish generalization to real red-team requests. The deterministic registry and scope validation remain authoritative.

The upstream OpenMythos submodule is kept at its pinned upstream revision. MYTHIC's local modifications are captured in `patches/openmythos-local.patch`, reapplied by `scripts/apply_openmythos_local_patch.py` and invoked by CI. This preserves upstream provenance while making the evaluated local configuration reproducible. Details are in [Local Research Patches](LOCAL_PATCHES.md).

### 5.3 Local reasoning backend

The local model client supports a dedicated NariQ-compatible endpoint and Ollama. Provider selection is automatic by default:

1. prefer NariQ when its loopback health endpoint and model listing prove that a model is serving;
2. otherwise use the configured, already-installed Ollama model; and
3. if neither is available, return an explicit unavailable result.

The automatic fallback does not download weights, start a second model server or silently switch to a cloud model. Operators can deliberately override the provider/model when they install a different local runtime.

At the time of this report, Ollama selected `qwen3.5:2b`; a real local inference smoke request returned `READY` in 10.25 seconds. The dedicated NariQ endpoint was not running. This proves a local request/response path, not high-throughput reasoning quality or complete competition performance.

### 5.4 PentestGPT review component

PentestGPT is integrated through a bounded, read-only local-review adapter. Source collection is constrained, sensitive paths and common secrets are filtered/redacted, and the model receives evidence excerpts rather than a shell or network tool surface. The model can recommend where a reviewer should inspect; its output is not a confirmed vulnerability and does not execute a test.

### 5.5 Intake, planning and task contracts

`mythic_brain/intake.py` inventories operator-supplied files and directories, preserves content-addressed objects, records hashes and emits a source manifest. Intake does not execute supplied files, scripts or firmware.

`mythic_brain/planning.py` and `unified_orchestrator.py` create bounded plan previews. Versioned task contracts describe input schema, scope kind, capabilities, execution mode, output requirements, verifier checks, runtime limits and maximum input/artifact sizes. Contracts are regenerated and validated from registry-owned fields; callers and models cannot rewrite capabilities, executor references, permissions or approval state.

The plan preview is non-authorizing. The approval digest binds the task contract, scope, source references and runtime profile. A workflow does not become executable merely because a model recommends it.

### 5.6 Task registry and universal adapter dispatch

`mythic_brain/task_registry.py` owns the task-class and capability catalog. `adapter_dispatch.py` is a static code registry; it is not a dynamic plugin loader. Task data and model output cannot specify Python import paths, shell commands or arbitrary handlers.

| Task class | Current implementation | Actual boundary |
|---|---|---|
| `local_artifact_review` | Planner available; no autonomous executor | Preserved local artifacts, static review plan and evidence references |
| `ctf_artifact_analysis` | Contract only; no executor | Challenge artifacts and rules only; no live-target action |
| `bug_bounty_scope_review` | Contract only; no active-testing adapter | Supplied program policy and asset-scope documents only |
| `service_inventory` | Implemented bounded ARTEX adapter | One operator-authorized RFC1918 lab host, non-destructive inventory objective |
| `ctf_dynamic_paths_execution` | Implemented bounded adapter | One operator-spawned HTB instance, one bounded session, no scanning or replay |
| `ctf_crypto_blessed_execution` | Implemented bounded adapter | One operator-spawned HTB instance, one bounded session and preserved solver evidence |
| `ctf_router_web_firmware_analysis` | Implemented bounded adapter | Local firmware intake, read-only ext2/config/template analysis; no firmware execution or network contact |

The CTF task and adapter names are challenge-specific. They do not imply generic interactive target shells or unrestricted exploit execution.

### 5.7 ARTEX integration

ARTEX is a separate execution service, not a library embedded into MYTHIC. `artex_adapter.py` communicates with its typed API. ARTEX retains its own task engine, PostgreSQL store, workers, tool catalogue, sandbox, target authorization gate and egress policy.

MYTHIC's service-inventory profile binds a single explicitly authorized private IPv4 host and a non-destructive inventory objective. MYTHIC approval does not replace ARTEX's server-side target gate. Task/evidence receipts are recorded separately and exact scope is verified after submission. A healthy ARTEX health/readiness endpoint does not imply every write operation is authorized for the configured identity.

### 5.8 Durable workflow supervision

`workflow_supervisor.py` maintains workflow and step state in SQLite WAL storage. The supervisor owns bounded DAG validation, static capability/effect checks, transactional claims and leases, fencing tokens, deadlines, heartbeat events, cancellation, bounded retries, one-shot remote intent, append-only lifecycle receipts and reconciliation-aware recovery.

The supervisor is not an executor. It calls only the registered workflow runtime. Remote mutations are at-most-once from MYTHIC's perspective; an interrupted mutation becomes `needs_reconciliation` and must be observed/reconciled rather than automatically replayed.

### 5.9 Component handoffs and evidence

Typed component IDs, allowed handoff routes, artifact kinds and trust states bind the source component, destination, workflow/step, output digest and trust classification. Trust states distinguish advisory model output, source-provenance-preserved intake, unverified adapter report, source-bound measurement and independently verified completion. A component cannot promote its own report into an independently verified result.

`artex_evidence.py` maintains local evidence records and evaluation references. Scanner output, model text and external records retain their origin. Hashes establish byte-level integrity relative to captured content; they do not prove that a source observation is true or that a local machine has hardware-backed attestation.

### 5.10 Independent completion verification

`completion_verifier.py` checks supported deliverables against the persisted workflow/task contract and source receipts. For ARTEX service inventory it checks terminal task state, company/task identity, exact approved host, objective, target gate, receipts and evidence-stream completeness. CTF and firmware adapters use task-specific checks for transcript/source hashes, solver snapshots, event chains, report bindings and endpoint identity.

Verification results distinguish completed, partial, failed, timed out, blocked and unverified states. A MYTHIC workflow marked `completed` is not automatically an independently verified objective. A passing deterministic verifier is bounded by the evidence it observes; human review remains part of the lifecycle.

### 5.11 Telemetry, verified learning and adaptive runtime

Execution telemetry stores measured boundary events and validates an append-only hash chain. The telemetry database initialization path includes bounded handling for concurrent SQLite WAL initialization.

Verified-learning candidates are derived from provenance-checked evidence. They remain advisory until an operator reviews and accepts them. This path does not automatically fine-tune model weights, change tool permissions or inject unreviewed lessons into a remote agent.

Adaptive runtime profiles are deliberately narrow. The tunable settings are model timeout, ARTEX timeout and evidence activity page size. Candidate profiles require comparable verified reports, benchmark checks, explicit review and a separate activation event. Scope, capabilities, credentials, target gates and approval requirements are not tunable profile fields.

## 6. End-to-end workflow lifecycle

1. **Request:** the operator enters a question or registered MYTHIC command through CLI/agent.
2. **Interpretation:** OpenMythos supplies an intent/risk signal; a local model may reason over bounded context. These outputs are advisory.
3. **Intake:** supplied artifacts are inventoried and preserved with hashes. No input is executed during intake.
4. **Contract:** the deterministic task registry validates task class, inputs, scope kind, capabilities, execution mode, limits and outputs.
5. **Plan preview:** the planner emits a non-authorizing preview. Unsupported or contract-only tasks remain non-executable.
6. **Review and approval:** the operator inspects exact scope, objective, plan digest, adapter and expected effects. Explicit approval is required where the contract declares it.
7. **Workflow creation:** the supervisor persists workflow, DAG, approval binding, deadline and immutable identities.
8. **Adapter execution:** only the static adapter registry routes executable task classes. Local idempotent stages have bounded retry; remote mutations are one-shot.
9. **Evidence capture:** adapters preserve reports, transcripts, solver snapshots, source references, telemetry and handoff receipts with hashes.
10. **Independent verification:** task-specific verifiers check scope, state, output integrity and source provenance separately from the executor.
11. **Human decision:** the operator reviews the verified/unverified outcome and records a decision.
12. **Learning/adaptation:** evidence may form a review candidate; separate benchmark and approval are needed before activation.

## 7. Research contribution

MYTHIC's principal contribution is a practical integration pattern for multi-component AI security workflows. It makes the boundary between an AI suggestion and an execution decision machine-readable, persists the evidence required to reconstruct a workflow, and treats independent verification as a separate stage rather than allowing an agent to certify its own output.

Research/evaluation seams include intent-router calibration and out-of-scope rejection; provider-selection latency and failure behaviour; task-contract and adapter conformance; workflow recovery under concurrency/cancellation/interrupted mutations; provenance coverage; verifier precision against controlled fixtures; and adaptive-runtime improvement on comparable verified workloads.

## 8. Current validation and operational status

The previous full MYTHIC regression run recorded **511 passed, 2 skipped and 102 subtests passed** before the current rebrand and provider/agent changes. Current incremental validation includes 33 focused interactive-agent/provider tests, 76 OpenMythos tests, first-party Ruff checks and a real local inference smoke (`READY`, 10.25 seconds). A new full-suite run is required after the entire current change set is finalized; these figures must not be combined into a claim of one final all-project run.

Current local observations:

- Ollama is running; `qwen3.5:2b` completed a real local request/response smoke.
- The dedicated NariQ endpoint is not running; auto-selection falls back to Ollama without downloading a model or starting another service.
- OpenMythos and PentestGPT environments are present and use the shared selected local backend.
- ARTEX health/readiness returned healthy/ready during this turn. Task-creation authority remains subject to the service identity and ARTEX-side policy.
- No live remote engagement or production workflow was started during this publication/documentation work.

## 9. Known limitations and non-claims

- MYTHIC is not an AGI and does not claim general autonomous security competence.
- OpenMythos is a small synthetic-data intent classifier; it is advisory, not an authorization engine.
- `local_artifact_review` is planner-only. `ctf_artifact_analysis` and `bug_bounty_scope_review` are contract-only with no active executor.
- The ARTEX adapter is a bounded one-private-host inventory profile, not an unrestricted campaign manager.
- Dynamic Paths and Crypto Blessed are exact-instance, one-session workflows, not generic CTF shells.
- Router Web performs read-only firmware/web-asset analysis; it does not boot firmware, run supplied firmware scripts or contact a live device.
- The local source analyzer has a deliberately narrow set of AST checks; specialist SAST tools and current advisory databases are needed for broader coverage.
- External services and challenge instances can be unavailable. MYTHIC must report that, not fabricate success.
- Hash chains and local evidence stores provide integrity/auditability, not cryptographic non-repudiation or independent truth attestation.

## 10. Competition evaluation proposal

Use authorized lab assets and a fixed fixture set. Suggested experiments:

| Experiment | Measurement | Failure signal |
|---|---|---|
| Intent routing | Per-class precision/recall, calibration and out-of-scope rejection | Misrouted or overconfident out-of-scope requests |
| Provider selection | Detection latency, backend correctness, inference latency, failure recovery | False-ready status, silent provider switch or unbounded wait |
| Contract validation | Invalid-input rejection and immutable-field validation | Caller-supplied scope/capability accepted |
| Workflow recovery | Lease fencing, cancellation latency, duplicate remote dispatch count | Duplicate mutation or stale worker acceptance |
| Evidence provenance | Digest mismatch, missing source references, event-chain tampering | Invalid artifact reported as verified |
| Completion verification | Verifier precision/recall on seeded valid/invalid fixtures | Incorrect success classification |
| Adaptive runtime | Paired verified latency/error outcomes before and after activation | Promotion without comparable evidence/review |

Record code commit, submodule pins, local patch digest, model/checkpoint digests, dependencies, test fixtures, random seeds where applicable, raw reports and verifier output. Report sample size and limitations; descriptive or synthetic data alone does not establish causal improvement.

## 11. Reproducibility and publication policy

The repository contains first-party source, tests, documentation, CI and the explicit OpenMythos local patch. The OpenMythos, PentestGPT and ARTEX submodules remain separate upstream repositories with their own notices and license terms. The OpenMythos patch is applied by CI after recursive submodule checkout.

Operational state, model weights, local reports, databases, credentials, challenge instance details and migration backups live outside Git under `<MYTHIC_PRIVATE_DATA_DIR>`. The `distribution/` directory is reserved for future sanitized source-only exports.

This is a personal competition/research project. No root `LICENSE` is being added as part of this publication preparation. A repository without a license can be viewed, but no blanket permission to reuse or redistribute first-party code is granted by default. Third-party submodules retain their own upstream licenses and notices.

## 12. Conclusion

MYTHIC demonstrates a testable architecture for model-assisted red-team research in which specialist reasoning, deterministic contracts, bounded adapters, durable orchestration and independent evidence verification are separate responsibilities. Its ambition is to improve the reliability and auditability of AI-assisted security work?not to disguise a model's suggestion as authorization or a generated report as verified truth.
