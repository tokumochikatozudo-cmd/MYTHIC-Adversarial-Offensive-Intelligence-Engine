# MYTHIC — Adversarial Offensive Intelligence Engine

## Complete Project Report, System Architecture and Operator Manual

| Document metadata | Value |
|---|---|
| Edition | Competition and Technical Review Edition |
| Snapshot date | 26 December 2026 |
| Project category | AI-assisted offensive-security research and adversarial intelligence |
| Project status | Active research prototype; source implementation and local regression validated |
| Primary interface | Interactive MYTHIC Agent and command-line interface |
| Published repository | [MYTHIC-Adversarial-Offensive-Intelligence-Engine](https://github.com/tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine) |

---

## Project authorship and ownership

**Project creator and owner:** `tokumochikatozudo-cmd` (GitHub).

MYTHIC's project identity, direction, architecture decisions, implementation roadmap and release ownership belong solely to the project creator. AI assistants and automated tools are not project creators, co-authors or owners. Third-party submodules remain attributed to their respective upstream authors and maintainers; MYTHIC's project-level attribution does not claim authorship of upstream work.

---

## Document purpose and status

This is the single consolidated project report and primary operator manual for MYTHIC. It is intended for technical reviewers evaluating the research architecture, engineers reproducing the environment, and operators learning the implemented system.

It brings together the project background, research motivation, objectives, architecture, component responsibilities, workflow design, implementation status, installation and operating instructions, validation evidence, development history, limitations and future research direction. Individual stage reports remain as supporting engineering records; readers do not need to assemble the project narrative from disconnected README fragments.

This document distinguishes implemented functionality from planner-only and contract-only work. A component being present in the source tree, a task class being declared in the registry, or a model producing a recommendation does not establish that an executable adapter or validated capability exists.

Project governance and provenance: [Security Policy](SECURITY.md) — [Contributing Guide](CONTRIBUTING.md) — [Third-Party Notices](THIRD_PARTY_NOTICES.md) — [Citation Metadata](CITATION.cff).

The implementation and test figures describe the local project snapshot available on 26 December 2026. They are not a claim of independent certification, production deployment, universal security coverage or achieved artificial general intelligence.

## Table of contents

1. [Abstract](#1-abstract)
2. [Executive summary](#2-executive-summary)
3. [Project background and motivation](#3-project-background-and-motivation)
4. [Research problem and thesis](#4-research-problem-and-thesis)
5. [Aim, objectives and research questions](#5-aim-objectives-and-research-questions)
6. [Scope and intended use](#6-scope-and-intended-use)
7. [Research and engineering principles](#7-research-and-engineering-principles)
8. [System architecture overview](#8-system-architecture-overview)
9. [Subsystems and component responsibilities](#9-subsystems-and-component-responsibilities)
10. [Task classes and implementation status](#10-task-classes-and-implementation-status)
11. [End-to-end workflow lifecycle](#11-end-to-end-workflow-lifecycle)
12. [Data, evidence and persistence architecture](#12-data-evidence-and-persistence-architecture)
13. [Security, trust and authorization model](#13-security-trust-and-authorization-model)
14. [Local AI runtime and model selection](#14-local-ai-runtime-and-model-selection)
15. [Installation and environment setup](#15-installation-and-environment-setup)
16. [Operator guide and command reference](#16-operator-guide-and-command-reference)
17. [Repository structure and third-party components](#17-repository-structure-and-third-party-components)
18. [Development history and milestone record](#18-development-history-and-milestone-record)
19. [Validation results and evaluation methodology](#19-validation-results-and-evaluation-methodology)
20. [Current limitations and open research gaps](#20-current-limitations-and-open-research-gaps)
21. [Future development roadmap](#21-future-development-roadmap)
22. [Reproducibility and publication information](#22-reproducibility-and-publication-information)
23. [References and project lineage](#23-references-and-project-lineage)

---

# 1. Abstract

MYTHIC — Adversarial Offensive Intelligence Engine is an AI-assisted research platform for authorized offensive-security work, adversarial analysis and red-team operations. It investigates how multiple intelligence components, deterministic policy systems, specialized execution adapters and independent evidence verifiers can operate as one coherent system without collapsing reasoning, authorization and execution into an opaque agent loop.

The platform combines a local interactive AI interface, the OpenMythos intent-routing model, local language-model inference, a read-only PentestGPT review component, bounded artifact intake, deterministic planning, versioned task contracts, a static adapter registry, durable workflow supervision, ARTEX integration, specialized CTF and firmware-analysis adapters, telemetry, provenance records and independent completion verification. Evidence-backed learning and adaptive runtime profiles extend the architecture, but their promotion and activation paths remain bounded and operator-reviewed.

The central architectural distinction is that **intelligence is advisory, policy is deterministic, execution is adapter-bound, and completion is independently verified**. A model may interpret a request or recommend a workflow; it cannot create permission, expand scope, invent an executor or certify its own output. An execution result is not independently verified merely because a worker or model reports success.

MYTHIC is an evolving research prototype, not a claim of achieved AGI or universal autonomous penetration-testing capability. Its contribution is a concrete, testable architecture for composing AI-assisted security research with explicit control boundaries, reproducible workflows and evidence-oriented evaluation.

# 2. Executive summary

MYTHIC addresses a practical systems problem: advanced language models can interpret complex requests and summarize technical evidence, but their outputs do not automatically provide reliable execution control, target authorization, workflow recovery or proof that a requested objective has been completed. An AI security platform therefore requires more than a model connected to tools. It needs a control plane that validates assignments, preserves scope, selects known adapters, supervises long-running work and independently assesses the result.

The operator interacts through the CLI or the interactive `agent` console. Local reasoning components support request interpretation and evidence review. The deterministic control plane validates the task class, input schema, scope, capabilities and approval conditions. The universal dispatcher selects only statically registered adapters. The workflow supervisor persists lifecycle state, leases, deadlines, cancellation and execution receipts. Evidence records preserve source references and hashes. Task-specific verifiers evaluate deliverables independently of the component that produced them.

The current registry contains ten task classes with deliberately distinct implementation states. Seven have bounded registered adapter bindings: three local read-only profiles (`ctf_static_artifact_review`, `ctf_router_web_firmware_analysis` and `python_project_static_review`), plus separately constrained `service_inventory`, `ctf_dynamic_paths_execution`, `ctf_crypto_blessed_execution` and `ctf_tunnelmadness_execution` workflows. The guided Stage 7 goal path currently admits only the three local read-only profiles; registration of another adapter does not automatically admit it to that path.

The Python project profile is an actual preflight → analysis → independent-verification workflow. It reads hash-verified preserved `.py` blobs, honors Python source-encoding declarations, applies four fixed AST rules, reports coverage limits and leaves findings pending human review. It can inspect eligible preserved ZIP members without extracting them into the project tree. It does not execute or import reviewed code, install dependencies, run dynamic tests, modify source files or contact a network.

Other registry entries have deliberately different implementation states. `local_artifact_review` can create a non-executing plan preview but has no autonomous executor. `ctf_artifact_analysis` and `bug_bounty_scope_review` are contract-only declarations and do not expose active executors. Adapter validation metadata continues to distinguish fixture/regression evidence from live-target or tournament validation.

The local AI path automatically prefers a live NariQ-compatible endpoint and falls back to an already-installed Ollama model. At the latest validated snapshot, the dedicated NariQ endpoint was offline; Ollama's `qwen3.5:2b` model completed a real local inference test, including a natural-language request through the WSL agent console. ARTEX health and readiness were observed as healthy and ready, although that does not establish authorization for every write operation or prove a live task workflow.

The latest complete local validation is recorded in §19. It includes the Python source-encoding correction and the regression suite for intake, AST analysis, goal resolution, approval, supervised execution, recovery and evidence-bound completion. Historical publication and hosted-CI results are identified separately and are not presented as validation of the latest local source snapshot. Test results do not prove universal security coverage or live validation of every external adapter.

# 3. Project background and motivation

## 3.1 Background

AI-assisted security research increasingly combines distinct kinds of work: understanding a request, classifying its intent, examining files and dependencies, comparing evidence, constructing a bounded plan, invoking a specialist tool, monitoring execution and validating the result. A language model can help with interpretation and synthesis, but it is not inherently a reliable policy engine, workflow database, authorization authority or independent verifier.

The difficulty increases when multiple components are involved. A router model, local language model, code-review component, orchestration engine and external worker may each use different data formats, trust assumptions and operational boundaries. Without a common contract, it is difficult to determine which component selected an action, which scope was approved, which evidence was preserved, whether a retry repeated an external mutation, or whether a result belongs to the workflow that requested it.

MYTHIC investigates an integrated architecture for these problems. It combines specialist AI components with deterministic contracts, static dispatch, persistent supervision and evidence verification. It treats the model as an intelligence component inside a larger engineered system rather than treating the model itself as the entire system.

## 3.2 Motivation

The project is motivated by five related needs:

1. **Compositional intelligence:** different models and specialist components should contribute to the tasks they are best suited to, through explicit interfaces.
2. **Controlled execution:** a model-generated recommendation must not silently become an executable instruction or authorization decision.
3. **Workflow continuity:** multi-step work must survive interruption, concurrency, cancellation and uncertain external outcomes.
4. **Evidence integrity:** findings and completion claims should be traceable to preserved inputs, task identities, artifacts and event records.
5. **Measurable improvement:** learning and runtime adaptation should come from comparable, verifiable observations and remain reviewable and reversible.

## 3.3 Project identity

The official project identity is **MYTHIC — Adversarial Offensive Intelligence Engine**. “Adversarial offensive intelligence” describes the research domain and intended analytical orientation. “Red-team operations” describes one important operational context; it is not the entirety of the product identity.

# 4. Research problem and thesis

## 4.1 Problem statement

A multi-component AI security workflow can produce plausible output while still being operationally incorrect. Examples include a model selecting an unsupported task class, a caller supplying an altered capability list, a workflow dispatching an outdated endpoint, a remote task being replayed after an uncertain timeout, or a report from one workflow being attached to another. A generated report may be internally consistent while missing source provenance or failing to demonstrate that the requested objective was achieved.

These problems are not solved by model quality alone. They require deterministic contracts, explicit authority boundaries, durable workflow state and independent evidence checks.

## 4.2 Research thesis

MYTHIC is built around the thesis that a more reliable AI-assisted offensive-security system should separate five concerns:

- **Reasoning:** models interpret requests and evidence and propose possible work.
- **Policy:** deterministic code defines accepted task classes, required inputs, capability sets and validation rules.
- **Authorization:** an operator approves the exact scope, task contract and expected effects where required.
- **Execution:** only a statically registered adapter performs the task through its declared workflow.
- **Verification:** an independent component checks the result against the persisted contract and preserved evidence.

The thesis is evaluated through implementation tests, boundary tests, workflow-recovery tests, provenance checks and live local integration observations. It is not treated as proven merely because the architecture has been implemented.

# 5. Aim, objectives and research questions

## 5.1 Overall aim

To develop and evaluate a compositional AI platform that assists authorized adversarial security research through local reasoning, deterministic task orchestration, bounded adapters and independently verifiable evidence.

## 5.2 Engineering objectives

1. Provide a local operator interface for natural-language questions and registered MYTHIC commands.
2. Integrate an intent router and local language-model providers without allowing model output to grant authority.
3. Preserve supplied artifacts and their provenance before analysis or planning.
4. Express assignments through versioned task contracts and a centrally maintained capability registry.
5. Route executable classes through a static adapter registry rather than dynamically selecting arbitrary code.
6. Supervise workflows with persistent state, leases, fencing, cancellation, deadlines and bounded retry rules.
7. Integrate external execution through typed interfaces while retaining the external service's own authorization controls.
8. Capture source-bound artifacts, event receipts and execution telemetry.
9. Independently verify supported task results and distinguish workflow completion from verified objective completion.
10. Provide evidence-backed learning candidates and bounded runtime adaptation with explicit review and rollback.

## 5.3 Research questions

- How should multiple AI components exchange context and evidence without allowing advisory output to become execution authority?
- Can deterministic task contracts and a static adapter registry prevent unsupported task execution and caller-controlled capability changes?
- How should a durable workflow supervisor handle concurrency, leases, cancellation and interrupted external mutations?
- What evidence is required to bind a result to the exact workflow, input artifacts, endpoint and execution receipt?
- How accurately can a separate verifier distinguish a completed deliverable from a merely submitted task or an unverified report?
- Can measured, comparable evidence support bounded performance adaptation without changing scope, credentials or permissions?

# 6. Scope and intended use

MYTHIC is intended for authorized research, controlled laboratory environments, competition challenge instances and analysis of operator-supplied artifacts. Its task contracts describe exact input and scope requirements. Some adapters support a narrowly bounded external action; others are local and read-only.

The project does not claim to provide unrestricted target discovery, arbitrary remote command execution, a generic shell agent, universal exploitation capability or automatic authorization. A task class may be present in the registry without an executor. A healthy external service does not imply that every operation is authorized. The operator remains responsible for valid authorization and review of the workflow's exact scope.

The firmware-analysis path is read-only: it inspects preserved firmware and embedded web artifacts without booting firmware, executing supplied scripts or contacting a live device. Local artifact intake does not execute supplied source code or extract archive members into arbitrary paths. CTF execution adapters are bound to one operator-spawned challenge instance and a bounded session.

MYTHIC is a research prototype. Passing tests do not establish the absence of all defects, and model-generated analysis is not proof that a vulnerability exists or that an external objective has been achieved.

# 7. Research and engineering principles

## 7.1 Advisory intelligence is not authority

OpenMythos, local language models and PentestGPT may classify, explain, summarize and recommend. They cannot create task classes, select arbitrary import paths, expand scope, create approval codes or mark results independently verified.

## 7.2 Deterministic contracts

Task classes and capabilities are code-owned, versioned records. Inputs are validated against declared schemas and resource limits. Executor references and capability sets are not accepted from model output or caller-supplied task payloads.

## 7.3 Static adapter dispatch

The adapter registry maps known task classes to fixed adapter implementations. It is not a dynamic plugin loader. Unknown task classes and task classes without validated bindings are not executable.

## 7.4 Durable supervision

Workflow state is persisted. Claims and leases are fenced. Local idempotent steps can use bounded retry policies. An uncertain external mutation is reconciled through observation rather than blindly replayed.

## 7.5 Provenance before interpretation

Inputs are inventoried, hashed and preserved. Analysis and reports should retain references to the source artifacts from which their claims were derived.

## 7.6 Independent verification

The component that performs an action is not the sole authority that declares it successful. Registered verifiers check supported outputs against the task contract, approved scope, artifact hashes and execution receipts.

## 7.7 Bounded adaptation

Learning candidates and adaptive profiles require preserved evidence and explicit review. Adaptation is limited to non-authority runtime parameters; it cannot change targets, permissions, credentials or capability sets.

# 8. System architecture overview

## 8.1 Logical architecture

```text
                           OPERATOR
                              |
                              v
                 MYTHIC INTERACTION LAYER
                CLI / Interactive Agent Console
                              |
              +---------------+----------------+
              |                                |
              v                                v
       Natural-language request          Registered command
              |                                |
              v                                v
       LOCAL INTELLIGENCE                CLI PARSER / HANDLERS
       +--------------+                  +--------------------+
       | OpenMythos   | intent advisory  | Task registry      |
       | Local LLM    | reasoning        | Scope and policy   |
       | PentestGPT   | read-only review | Plan and approval  |
       +--------------+                  +--------------------+
              |                                |
              +---------------+----------------+
                              |
                              v
                    MYTHIC CONTROL PLANE
             Intake -> Contracts -> Plan Preview
                              |
                    Operator Approval / Digest
                              |
                              v
                  DURABLE WORKFLOW SUPERVISOR
              DAG / Leases / Fencing / Deadlines
                    Cancellation / Recovery
                              |
                              v
                    STATIC ADAPTER REGISTRY
                 +------------+-------------+
                 |            |             |
                 v            v             v
               ARTEX        CTF          Firmware
             inventory    sessions       analysis
                 |            |             |
                 +------------+-------------+
                              |
                              v
                 EVIDENCE AND TELEMETRY LAYER
             Hashes / Source Manifests / Receipts
              Append-only Events / Handoff Records
                              |
                              v
                 INDEPENDENT COMPLETION CHECKS
                              |
                              v
                    HUMAN REVIEW / DECISION
                              |
                              v
                 VERIFIED LEARNING / ADAPTATION
```

The diagram shows logical responsibilities, not a guarantee that every external service is online at all times. Runtime status is checked separately.

## 8.2 Control flow in one sentence

An operator request is interpreted by advisory intelligence, validated against deterministic task and scope rules, previewed for human review, executed only through a registered adapter under durable supervision, preserved as evidence, and independently checked before a completion claim is promoted.

# 9. Subsystems and component responsibilities

## 9.1 Operator interface and interactive agent

**Primary module:** `mythic.py`
**Launch wrappers:** `start-mythic.sh`, `START_INTERACTIVE.bat`, `STATUS.bat`

The CLI exposes system status, the interactive agent, goal inspection/resolution, local source reconnaissance, review decisions, model/router checks, ARTEX operations, orchestration and CTF workflow groups. The `agent` command provides an interactive console. Natural-language work requests enter Stage 7A goal intake, Stage 7B deterministic capability resolution and—when the task matches one of the three explicitly supported Stage 7C local read-only profiles—the Stage 7G guided workflow. For those profiles, MYTHIC prepares the workflow internally, explains the files, steps and limits in plain language, asks for one explicit `YES`, monitors real step states, and reports independent verification. Goal, resolution, execution IDs and approval tokens are not required from the ordinary operator. Unsupported or partially supported requests receive an explicit explanation instead of a fabricated worker or silent downgrade. Ordinary questions can still be sent to the selected local model with `ask <question>`. Registered MYTHIC commands use the same parser and handlers as standalone CLI calls. `legacy` is retained as a compatibility alias for the current console.

The agent console does not execute arbitrary operating-system shell commands. Goal intake and capability resolution do not execute supplied code, contact a network, mutate source files or mark work complete. Guided execution is available only for three fixed local read-only profiles—CTF artifact triage, Router Web firmware analysis and Python project static review—and remains subject to deterministic task/adapter matching, exact task contracts, policy checks, an explicit human approval, durable workflow supervision and independent verification. Resolution receipts are deterministic and invalidated when the task/adapter registry changes. Unknown non-task text is treated as a question, not executed as a command.

## 9.2 Local language-model client

**Primary module:** `mythic_brain/ollama_client.py`

The local model client supports a NariQ-compatible loopback endpoint and an Ollama-compatible endpoint. Its default provider policy is `auto`: prefer NariQ when the configured endpoint is healthy and reports a loaded model; otherwise select a configured model already installed in Ollama. The fallback does not download model weights, start a duplicate server or silently use a cloud provider.

The local client includes loopback URL validation, proxy isolation and redirect rejection so that local prompts and source material are not silently forwarded through inherited HTTP proxy settings or cross-origin redirects. Provider discovery is briefly cached to avoid repeated local health probes during one status refresh.

## 9.3 OpenMythos intent router

**Integration:** `OpenMythos/` and `mythic_brain/openmythos_worker.py`
**Checkpoint:** private local model state, not stored in Git

**Current checkpoint metadata:** version `0.2.0`

OpenMythos provides a narrow task-intent classification signal used as an advisory routing input. The current three-class taxonomy contains `local_defensive_review` (a legacy/internal label for local source and artifact review), `authorized_lab_task` and `out_of_scope`. The historical label name is an internal classifier identifier; it is not the MYTHIC product identity.

The router is trained on a small synthetic dataset. It is not a general-purpose language model, vulnerability detector or authorization engine. Its prediction and confidence are advisory and must be interpreted alongside the deterministic task registry and scope policy.

## 9.4 PentestGPT review component

**Integration:** `PentestGPT/` and the MYTHIC local reviewer modules

PentestGPT is integrated as a bounded, read-only code/evidence review component. The MYTHIC adapter collects a constrained source view, filters or redacts sensitive material, and presents evidence excerpts for analysis. It does not expose arbitrary command execution or unrestricted tool use through the local review boundary. Its recommendations remain unverified until checked against preserved source evidence and reviewed by an operator.

## 9.5 Artifact intake and provenance

**Primary module:** `mythic_brain/intake.py`

The intake service accepts local files, directories and supported archives. It records source labels, relative paths, sizes, modification timestamps, hashes and content-addressed blob references. It inventories supported file-format signals, dependency manifests, unresolved import candidates, missing inputs and contradictory task instructions. Python import/dependency inspection decodes source with the same PEP 263-aware strict decoder used by the AST review. It produces a resumable record whose checksum and referenced blobs are re-verified when loaded.

Intake is non-executing. It does not run supplied code, scripts or firmware, contact a target, create an ARTEX task or grant execution authorization.

Documented resource bounds include up to 32 input paths, an inventory ceiling of 512 entries, a 32 MiB per-file limit, a 128 MiB aggregate preserved-content limit, up to 512 archive members globally per intake, a 64 MiB uncompressed-member-data limit per archive and a ZIP compression-ratio ceiling of 200:1. Exclusions and resource-limit effects are recorded rather than silently treated as complete inspection.

## 9.6 Adaptive planning

**Primary module:** `mythic_brain/planning.py`

The planner consumes only an integrity-verified intake record and its preserved blobs. It generates a deterministic, domain-aware, dependency-ordered plan preview. A plan preview is not an execution command list, authorization token, agent invocation or ARTEX task. Incomplete or contradictory intake records remain marked for operator review and block substantive plan stages until the gaps are addressed.

## 9.7 Task contract and capability registry

**Primary module:** `mythic_brain/task_registry.py`

The registry defines versioned task classes and capabilities. Each task class declares its scope kind, input fields, capability set, execution mode, executor reference (where implemented), objective, required outputs, verification checks, runtime and input limits, implementation status and validation status.

The separation between `implementation_status` and `validation_status` is deliberate. A task may have a schema or contract without an executable adapter. A tested local implementation may still lack live external-target validation.

## 9.8 Universal adapter dispatch

**Primary module:** `mythic_brain/adapter_dispatch.py`

The universal dispatcher is a static mapping from task-class identifiers to adapter bindings. It validates task and adapter versions, declared capabilities, execution kind and validation status. It does not load a Python module or shell command selected by a language model or untrusted task payload.

?Universal? means independently implemented adapters can share one task-contract and workflow interface. It does not mean arbitrary commands, arbitrary targets or cross-profile permission inheritance.

## 9.9 Workflow runtime and supervisor

**Primary modules:** `mythic_brain/workflow_runtime.py`, `workflow_supervisor.py`, `workflow_dispatch.py`

The runtime executes the registered workflow definition. The supervisor persists workflow and step state in a local SQLite database using WAL mode. Its responsibilities include DAG validation, dependency ordering, transactional step claims, leases, fencing tokens, deadlines, heartbeats, cancellation, bounded retries, crash recovery and append-only lifecycle receipts.

Remote mutation is treated differently from local idempotent work. MYTHIC persists a one-shot intent before dispatch. If the result of an external mutation becomes uncertain, the workflow enters a reconciliation path. It is not automatically replayed solely because a process or lease expired.

The supervisor owns lifecycle state; it does not itself implement arbitrary task execution.

## 9.10 ARTEX integration

**Adapter:** `mythic_brain/artex_adapter.py`
**Source submodule:** `integrations/ARTEX/`

ARTEX is a separate execution service. The MYTHIC adapter communicates with its typed API, while ARTEX retains its own database, task engine, workers, tool catalogue, approvals, target authorization gates, sandbox and egress controls. MYTHIC does not replace or bypass those controls.

The currently implemented MYTHIC `service_inventory` profile is bounded to one explicitly authorized private IPv4 lab host and a non-destructive inventory objective. ARTEX health/readiness does not imply that the configured service identity is authorized to create every type of task. The external identity and ARTEX-side policy remain authoritative.

## 9.11 CTF and firmware adapters

The current challenge and artifact adapters are:

- **Offline CTF static-artifact review:** bounded local file-format triage and text-encoding hypotheses against preserved inputs; not a general challenge solver and not a remote-target workflow.
- **Dynamic Paths:** one operator-spawned HTB instance, one bounded session and preserved transcript/solver evidence.
- **Crypto Blessed:** one operator-spawned HTB instance, one bounded session and preserved solver/run evidence.
- **TunnelMadness:** a separately registered challenge-specific workflow with its own contract and approval boundary; it is not admitted to the Stage 7 guided local-only path.
- **Router Web firmware:** local analysis of the exact preserved firmware intake, using read-only filesystem inspection and report verification.
- **Python project defensive review:** local analysis of preserved Python source using four fixed AST rules, PEP 263-aware strict decoding and independently reproduced report evidence. Findings require human review.

The challenge-specific adapters do not imply arbitrary network-shell or scanner authority. The Router Web and Python paths are local and read-only; neither boots or executes supplied project content nor contacts a live device. Every separate remote-capable workflow remains bound to its own exact task contract, approval and runtime gates.

## 9.12 Evidence, telemetry and handoffs

**Primary modules:** `mythic_brain/artex_evidence.py`, `execution_telemetry.py`

Evidence records bind workflow and task identifiers to artifact hashes, source references, adapter results and execution events. Typed handoff receipts identify the source component, destination component, artifact kind, trust state and digest. Telemetry measures selected execution boundaries without storing prompt contents, credentials or sensitive API bodies.

The SQLite event chain is append-only at the application boundary and uses chained SHA-256 digests to detect uncoordinated record changes. Hashes establish integrity relative to captured bytes; they do not establish the truth of an observation or provide hardware-backed attestation.

## 9.13 Independent completion verification

**Primary module:** `mythic_brain/completion_verifier.py` plus task-specific verifier functions

The verifier checks supported outcomes against the persisted task contract, approved scope, task identity, expected output set, artifact integrity, provenance and relevant execution receipts. Workflow lifecycle completion and independently verified objective completion are separate states.

The service-inventory verifier is bounded to that task class. Challenge workflows use their own verifier checks for exact-instance binding, preserved run reports, solver snapshots and event-chain integrity. A passing verifier is evidence that the registered checks passed on the captured materials; it is not a universal truth oracle.

## 9.14 Verified learning and adaptive runtime

**Primary modules:** `mythic_brain/verified_learning.py`, `adaptive_runtime.py`

Verified learning accepts provenance-checked evidence datasets and creates reviewable candidate records. The current design versions candidate records, preserves decision history, validates source snapshots and supports explicit acceptance, rejection, repair and revocation. It does not silently fine-tune model weights or inject unreviewed findings into an execution policy.

Adaptive runtime profiles are restricted to non-authority settings: model timeout, ARTEX timeout and evidence activity page size. Candidates require comparable evidence, a benchmark, an explicit review decision, a separate activation event and a rollback path. Scope, credentials, capabilities, permissions and target authorization are not adaptive fields.

## 9.15 Local source reconnaissance and vulnerability intelligence

**Implementation package:** `mythic_defense/` (historical internal package name)
**Regression package:** `tests_defensive/` (historical internal test-directory name)

The local source-reconnaissance pipeline performs bounded AST, dependency and filesystem checks and produces reports for human review. It is not a comprehensive commercial SAST engine and does not execute the reviewed source. Findings are hypotheses that require source-level confirmation and context.

The registered Python project defensive-review workflow reuses `mythic_defense.ast_scanner.decode_python_source()` for both intake-time Python import inspection and final AST analysis. It honors a declared source encoding or UTF-8 BOM and rejects decoding errors instead of silently replacing bytes. Intake and analysis therefore agree on the text represented by the preserved source blob. Encoding and parser failures are reported as incomplete coverage, not interpreted as proof that no risky pattern exists.

The public vulnerability-intelligence component can maintain a local cache of advisory data. Its usefulness depends on data freshness, matching logic and source quality; the presence of an advisory record does not prove that a particular application is vulnerable.

# 10. Task classes and implementation status

The task registry and adapter catalog are the sources of truth. This table summarizes their state in the current source snapshot.

| Task class | Implementation state | Current boundary |
|---|---|---|
| `local_artifact_review` | Planner available; no autonomous executor | Verified local intake and static review planning |
| `ctf_artifact_analysis` | Contract only; no executor | Supplied challenge artifacts and rules; no live-target interaction |
| `bug_bounty_scope_review` | Contract only; no active-testing adapter | Supplied program policy and asset-scope documents only |
| `ctf_static_artifact_review` | Implemented bounded adapter, version 2 | Offline CTF format triage and bounded text-encoding hypotheses; not a universal solver |
| `ctf_router_web_firmware_analysis` | Implemented bounded adapter, version 1 | Local, read-only firmware and embedded web-asset analysis |
| `python_project_static_review` | Implemented bounded adapter, version 1 | Preserved Python source only; four fixed AST pattern rules, human review required |
| `service_inventory` | Implemented bounded adapter, version 1 | One authorized private IPv4 lab host; non-destructive ARTEX inventory |
| `ctf_dynamic_paths_execution` | Implemented bounded adapter, version 1 | One operator-spawned instance and one bounded session |
| `ctf_crypto_blessed_execution` | Implemented bounded adapter, version 1 | One operator-spawned instance and one bounded session |
| `ctf_tunnelmadness_execution` | Implemented bounded adapter, version 1 | Registered specialist workflow; not part of the Stage 7 guided local-only allowlist |

Seven task classes currently have static adapter bindings. Three are admitted by the Stage 7 guided local read-only interface: CTF static-artifact review, Router Web firmware analysis and Python project static review. The other four bounded adapters remain separate workflow surfaces with their own scope, approvals and runtime policies. The registry's validation status is `unit_and_regression_tested_no_live_target_validation` for the challenge adapters; `service_inventory` is marked as lacking live tournament validation. A binding is not a grant of authorization or evidence of live-target effectiveness.

A task contract is not an executable feature. Operators should inspect `brain catalog` and `orchestrate adapter-catalog` before planning any workflow. A capability name or executor reference in a task contract should not be interpreted as evidence of permission to use it against an arbitrary target.

# 11. End-to-end workflow lifecycle

The normal lifecycle is divided into fourteen stages.

1. **Request intake.** An operator asks a natural-language question or enters a registered MYTHIC command.
2. **Interpretation.** OpenMythos supplies an intent signal. The selected local model may analyze bounded context and suggest a route. Both are advisory.
3. **Artifact preservation.** Supplied local files, directories and supported archives are inventoried and stored by content hash. Inputs are not executed.
4. **Task selection.** The deterministic registry confirms whether the requested task class exists and whether it has an implemented adapter.
5. **Contract validation.** Input schemas, scope kind, capabilities, execution mode, resource limits and required outputs are checked.
6. **Planning.** A deterministic or model-assisted plan preview is generated as permitted by the workflow. A preview is not authorization.
7. **Human review and approval.** The operator inspects the exact scope, objective, expected effects, plan digest and required approvals.
8. **Workflow creation.** The supervisor persists the workflow, task identity, approval binding, deadline and dependency graph.
9. **Adapter dispatch.** The static registry selects the approved adapter. Unregistered routes are rejected.
10. **Supervised execution.** The runtime enforces leases, timeouts, concurrency limits, cancellation and bounded retry rules.
11. **Evidence capture.** Output artifacts, hashes, telemetry, source references and handoff receipts are persisted.
12. **Independent verification.** A task-specific verifier checks supported deliverables against the contract and execution receipts.
13. **Human disposition.** The operator reviews the result and any unresolved uncertainty.
14. **Learning or adaptation.** Provenance-checked evidence may become a review candidate. Activation requires a separate decision and, for adaptive profiles, an appropriate benchmark.

If an external mutation has an uncertain outcome, the correct path is reconciliation through read-only observation. Blindly replaying the remote action is not the recovery strategy.

## 11.1 Workflow state is not the same as task success

A durable workflow can complete a local stage or verify an ARTEX submission/configuration receipt without proving that the external objective has completed. The project therefore distinguishes workflow lifecycle states from independently verified outcome states. Only task-specific verifier logic can produce a verification result, and that result remains bounded by the evidence sources it observes.

## 11.2 Component handoffs

Handoffs identify the source component, destination component, workflow and step identifiers, artifact type, output digest and trust state. Model-generated analysis remains advisory. Adapter output remains unverified until the registered verifier checks it. A component cannot promote its own output to independently verified evidence merely by labelling it as such.

# 12. Data, evidence and persistence architecture

## 12.1 Private-data root

`mythic_paths.py` resolves private runtime storage to a `private/` directory beside the repository by default. The `MYTHIC_DATA_DIR` environment variable can override this path explicitly. The WSL launcher follows the same sibling-directory default.

Operational records are not intended to live in the public Git repository. Depending on the subsystem, private state includes intake blobs, reports, planning previews, workflow databases, evidence ledgers, telemetry, model checkpoints, learning candidates, adaptive profiles, challenge run records and migration backups.

## 12.2 Content-addressed artifacts

Accepted intake content is preserved using SHA-256-derived blob identifiers. Duplicate content can reuse an existing blob. A saved intake record references source identity, relative paths, sizes, timestamps and hashes. When a record is reloaded, its checksum and preserved blobs are re-verified.

A checksum detects changes relative to the captured content. It does not authenticate the original source, prove that the operator was authorized to collect it or provide a cryptographic signature from an independent authority.

## 12.3 Workflow and event storage

The workflow supervisor uses SQLite WAL state for durable workflow and step records. Telemetry and evidence records preserve relevant event history, source references and digests. Application-level append-only constraints and hash chains help identify uncoordinated modifications. The telemetry initialization path includes protection against concurrent SQLite WAL/schema initialization.

## 12.4 Data that must remain outside Git

Do not publish private runtime data, model weights, local databases, credentials, challenge flags, target-specific execution records, raw evidence archives, logs or operator-specific approval material. The root `.gitignore` excludes common environments, caches, private and distribution folders, databases, logs and model-weight extensions. These rules reduce accidental inclusion but do not replace a full tracked-file and Git-history review.

## 12.5 Integrity and authenticity distinction

SHA-256 hashes establish a relationship between the bytes captured and the bytes later checked. An append-only event chain can reveal uncoordinated changes to a local record sequence. Neither mechanism alone proves who created an artifact, that the captured system observation was true, or that the operator had permission to collect it. Stronger authenticity claims would require signed provenance, independently controlled collection and/or hardware-backed attestations beyond the current local design.

# 13. Security, trust and authorization model

MYTHIC applies a layered trust model.

| Layer | Example | Trust and authority |
|---|---|---|
| Operator input | Question, target declaration, artifact | Untrusted until validated; may request work but cannot define an executor |
| Advisory intelligence | OpenMythos, local LLM, PentestGPT | Advisory and unverified; cannot grant permissions or expand scope |
| Deterministic policy | Registry, scope gate, static dispatcher | Code-owned source of accepted task classes and capability limits |
| External execution | ARTEX worker or challenge adapter | Produces unverified results until evidence is checked |
| Evidence store | Intake, receipts, telemetry, event chain | Records provenance and integrity relationships; does not independently prove truth |
| Completion verifier | Registered task verifier | Checks supported deliverables against the task contract and captured evidence |
| Human reviewer | Operator | Makes approval and disposition decisions |

The practical controls include:

- Static adapter bindings; no model-selected imports or arbitrary command execution.
- Versioned task contracts and immutable scope/capability fields.
- Explicit approval paths for execution-capable task classes.
- Exact-instance binding for challenge workflows.
- Bounded input sizes, archive handling and runtime budgets.
- One-shot remote dispatch intent and reconciliation rather than blind replay.
- Separate task completion and independently verified completion states.
- ARTEX-side target gates, sandbox and egress controls remain authoritative.
- Local credentials should be stored in the approved operating-system credential store, not pasted into command lines or committed to source.

This model does not guarantee absence of defects. It makes important assumptions, state transitions and verification boundaries explicit and testable.

# 14. Local AI runtime and model selection

## 14.1 Provider policy

The default provider is `auto`:

1. MYTHIC checks the configured NariQ-compatible loopback health endpoint and model listing.
2. If NariQ is genuinely serving a model, it is preferred.
3. If NariQ is offline or has no loaded model, MYTHIC checks whether the configured model is already installed in Ollama.
4. If neither local provider is usable, MYTHIC returns an explicit unavailable result.

The fallback does not download weights, start a second inference server or silently select a cloud model. A deliberate operator override is supported through environment variables.

## 14.2 Configuration variables

| Variable | Purpose |
|---|---|
| `MYTHIC_MODEL_PROVIDER` | `auto`, `nariq` or `ollama`; default is `auto` |
| `MYTHIC_NARIQ_URL` | NariQ-compatible local API base URL |
| `MYTHIC_OLLAMA_URL` | Local Ollama API base URL |
| `MYTHIC_OLLAMA_MODEL` | Model tag used for the Ollama fallback |
| `MYTHIC_LOCAL_MODEL` | Explicit model override where required |
| `MYTHIC_PENTESTGPT_LOCAL_MODEL` | Optional reviewer-specific model override |
| `MYTHIC_DATA_DIR` | Explicit private runtime-data directory |

Do not put passwords, bearer tokens or unrelated service credentials into these variables. The model-provider variables identify local endpoints and model names; they are not a credential store.

## 14.3 Validated local snapshot

At the latest recorded local check, the dedicated NariQ endpoint was offline. Ollama's already-installed `qwen3.5:2b` model was selected automatically and completed a real request through the interactive MYTHIC agent console, returning the expected `READY` response. The observed agent round-trip was approximately 8.45 seconds in that test. This confirms a working local request/response path, not high-throughput inference or broad model reasoning quality.

# 15. Installation and environment setup

The following instructions describe a fresh Windows/WSL checkout. Component-specific model, reviewer and ARTEX services are separate dependencies; the base Python requirements do not provision every external runtime.

## 15.1 Prerequisites

- Windows 10/11 with WSL 2 and an Ubuntu distribution for the recommended terminal experience.
- Git with submodule support.
- Python 3.12 available through the Windows Python launcher (`py -3.12`).
- A local model provider if model-assisted reasoning is required: a compatible NariQ server or an Ollama installation with the desired model already present.
- A separately deployed and authorized ARTEX service if the ARTEX adapter is to be used.
- A compatible PyTorch runtime for the OpenMythos model path. The repository's `requirements-openmythos-router.txt` is a CUDA 12.4-specific profile and should only be used on a compatible environment.

## 15.2 Clone the repository and its submodules

After the dedicated GitHub repository has been created, clone it recursively so the pinned OpenMythos, PentestGPT and ARTEX source references are initialized.

```powershell
git clone --recurse-submodules <MYTHIC-REPOSITORY-URL>
Set-Location .\MYTHIC-Adversarial-Offensive-Intelligence-Engine
git submodule update --init --recursive
```

If a checkout already exists and its submodules are not initialized:

```powershell
git submodule update --init --recursive
```

## 15.3 Create the validated Python 3.12 environment

The validated MYTHIC regression environment is a Python 3.12 virtual environment at `OpenMythos/.venv`. Create it from the repository root:

```powershell
py -3.12 -m venv .\OpenMythos\.venv
$python = '.\OpenMythos\.venv\Scripts\python.exe'
& $python -m pip install --upgrade pip
& $python -m pip install -r .\requirements-mythic-dev.txt
```

This installs MYTHIC's root runtime dependency and development tools. The OpenMythos router also requires a compatible PyTorch installation. On a compatible CUDA 12.4 host, the provided optional profile is:

```powershell
& $python -m pip install -r .\requirements-openmythos-router.txt
```

That profile pins a CUDA-specific PyTorch build. For a CPU-only or different CUDA environment, install a PyTorch build compatible with the actual host rather than assuming that the CUDA 12.4 file will work unchanged.

The optional PentestGPT reviewer dependency is declared separately in `requirements-pentestgpt-reviewer.txt`. Keep its dependency environment isolated from unrelated project environments where practical. A working submodule checkout alone does not prove its Python runtime dependencies are installed.

## 15.4 Apply the MYTHIC-specific OpenMythos patch

MYTHIC keeps its OpenMythos changes as a first-party patch instead of rewriting the upstream submodule history.

```powershell
py -3.12 .\scripts\apply_openmythos_local_patch.py
git -C .\OpenMythos diff --check
```

The patch script is idempotent. It applies the patch to the expected pinned source, reports that it is already applied when appropriate, and fails closed if the submodule matches neither state. It does not reset or discard local work. CI applies the patch after recursive submodule checkout.

## 15.5 Configure private runtime storage

The default private-data directory is a sibling `private/` folder beside the repository. For a custom location, set `MYTHIC_DATA_DIR` explicitly before starting the CLI.

```powershell
$env:MYTHIC_DATA_DIR = (Join-Path $env:LOCALAPPDATA 'MYTHIC\private')
```

In a different workspace, use the corresponding sibling private folder rather than copying this machine's absolute D: path. Do not put private state inside the Git working tree.

## 15.6 Run the first status check

From PowerShell using the project-local interpreter:

```powershell
$python = '.\OpenMythos\.venv\Scripts\python.exe'
& $python .\mythic.py status
& $python .\mythic.py --help
```

For the recommended WSL operator entry, use the included launcher as described below. It derives a sibling `private` directory by default and prefers the project-local `OpenMythos/.venv` Windows Python interpreter when present. It falls back to Windows Python 3.12 when that local environment is not available. It deliberately refuses to fall back to the incompatible WSL Python 3.14 runtime used in the current environment.

## 15.7 External services are separate installations

The MYTHIC repository does not bundle the NariQ model weights, Ollama model store, ARTEX production services or a running CTF instance. Connect or provision these components separately according to their own installation and authorization requirements. MYTHIC reports their live readiness; it does not treat source code or a local submodule as proof that the external service is deployed.

# 16. Operator guide and command reference

## 16.1 Start MYTHIC

### Windows PowerShell (`PS>` prompt)

For the canonical D: installation, use the mount-aware workspace launcher from PowerShell:

```powershell
& 'D:\MYTHIC-Workspace\Open-MYTHIC-Workspace.bat'
```

This validates and mounts D: within Ubuntu WSL before opening the project and starting the interactive agent. It uses the WSL root account for the mount operation when necessary; it does not require Windows `sudo` to be enabled.

To invoke WSL manually from PowerShell, wrap the Bash commands in `wsl.exe`:

```powershell
wsl.exe -d Ubuntu --user root --exec /bin/bash -lc "mkdir -p /mnt/d && if ! mountpoint -q /mnt/d; then mount -t drvfs D: /mnt/d; fi"
wsl.exe -d Ubuntu --cd /mnt/d/MYTHIC-Workspace/MYTHIC --exec /bin/bash -lc "bash ./start-mythic.sh status"
wsl.exe -d Ubuntu --cd /mnt/d/MYTHIC-Workspace/MYTHIC --exec /bin/bash -lc "bash ./start-mythic.sh agent"
```

Do not enter Bash conditionals (`if ! ...; then ...; fi`), `sudo`, or `/mnt/d/...` paths directly into a PowerShell prompt. PowerShell interprets those as PowerShell syntax and Windows paths, which is why the earlier pasted commands failed.

For native Windows execution without WSL, use the project-local Python 3.12 interpreter:

```powershell
Set-Location 'D:\MYTHIC-Workspace\MYTHIC'
$env:MYTHIC_DATA_DIR = 'D:\MYTHIC-Workspace\private'
$python = '.\OpenMythos\.venv\Scripts\python.exe'
& $python .\mythic.py status
& $python .\mythic.py agent
```

### Ubuntu WSL (`neuronstar@...$` prompt)

The following commands are for an actual Ubuntu WSL Bash terminal:

```bash
cd /mnt/d/MYTHIC-Workspace/MYTHIC
bash ./start-mythic.sh status
bash ./start-mythic.sh agent
```

The preferred workspace launcher handles D: mounting automatically. If an already-open WSL shell cannot see `/mnt/d`, use the PowerShell mount-aware launcher or its `wsl.exe --user root` mount command above, then return to the Ubuntu terminal.

The WSL greeting prints Bash commands; the native Windows greeting prints Windows/Python commands. The agent still runs the existing banner/status/navigation/help sequence on every new `agent` session. `START_INTERACTIVE.bat` is also available from Windows to start the same agent through the validated Windows Python 3.12 environment.

## 16.2 Interactive agent prompt

At the `MYTHIC>` prompt, common interactions include:

```text
help
status
ask Explain the workflow supervisor's lease and recovery model.
brain catalog
artex status
orchestrate adapter-catalog
ctf --help
exit
```

Natural-language work requests are recorded by the Universal Goal Interface before any specialist workflow route. The ordinary operator describes the desired outcome in everyday language and, when needed, includes the relevant local file or folder path. For the three currently guided local profiles, MYTHIC handles internal goal/resolution/workflow identifiers, presents a plain-language approval summary, and manages execution and progress after an explicit `YES`. Internal MYTHIC identifiers are not required for ordinary use. Use `ask <question>` for an explanation or general question. Registered MYTHIC commands use the normal parser, handlers and policy path. Arbitrary operating-system shell commands are not executed inside the agent console; use the normal terminal for general development commands.

### Universal Goal Interface and Capability Resolution (Stages 7A–7B)

Example prompts at the `MYTHIC>` console:

```text
Review the project in "D:\Work\Example Project" and explain the failing tests.
Analyze the challenge archive "D:\Downloads\challenge bundle.zip" and report what can be verified.
Build a small offline parser for the supplied log format.
```

MYTHIC creates a versioned goal record, fingerprints the stated objective and supplied local inputs, and links preserved artifact hashes plus a non-authorizing planning preview when files are available. Windows, WSL and POSIX local paths, known home-directory variables and quoted paths with spaces are supported. Bare filenames are checked only in the current directory and conventional Downloads/Desktop/Documents folders; no recursive disk search is performed. Missing, ambiguous, UNC/network, unresolved-variable and symlink/junction references are rejected rather than silently guessed. The current intake policy also bounds file count, byte volume, archive inspection and directory depth.

Stage 7A records the goal and evidence. Stage 7B deterministically compares the goal with task contracts, input fields, validation metadata and static adapter bindings. It reports `supported_pending_approval`, `missing_required_inputs`, `limited_support`, `ambiguous`, `planner_only`, `contract_only_unimplemented`, `blocked_input_review` or `unsupported` as applicable. A recognized challenge name is not proof that MYTHIC can solve the challenge. A generic CTF static-review adapter is not represented as a universal solver. Direct ingestion of ChatGPT attachment objects and cloud-connector file IDs is not yet wired; such inputs must first be available at an explicitly connected local path. See [Stage 7A report](STAGE_7A_UNIVERSAL_GOAL_INTERFACE_REPORT.md), [Stage 7B report](STAGE_7B_DETERMINISTIC_CAPABILITY_RESOLUTION_REPORT.md) and [canonical Stage 7 roadmap](STAGE_7_ROADMAP.md).

Saved goals and capability receipts can be inspected or re-resolved:

```powershell
py -3.12 .\mythic.py goal show <goal_id>
py -3.12 .\mythic.py goal resolve <goal_id>
py -3.12 .\mythic.py goal resolution-show <resolution_id>
```

The WSL equivalent is `bash ./start-mythic.sh goal ...`.

### Explicit local-only execution (Stage 7C)

Stage 7C currently permits three fixed, non-network, read-only workflows: generic CTF artifact triage, Router Web firmware analysis and Python project static review. The Python profile reads only preserved, hash-verified `.py` inputs and never imports or executes project code. It does not permit remote CTF challenge sessions, ARTEX operations, shell commands or arbitrary adapter selection through the goal interface.

For ordinary use, MYTHIC performs preparation internally and asks for one plain-language approval through the Stage 7G guided interface. The commands below are retained for advanced operator inspection, diagnostics and recovery; they are not the required novice workflow:

```powershell
py -3.12 .\mythic.py goal prepare <goal_id>
py -3.12 .\mythic.py goal run <execution_id> --approval-code "<workflow-approval-code>" --confirm-local-read-only
py -3.12 .\mythic.py goal execution-show <execution_id>
py -3.12 .\mythic.py goal cancel <execution_id> --reason "Operator requested cancellation"
py -3.12 .\mythic.py goal recover <execution_id> --note "Confirmed previous process stopped" --confirm-previous-process-stopped
```

`goal prepare` creates an awaiting-approval durable workflow and displays the workflow-specific approval code; it does not start analysis. `goal run` requires both that exact approval code and the explicit local-read-only confirmation. It revalidates the goal, capability receipt, current registry, workflow scope, exact fixed DAG and supervisor approval digest before dispatch. The supplied artifact is not executed, sources are not modified, and no network connection is made. Completion requires the independent verification step and the verifier-to-evidence-ledger handoff; even then, a completed local analysis does not prove that a broader challenge objective has been solved. See [Stage 7C report](STAGE_7C_LOCAL_READ_ONLY_GOAL_EXECUTION_REPORT.md).

`goal cancel` persists a cancellation request; it does not forcibly terminate a running process. If a worker is still running, the receipt explicitly says so. `goal recover` requires the operator to confirm the previous MYTHIC worker process has stopped. It revalidates the durable workflow, independently verifies any preserved orphan report, restores only receipt-backed handoffs, or authorizes a bounded read-only retry with backoff. It never starts the retry itself; a separate `goal run` is still required. See [Stage 7D report](STAGE_7D_SECURE_AUTONOMY_AND_RECOVERY_REPORT.md).

### Guided novice-first execution and progress (Stage 7G)

For a natural-language request that deterministically matches one of the three Stage 7C local-only profiles—CTF static-artifact review, Router Web firmware analysis or Python project defensive review—MYTHIC internally prepares the durable workflow and presents a concise review of the exact inputs, analysis steps, scope, limitations and safety boundaries. Typing `YES` approves that exact local read-only action; any other response declines and starts no workflow step. After approval, MYTHIC owns the preflight → analysis → independent verification sequence and displays progress as the persisted workflow changes state. The ordinary operator does not copy workflow IDs or approval codes between commands.

For unsupported, ambiguous, incomplete or only partially supported requests, MYTHIC explains the gap and does not invoke a different profile to appear helpful. The Stage 7G interface does not expand the allowlist, add target access, execute supplied code, or convert a verified local report into a claim that an external challenge is solved. Cross-platform end-to-end coverage, direct attachment ingestion, broader solver support and objective-specific verification for additional task families remain future work. See [Stage 7G report](STAGE_7G_USER_EXPERIENCE_RELIABILITY_REPORT.md) and [canonical Stage 7 roadmap](STAGE_7_ROADMAP.md).

### Automatic local CTF artifact triage

A CTF work request with local artifact references is now recorded through Stage 7A and matched by Stage 7B. The existing generic static-artifact workflow is a registered, bounded capability; it is offered only when the deterministic resolver finds the CTF static-analysis profile and the required preserved intake/plan records exist. If an exact extensionless path is absent but one unambiguous `.zip` sibling exists, the resolver can bind that archive instead. The ZIP parser inspects bounded, safe members in memory for supported file signatures and metadata; it never writes extracted members to disk or executes them.

The existing static-artifact adapter is bounded file-format triage, not a universal challenge solver. It does not perform active target interaction. Stage 7A/7B never dispatches it; Stage 7C can prepare and run its local read-only workflow only after explicit operator approval. Unsupported work is reported as an adapter gap, not disguised as a generic filesystem or network limitation. Remote-capable challenge and ARTEX adapters remain outside the Stage 7C goal-execution allowlist pending their own validation and recovery milestones.

### Offline text-encoding hypotheses (Stage 7E)

The version-2 CTF static-artifact adapter now evaluates bounded text encodings in eligible top-level text artifacts and preserved archive members. It checks Base64, Base32, hexadecimal, URL percent escapes, binary ASCII, Morse and Caesar/ROT13 transformations, including pipelines up to two steps. Every candidate is tied to the source SHA-256, byte offset/line, encoded-segment hash and decoded SHA-256. Decoded values are not persisted; common flag-like strings and secret-like assignments are redacted from previews. A candidate is an offline hypothesis, not a solved challenge or verified flag. The analysis is deterministic and independently reproduced by the existing report verifier. It does not invoke cryptographic brute force, execute supplied code, extract archives to disk or access a target. See [Stage 7E report](STAGE_7E_OFFLINE_TEXT_ENCODING_ANALYSIS_REPORT.md).

### Offline Python project defensive review (Stage 7E increment)

The new `python_project_static_review` capability uses the same preserved-intake, task-contract, adapter-dispatch, supervisor, typed-handoff and independent-completion stack. It scans only hash-verified Python source blobs, including eligible preserved ZIP members, with four fixed standard-library AST rules: dynamic `eval`/`exec`, subprocess `shell=True`, Requests `verify=False`, and pickle deserialization. It does not import or execute reviewed code, install dependencies, run dynamic tests, mutate source files or contact a network. Findings contain source-relative paths and line numbers but no source snippets or literal values; every result remains pending human review. These are direct static pattern matches, not confirmed vulnerabilities or proof of reachability, exploitability or impact. Import aliases, indirect calls, variable propagation and interprocedural data flow are not resolved; no finding is not evidence that a project is safe. File/byte/AST-node/finding ceilings and skipped/unsupported input coverage are recorded. Two known intake advisories—an absent dependency manifest or imports not declared in a manifest—remain visible but do not block this source-only profile; all other intake issues remain blocking. See [Stage 7E Python project review report](STAGE_7E_PYTHON_PROJECT_REVIEW_REPORT.md).

### Unified local completion assessment (Stage 7F)

The shared completion assessor checks the full three-step evidence chain for all three Stage 7C local read-only profiles: exact registered capabilities, all step receipts and adapter versions, verifier-to-analysis report digest binding, all three typed handoffs, current operator approval, and the supervisor's event-chain integrity. A repeated run reports `already_completed_independently_verified` only when this chain still passes; a completed workflow with missing or inconsistent evidence is `completed_unverified` and is not automatically replayed. This is not proof of objective truth or a solved remote challenge. The Stage 7F report records the earlier two-profile implementation snapshot; the Python profile is the subsequent Stage 7E increment. See [Stage 7F report](STAGE_7F_UNIFIED_COMPLETION_ASSESSMENT_REPORT.md) and [Stage 7E Python project review report](STAGE_7E_PYTHON_PROJECT_REVIEW_REPORT.md).

## 16.3 System and capability discovery

Ubuntu WSL:

```bash
bash ./start-mythic.sh status
bash ./start-mythic.sh --help
bash ./start-mythic.sh brain status
bash ./start-mythic.sh brain catalog
bash ./start-mythic.sh orchestrate adapter-catalog
```

PowerShell:

```powershell
$python = '.\OpenMythos\.venv\Scripts\python.exe'
& $python .\mythic.py status
& $python .\mythic.py --help
& $python .\mythic.py brain status
& $python .\mythic.py brain catalog
& $python .\mythic.py orchestrate adapter-catalog
```

## 16.4 Local source reconnaissance and review

WSL:

```bash
bash ./start-mythic.sh assess --help
bash ./start-mythic.sh brain intake --help
bash ./start-mythic.sh brain intake-show --help
bash ./start-mythic.sh brain plan --help
bash ./start-mythic.sh brain plan-show --help
bash ./start-mythic.sh brain review --help
```

PowerShell:

```powershell
$python = '.\OpenMythos\.venv\Scripts\python.exe'
& $python .\mythic.py assess --help
& $python .\mythic.py brain intake --help
& $python .\mythic.py brain plan --help
& $python .\mythic.py brain review --help
```

The `assess` path is a local source/dependency reconnaissance workflow. Intake preserves artifacts and generates a manifest. Planning creates a non-executing preview. The review path invokes the local reasoning/reviewer integration with its read-only contract.

## 16.5 ARTEX operations

```bash
bash ./start-mythic.sh artex status
bash ./start-mythic.sh artex overview
bash ./start-mythic.sh artex tasks --help
bash ./start-mythic.sh artex findings --help
bash ./start-mythic.sh artex evidence --help
bash ./start-mythic.sh artex watch --help
```

ARTEX is a separate service. Its credentials should be configured through the supported Windows Credential Manager flow where applicable; do not paste secrets into shell history, README files or source code. Read-only health/readiness does not prove task-creation authority.

## 16.6 Supervised workflows and verification

```bash
bash ./start-mythic.sh orchestrate --help
bash ./start-mythic.sh orchestrate adapter-catalog
bash ./start-mythic.sh orchestrate workflow-show --help
bash ./start-mythic.sh orchestrate workflow-create-universal --help
bash ./start-mythic.sh orchestrate workflow-run-universal --help
bash ./start-mythic.sh orchestrate workflow-reconcile-universal --help
bash ./start-mythic.sh orchestrate workflow-verify --help
bash ./start-mythic.sh orchestrate telemetry-show
bash ./start-mythic.sh orchestrate adaptive-profile-show
```

Use the current task-specific help output for required identifiers and approval fields. Never reuse an approval code, plan identifier or endpoint from another workflow without checking that it still matches the current contract and scope.

## 16.7 CTF and firmware workflow discovery

```bash
bash ./start-mythic.sh ctf --help
bash ./start-mythic.sh ctf workflow-create --help
bash ./start-mythic.sh ctf workflow-run --help
bash ./start-mythic.sh ctf workflow-reconcile --help
```

Challenge adapters must use the exact currently spawned instance and their own task contract. A respawn is a new instance and requires fresh binding and approval. Router Web firmware analysis is a local read-only workflow.

## 16.8 Command groups

The top-level CLI currently exposes `status`, `agent`, `legacy`, `assess`, `review`, `mythos`, `smoke`, `setup`, `brain`, `artex`, `orchestrate` and `ctf`.

The `brain` group covers status, catalog, contract preview, router training and routing, intake, plan creation and inspection, verified-learning proposal/review/acceptance/rejection/revocation, and read-only source review.

The `artex` group covers health/readiness, overview, credential-profile management, read-only task/company/finding inspection, task control, evidence synchronization/ingestion, watch mode, local evidence analysis, feedback proposal/review and scoped lesson lifecycle operations.

The `orchestrate` group covers plan preview, adapter catalog, durable workflow creation, approval/dispatch, universal workflow run, observation, cancellation, recovery, reconciliation, independent verification, telemetry and adaptive-profile benchmark/review/activation/rollback.

The `ctf` group covers the registered Dynamic Paths, Crypto Blessed and TunnelMadness workflows and their verification/reconciliation commands, together with the local static-artifact analysis path. The complete parser-generated command list is always available through `--help` and takes precedence over this high-level grouping.

# 17. Repository structure and third-party components

## 17.1 First-party project structure

```text
MYTHIC/
|-- .github/workflows/             # CI and regression workflow
|-- docs/                          # competition, operator, release and patch records
|-- integrations/ARTEX/            # pinned ARTEX source submodule
|-- mythic_brain/                  # AI control plane, task contracts and workflow engine
|-- mythic_defense/                # local source-reconnaissance implementation (legacy path)
|-- OpenMythos/                    # pinned OpenMythos submodule + applied local patch
|-- PentestGPT/                    # pinned PentestGPT reviewer submodule
|-- patches/                       # MYTHIC-owned upstream patch files
|-- scripts/                       # patch application and task-specific harnesses
|-- skills/                        # analysis skill assets
|-- tests_defensive/               # MYTHIC regression suite (legacy path)
|-- mythic.py                      # main CLI and interactive agent
|-- mythic_paths.py                # canonical private-data resolver
|-- start-mythic.sh                # WSL / Windows Python launcher
|-- requirements-mythic.txt        # root runtime requirements
`-- requirements-mythic-dev.txt    # root development/test requirements
```

The `mythic_defense/` and `tests_defensive/` directory names are retained for import and test compatibility. They are historical internal identifiers, not the current MYTHIC product positioning.

## 17.2 Pinned submodules

| Component | Upstream repository | Pinned commit | Role in MYTHIC |
|---|---|---|---|
| OpenMythos | `kyegomez/OpenMythos` | `155430a88d2a98322fc4c79b2a067792c3c9579a` | Intent routing and variable-depth reasoning research |
| PentestGPT | `GreyDGL/PentestGPT` | `e8b1bb77d1ac00329675cec3b060aba971ec1ac8` | Read-only source/evidence review component |
| ARTEX | `BaaRai/ARTEX` | `1418228fc374b9df6bcb2fa1dded695571bf7ceb` (`v0.7.2`) | Separate execution-service source reference |

OpenMythos and ARTEX have license files in their checked-out source: OpenMythos includes an MIT license and ARTEX includes an AGPL-3.0 license. A `LICENSE` file was not present at the root of the checked-out PentestGPT submodule in this local snapshot; verify its upstream terms before making redistribution claims. Third-party terms are not replaced by MYTHIC's project policy.

## 17.3 MYTHIC-specific OpenMythos patch

The following first-party local changes are kept in `patches/openmythos-local.patch`:

- `OpenMythos/example.py`: reproducible UTF-8 terminal output and a spectral-radius diagnostic based on matrix eigenvalues.
- `OpenMythos/open_mythos/main.py`: stable bounds for the recurrent LTI decay parameter.
- `OpenMythos/tests/test_main.py`: corrected RoPE test shape/index expectations and finite-positive-decay assertions.

The patch is applied by `scripts/apply_openmythos_local_patch.py` and by CI after recursive submodule checkout. This preserves the upstream commit and makes the evaluated local configuration reproducible without rewriting upstream history.

# 18. Development history and milestone record

The following timeline summarizes the implementation reports preserved in the repository. Individual stage reports retain detailed change lists, tests and limitations. The timeline reports the architectural contribution of each milestone without combining historical test totals into a misleading cumulative score.

| Milestone | Development contribution |
|---|---|
| Infrastructure stabilization | Repaired the Python 3.12 development/test environment, restored the OpenMythos regression path and exercised the PentestGPT read-only review integration. |
| Stage 4C — Adaptive Intake | Added bounded multi-input intake, safe archive-member handling, content-addressed preservation, dependency/completeness signals and resumable integrity checks. |
| Stage 4D — Adaptive Planning | Added deterministic, domain-aware, dependency-ordered, non-executing plan previews derived from verified intake. |
| Stage 4E — Controlled Experiments | Added repeatable synthetic experiments for domain mapping, multi-domain plans, missing evidence, contradictions, determinism and non-execution invariants. |
| Stage 4F — Independent Verification | Added independent semantic validation of persisted intake and plan records, catching rehashed semantic mutations and malformed fields. |
| Stage 4G — Verified Learning | Added provenance-aware evidence datasets, descriptive candidate evaluation, human decisions, versioned records and rollback/revocation controls. |
| Stage 4H — Independent Learning Audit | Corrected atomic decision persistence, concurrency handling, malformed-input validation and ARTEX receipt validation; introduced compatible candidate schema evolution. |
| Stage 4I — Evidence Provenance | Bound learning observations to source artifacts, structured workload context, source locators and preserved source snapshots. |
| Stage 4J — Orchestration Readiness Audit | Audited execution generality, task registration, workflow supervision, completion verification, empirical evidence and local model performance; recorded remaining gaps. |
| Stage 5A — Task Contracts and Capability Registry | Introduced versioned task classes, a code-owned capability registry and explicit implementation/validation states. |
| Stage 5B — Durable Workflow Supervision | Added persistent workflow/step state, approval binding, lease/retry/cancellation semantics and a bounded ARTEX dispatch bridge. |
| Stage 5C — Independent Completion Verification | Separated successful submission/configuration receipts from independent post-execution deliverable verification. |
| Stage 5D — Controlled Adaptive Runtime | Added reviewed, reversible profiles for a restricted set of non-authority runtime parameters. |
| Stage 6A — General Execution Runtime | Added a dependency-aware scheduler and supervised runtime for the registered `service_inventory` profile; live production deployment remained separate. |
| Stage 6B — Trusted Boundary Telemetry | Instrumented model, adapter, ARTEX, workflow and verifier boundaries with append-only measurements that avoid storing sensitive payloads. |
| Stage 6C — Unified CTF Workflow | Integrated Dynamic Paths into the common task-contract and durable supervisor lifecycle with exact-instance binding and one-shot execution. |
| Stage 6D — Universal Registered Adapter Dispatch | Unified registered adapter routing, migrated Crypto Blessed into the common lifecycle and formalized component handoffs. |
| Stage 6E — Universal Interoperability | Strengthened dynamic CTF instance binding, typed artifact handoffs, workflow-scoped telemetry and model-outage behavior. |
| Stage 6F — Result Binding and Validation Truth | Bound preserved Dynamic Paths reports to the exact outer workflow, run, endpoint and execution receipt; corrected overstated live-validation metadata. |
| Stage 6I - Agent Routing and Workspace Recovery | Repaired generic local artifact intake, bounded archive-member metadata triage, model advisory context and the canonical D:/WSL workspace launch path. |
| Stage 6J - Adaptive Evidence Pipeline and Operator Entry Repair ([implementation report](STAGE_6J_ADAPTIVE_RUNTIME_AND_OPERATOR_ENTRYPOINT_REPAIR_REPORT.md)) | Corrected telemetry provider/timestamp/scope/private-root consistency, migrated adaptive fixtures to real attested workflows and append-only telemetry, and clarified PowerShell-versus-WSL startup while preserving the existing session UI. |
| 22 December 2026 — Operator and publication integration | Adopted the Adversarial Offensive Intelligence Engine identity; implemented the interactive agent; added automatic NariQ/Ollama selection, WSL shell-aware commands, a reproducible OpenMythos patch workflow and consolidated competition documentation. |
| 26 December 2026 — Stage 7A Universal Goal Interface ([implementation report](STAGE_7A_UNIVERSAL_GOAL_INTERFACE_REPORT.md)) | Added natural-language goal contracts, bounded Windows/WSL/POSIX local-path resolution, content-fingerprinted input snapshots, hash-bound intake/plan links, beginner-oriented goal routing and explicit non-authorizing lifecycle states. No adapter is selected or executed in this stage. |
| 26 December 2026 — Stage 7B Deterministic Capability Resolution ([implementation report](STAGE_7B_DETERMINISTIC_CAPABILITY_RESOLUTION_REPORT.md)) | Added registry-backed capability matching, explicit supported/limited/ambiguous/planner-only/contract-only/unsupported outcomes, required-input assessment, validated non-authorizing task-contract previews and registry-bound resolution receipts. No adapter is invoked in this stage. |
| 26 December 2026 — Stage 7C Local Read-Only Goal Execution ([implementation report](STAGE_7C_LOCAL_READ_ONLY_GOAL_EXECUTION_REPORT.md)) | Added a durable execution binding, write-ahead preparation intent, separate approval-code/local-read-only confirmation, strict allowlist for CTF static-artifact triage and Router Web firmware analysis, workflow/scope/registry revalidation and independent verification receipts. Remote CTF and ARTEX profiles remain excluded. |
| 26 December 2026 — Stage 7D Secure Autonomy and Recovery ([implementation report](STAGE_7D_SECURE_AUTONOMY_AND_RECOVERY_REPORT.md)) | Added goal-bound cancellation requests, previous-worker-stop attestation, evidence-backed interrupted-step reconciliation, orphan-report re-verification, receipt-backed handoff restoration, supervisor retry backoff and current-approval validation. Recovery never starts an adapter automatically. |
| 26 December 2026 — Stage 7E Offline Text-Encoding Analysis ([implementation report](STAGE_7E_OFFLINE_TEXT_ENCODING_ANALYSIS_REPORT.md)) | Advanced the generic CTF static-artifact adapter to version 2 with bounded Base64/Base32/hex/URL/binary/Morse/Caesar hypotheses, two-step pipelines, source-offset and digest binding, redacted previews and independent report reproduction. No supplied code or remote target is executed. |
| 26 December 2026 — Stage 7E Offline Python Project Defensive Review ([implementation report](STAGE_7E_PYTHON_PROJECT_REVIEW_REPORT.md)) | Added an offline, bounded Python AST review from preserved source blobs, with four fixed defensive pattern rules, path/line/hash evidence, explicit coverage limits, no code execution or network access, independent report reproduction, crash recovery and human-review-only findings. |
| 26 December 2026 — Stage 7F Unified Completion Assessment ([implementation report](STAGE_7F_UNIFIED_COMPLETION_ASSESSMENT_REPORT.md)) | Added a shared fail-closed assessment across the two original local goal profiles, requiring all receipts, exact verifier/report digest binding, all typed handoffs, current approval and an intact event chain. The later Python profile also binds into this assessor. |
| 26 December 2026 — Stage 7G User Experience and Reliability ([implementation report](STAGE_7G_USER_EXPERIENCE_RELIABILITY_REPORT.md)) | Added a novice-first guided orchestration path for the two original local read-only profiles: internal workflow preparation and identifier handling, plain-language action review and explicit `YES` approval, real step-state progress, user-readable unsupported-capability explanations, and a fixed Stage 7A–7G roadmap. The subsequent Stage 7E Python-review increment added a third guided local profile without widening the underlying local-only authority. |
| 26 December 2026 — Stage 7E Python Source-Encoding Integrity ([implementation report](STAGE_7E_PYTHON_SOURCE_ENCODING_INTEGRITY_REPORT.md)) | Corrected the PEP 263 decoding mismatch at intake and AST-analysis boundaries by sharing a strict source decoder that honors declared encodings and UTF-8 BOMs. Invalid encodings reduce reported coverage instead of being replacement-decoded. Added Latin-1, BOM, invalid-byte, dependency-inspection and full guided-workflow regression fixtures. |
| 26 December 2026 — Publication CI follow-up ([CI follow-up report](PUBLICATION_CI_FOLLOWUP_2026-12-26.md)) | Recorded the initial hosted Gitleaks success and four Ruff diagnostics, corrected import ordering and equivalent workflow-supervisor conditions, then reproduced the exact CI Ruff 0.17.8 command and full defensive suite locally before the follow-up push. |

The report sequence preserved in the current source tree begins with the infrastructure milestone and Stage 4C. Earlier project work remains part of the broader development lineage, but this publication does not reconstruct missing stage reports or claim undocumented validation. Historical stage reports sometimes use "defensive" in their titles or describe earlier release profiles; those words document the historical state at that time, not the current product identity.

# 19. Validation results and evaluation methodology

## 19.1 Latest local regression snapshot

| Check | Latest recorded result |
|---|---:|
| Full MYTHIC defensive regression suite, local 26 December 2026, Stage 7E source-encoding integrity follow-on | **678 passed, 5 skipped, 102 subtests passed** |
| Full MYTHIC defensive regression suite, clean dedicated publication clone after CI lint corrections | **678 passed, 5 skipped, 102 subtests passed** |
| Focused intake/AST/Python-review/goal/resolver/completion/supervisor integration | **143 passed, 3 skipped** |
| Full-suite duration, active workspace / clean publication clone after lint corrections | **215.09 / 213.10 seconds** |
| Stage 7E source-encoding touched-module compilation | Passed |
| Stage 7E source-encoding `git diff --check` | Passed |
| Stage 7E source-encoding internal documentation-link check | Passed |
| Stage 7E/CI Ruff 0.17.8 check (same 16-file list as hosted workflow) | Passed after correcting four CI diagnostics |
| First hosted push workflow, full-history Gitleaks | **Passed** |
| First hosted push workflow, lint step | Failed on four diagnostics; corrected in the follow-up commit |
| First hosted push workflow, pytest step | Skipped because lint failed; the full suite was rerun locally after correction and the next hosted run is attached to the follow-up commit |
| Full MYTHIC defensive regression suite, local 26 December 2026, Stage 7E Python-review final snapshot | **673 passed, 5 skipped, 102 subtests passed** |
| Dedicated Python project review profile and guided console module | **8 passed** |
| Expanded Python review/scanner/goal-execution/resolver/completion focused set | **71 passed, 2 skipped** |
| Stage 7E Python-review touched-module compilation | Passed |
| Stage 7E Python-review `git diff --check`, whitespace and internal-documentation link checks | Passed |
| Stage 7E Python-review Ruff check | Not run; Ruff is not installed in the active project virtual environment |
| Full MYTHIC defensive regression suite, local 26 December 2026, Stage 7G final snapshot | **654 passed, 4 skipped, 102 subtests passed** |
| Dedicated Stage 7G guided workflow module (both permitted profiles, approval, retry and console) | **7 passed** |
| Stage 7G touched-module Python compilation | Passed |
| Stage 7G `git diff --check` and trailing-whitespace scan | Passed |
| Stage 7G WSL agent startup/help/clean-exit smoke test | Passed; full guided goal execution under WSL not yet tested |
| Stage 7G Ruff check | Not run; Ruff is not installed in the active project virtual environment |
| Full MYTHIC defensive regression suite, local 26 December 2026, Stage 7F final snapshot | **647 passed, 4 skipped, 102 subtests passed** |
| Combined Stage 7E/7F focused completion, encoding and goal-execution integration | **131 passed, 1 skipped** |
| Dedicated Router Web firmware/workflow regression | **8 passed** |
| Stage 7F touched-module Python compilation | Passed |
| Stage 7F `git diff --check` | Passed |
| Stage 7F Ruff check | Not run; Ruff is not installed in the active project virtual environment |
| Full MYTHIC defensive regression suite, local 26 December 2026, Stage 7D snapshot | **604 passed, 3 skipped, 102 subtests passed** |
| Stage 7D cancellation/recovery/goal-execution/supervisor/handoff/CLI integration | **91 passed** |
| Stage 7D touched-module Python compilation | Passed |
| Stage 7D Ruff check | Not run; Ruff is not installed in the active project virtual environment |
| Full MYTHIC defensive regression suite, local 26 December 2026, Stage 7C snapshot | **598 passed, 3 skipped, 102 subtests passed** |
| Stage 7C local goal execution module, including both read-only profiles | **10 passed** |
| Stage 7C touched-module Python compilation | Passed |
| Stage 7C Ruff check | Not run; Ruff is not installed in the active project virtual environment |
| Full MYTHIC defensive regression suite, local 26 December 2026, Stage 7B snapshot | **588 passed, 3 skipped, 102 subtests passed** |
| Stage 7B focused goal/resolver/intake/planning/console/adapter/workflow integration | **182 passed, 2 skipped** |
| Stage 7B touched-module Python compilation | Passed |
| Stage 7B Ruff check | Not run; Ruff is not installed in the active project virtual environment |
| Stage 7A full-suite snapshot, earlier 26 December 2026 | **574 passed, 3 skipped, 102 subtests passed** |
| Stage 7A focused goal/intake/planning/console/adapter integration | **168 passed, 2 skipped** |
| Full MYTHIC defensive regression suite, local 25 December 2026 | **557 passed, 2 skipped** |
| Subtests | **102 passed** |
| Pytest outcomes | **559 tests: 557 passed, 2 skipped** |
| Adaptive-runtime + workflow-dispatch regression, local 25 December 2026 | **54 passed, 0 failed** |
| Touched-module Python compilation | Passed |
| Touched-module Ruff checks (`E4,E7,E9,F`) | Passed |
| `git diff --check` | Passed; Git emitted existing line-ending conversion warnings only |
| PowerShell-to-WSL startup/status/agent smoke test | Passed; D: mount and existing banner/navigation verified |
| Focused agent/provider suite, earlier 23 December snapshot | 35 passed |
| Crypto Blessed workflow module | 11 passed, earlier 23 December snapshot |
| Focused ARTEX adapter integration suite | 50 passed, earlier 23 December snapshot, 61 subtests passed |
| Patched OpenMythos suite | 76 passed, earlier 23 December snapshot |
| Targeted first-party Ruff checks | Passed |
| Python compilation | Passed |
| `git diff --check` | Passed |
| Full-history Gitleaks scan | Passed; zero findings in the publication commit |
| Recursive submodule initialization | Passed; all three pinned commits verified |
| GitHub publication attribution | Both published commits use `tokumochikatozudo-cmd` as author and committer |
| GitHub Actions on Ubuntu/Python 3.12 | **520 passed, 102 subtests passed, zero failures** |
| Hosted full-history Gitleaks | Passed; zero findings |
| WSL agent startup and graceful exit | Passed |
| Natural-language request through WSL agent | Passed; local Ollama/Qwen returned `READY` |
| Registered command entered through WSL agent | Passed; command reached the normal MYTHIC CLI handler |

The latest local defensive regression on 26 December 2026 recorded **678 passed, 5 skipped and 102 subtests passed** in **215.09 seconds**. The synchronized clean dedicated-publication clone independently recorded the same outcomes in **213.10 seconds** after recursive submodule checkout and application of the pinned MYTHIC OpenMythos patch, including the CI lint corrections. The focused intake, AST-scanner, Python-review, goal-guidance, goal-execution, resolver, completion-assessment and supervisor integration set recorded **143 passed, 3 skipped** in 33.07 seconds after the final whitespace normalization. The new source-encoding fixtures cover PEP 263 Latin-1, UTF-8 BOM, strict failure for malformed declared UTF-8, intake dependency inspection and an approval-gated guided Python review with independent report reproduction. The first hosted workflow on the published snapshot passed full-history Gitleaks but stopped before pytest because Ruff reported four issues in three existing first-party files; those issues were corrected without changing the underlying receipt or reconciliation conditions. The exact CI Ruff 0.17.8 command now passes locally, and the complete suite passes again. The follow-up commit triggers a fresh hosted regression and secret scan; its final result is recorded on the GitHub Actions run. Prior full-suite snapshots (673/5/102 for the Python-review increment, 654/4/102 for the original Stage 7G increment, and earlier 7F/7D/7C/7B/7A runs) remain historical, not the latest totals. Full guided execution under WSL or native Linux was not part of this follow-on. The third-party heuristic scan described in [Third-Party Notices](THIRD_PARTY_NOTICES.md) remains scoped to the previously reviewed upstream examples and tests.

The targeted first-party Ruff checks cover the modules changed or relied upon in the recent integration work. This should not be read as a claim that every legacy Python file or every upstream submodule file is globally Ruff-clean. The broader Ruff invocation against the three modified OpenMythos upstream files reports existing style findings; the upstream code was not mass-reformatted as part of the local patch.

## 19.2 What these results demonstrate

The regression suite exercises task-contract validation, adapter binding, workflow state transitions, concurrency and lease rules, cancellation/recovery, evidence provenance, handoff integrity, telemetry chains, report binding, completion verification and local model-client behavior. Focused agent tests verify interactive entry, compatibility alias behavior, command routing, shell-prefix handling and provider selection. The OpenMythos suite validates the pinned upstream model code with the MYTHIC local patch applied.

## 19.3 What these results do not demonstrate

Unit and regression tests do not prove live-target correctness, real-world vulnerability discovery, tournament performance, high-throughput inference, full ARTEX task-creation authority or absence of all defects. The Dynamic Paths and Crypto Blessed adapters have no fresh live-target validation in the current task registry. The service-inventory profile is marked as lacking live tournament validation. A live ARTEX health/readiness response is not a completed task. A local model returning a short `READY` response proves connectivity, not reasoning quality on complex tasks.

## 19.4 Proposed research evaluation

A competition evaluation should use fixed, authorized fixtures and record the source commit, submodule pins, local patch digest, model/checkpoint identity, dependency versions, test fixture hashes and raw verifier results.

| Experiment | Measurement | Failure condition |
|---|---|---|
| Intent routing | Per-class precision/recall, calibration and out-of-scope rejection | A request is misrouted or an out-of-scope request is confidently treated as authorized |
| Model-provider selection | Detection latency, correct backend selection and inference latency | False-ready status, silent cloud fallback or unbounded wait |
| Contract integrity | Invalid-input rejection and immutable-field validation | Caller/model changes scope, capabilities or executor reference |
| Workflow recovery | Lease fencing, cancellation latency and duplicate remote-dispatch count | Duplicate mutation or stale worker accepted after lease loss |
| Evidence provenance | Digest mismatch detection, source-reference coverage and event-chain validation | Altered or unbound evidence is reported as verified |
| Completion verification | Precision/recall on seeded valid and invalid result fixtures | A partial, mismatched or incomplete result is classified as verified success |
| Adaptive runtime | Paired latency/error outcomes on comparable verified workloads | Candidate promotion without comparable evidence or review |

Synthetic fixtures are useful for repeatability, but they do not establish generalization to real operational environments. Report sample sizes and limitations and avoid causal claims unsupported by the experimental design.

# 20. Current limitations and open research gaps

1. **Research-prototype maturity.** MYTHIC is not an AGI and does not claim universal autonomous security competence.
2. **Narrow intent router.** OpenMythos is a small synthetic-data classifier. Its output is advisory and not an authorization decision.
3. **Planner-only and contract-only classes.** Local CTF archive intake now has a bounded static-artifact triage adapter for supported file signatures and metadata; it is not a general binary exploit engine or universal challenge solver. Bug-bounty scope review and other contract-only classes still lack a separately validated execution adapter.
4. **Bounded ARTEX task profile.** The current MYTHIC service-inventory path is a single-private-host, non-destructive profile, not a general campaign runner.
5. **Challenge validation.** Dynamic Paths, Crypto Blessed and TunnelMadness have unit/regression coverage but no fresh live-target validation in the current registry. Their task contracts bind a specific challenge workflow and do not authorize arbitrary scanning or target substitution.
6. **Firmware boundary.** Router Web analysis is local and read-only; it does not boot firmware or interact with a live router.
7. **Local-model performance.** The dedicated NariQ endpoint was offline during the latest snapshot. The available Ollama fallback works, but a short successful response does not establish high-quality reasoning or acceptable performance for every assignment.
8. **ARTEX authorization.** ARTEX health/readiness was observed healthy/ready, but the separate service identity and server-side gates determine whether a particular write operation is permitted. No production ARTEX/PostgreSQL migration or rebuild was part of the README/publication work.
9. **Learning evidence.** The learning architecture is implemented, but a meaningful empirical improvement claim requires a sufficiently large, matched and provenance-verified evidence cohort. The existence of learning code is not evidence that MYTHIC has autonomously improved its security performance.
10. **Static-analysis coverage.** The in-house source-reconnaissance checks are deliberately narrower than a comprehensive SAST suite. External findings require contextual verification.
11. **Evidence authenticity.** Hashes and local event chains provide integrity relationships, not digital signatures, hardware attestation or proof that the original observation is true.
12. **Third-party dependencies.** External model servers, submodule APIs, Python packages and ARTEX service versions can change; the tested state is tied to the recorded commits and environment.
13. **Universal task orchestration is incomplete.** Stages 7A/7B record goals and resolve them against deterministic registrations. Stages 7C/7D execute and safely recover three local read-only analysis profiles: CTF artifact review, Router Web firmware analysis and Python project static review. Broader specialist solvers, separately validated authorized lab workflows, remote workflow orchestration and universal completion verification remain future work.
14. **Local artifact references only.** Stage 7A resolves explicit local paths and exact filenames in a small set of known folders. Direct ChatGPT attachment-object and cloud-connector file-ID translation is not yet integrated. No recursive whole-disk discovery is performed.
15. **Sandbox and permission unification.** Approval, scope and execution-effect gates exist, but MYTHIC does not yet demonstrate one centrally enforced sandbox and permission-escalation system across every adapter and execution surface. Adapter-specific controls remain relevant; a registry binding does not establish containment.
16. **Cross-platform guided execution evidence.** The current full regression and guided profile fixtures were run on Windows/Python 3.12. The WSL startup/help/clean-exit smoke test is not equivalent to a full guided task run under WSL, and native Linux parity is not claimed.

# 21. Future development roadmap

The following items are research directions, not statements that the capabilities already exist.

## 21.1 Broader registered task coverage

Implement and test new task classes only when each has a complete input contract, scope model, adapter, resource limits, evidence outputs, verifier and negative/fault tests. Priority candidates include stronger local artifact review and non-executing CTF artifact analysis. Active testing workflows require a separately defined authorization and validation model.

## 21.2 Universal goal orchestration roadmap

The Stage 7 sequence is intentionally incremental and its fixed titles/subtitles are recorded in [STAGE_7_ROADMAP.md](STAGE_7_ROADMAP.md). Stages 7A and 7B establish the natural-language goal interface, input provenance and deterministic resolution against registered contracts/adapters. Stage 7C provides approval-gated execution for three local read-only profiles. Stage 7D adds cancellation and evidence-backed recovery for those profiles. Stage 7E contains two bounded static-analysis capabilities: offline CTF text-encoding hypotheses and Python project AST review from preserved source blobs. Stage 7F applies the evidence-bound completion assessment to all three local goal profiles. Stage 7G provides a guided novice-facing path, simple approval and persisted step progress for those same profiles. It does not yet provide direct cloud-attachment ingestion, broad cross-platform full-execution evidence, universal objective verifiers or recovery UX for every adapter. Live/remote workflow support remains separately gated by adapter-specific authorization and validation evidence. None of the remaining future capabilities should be presented as implemented until their end-to-end tests pass.

## 21.3 ARTEX lifecycle validation

Validate the bounded service-inventory profile with an explicitly authorized ARTEX service identity and a controlled lab environment. Exercise successful submission, observation, terminal-state handling, independent verification and crash reconciliation. Keep production rebuilds, migrations and deployment operations as separate, reviewed changes.

## 21.4 Model quality and runtime

Benchmark NariQ and the already-installed Ollama fallback on representative, non-sensitive reasoning tasks. Measure latency, output quality, truncation, uncertainty and provider-failure behavior. Evaluate the OpenMythos router on a larger, carefully separated dataset with class-level metrics and explicit out-of-scope tests.

## 21.5 Evidence and verifier quality

Expand task-specific verifier fixtures, including deliberately mismatched workflow IDs, endpoints, source digests, missing artifacts and incomplete event streams. Test recovery across process termination and concurrent workers.

## 21.6 Empirical learning and adaptation

Collect a sufficiently sized matched evidence cohort before making claims that a learned lesson or adaptive profile improves outcomes. Maintain baseline comparisons, hold-out cases, reviewer decisions and rollback evidence. Keep scope and authority outside the adaptive parameter set.

## 21.7 Publication and reproducibility

Create a clean recursive clone of the dedicated repository, apply the OpenMythos local patch through CI, install dependencies from the documented manifests and reproduce the full local test run. Add release automation only after the repository contents and third-party component terms have been reviewed.

# 22. Reproducibility and publication information

## 22.1 Reproducibility record

A meaningful MYTHIC experiment should preserve:

- MYTHIC source commit and working-tree status.
- OpenMythos, PentestGPT and ARTEX submodule commit pins.
- SHA-256 digest of `patches/openmythos-local.patch`.
- Python version and dependency manifests.
- Model provider, model identifier and relevant runtime settings.
- OpenMythos checkpoint version and digest.
- Intake and fixture hashes, excluding restricted or private challenge material from public artifacts.
- Workflow and verifier outputs, together with skipped tests and environment limitations.

Do not publish private datasets, credentials, tokens, challenge flags, operator approval codes or target-specific execution records.

## 22.2 Project repository and historical continuity

The earlier public project repository is retained as a historical development record:

[https://github.com/tokumochikatozudo-cmd/Mythic](https://github.com/tokumochikatozudo-cmd/Mythic)

The authoritative publication repository is [MYTHIC-Adversarial-Offensive-Intelligence-Engine](https://github.com/tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine). The earlier repository is not being deleted or silently repurposed. Its continued availability provides a visible link to the project's earlier development history; this README is the authoritative project report for the dedicated repository.

## 22.3 License and third-party notices

No root `LICENSE` file is present in the current MYTHIC working tree. Publication without a first-party license does not grant blanket permission to reuse, modify or redistribute first-party MYTHIC code. The repository owner should decide and add an appropriate first-party license before inviting external reuse. Third-party submodules retain their own upstream license terms and notices; MYTHIC does not relicense them.

OpenMythos includes an MIT license in its pinned source tree. ARTEX includes an AGPL-3.0 license in its pinned source tree. The checked-out PentestGPT submodule did not contain a root `LICENSE` file in this local snapshot; verify its upstream terms before making redistribution claims. Submodule source is referenced by pinned Git commits rather than flattened into MYTHIC's first-party source. See [Third-Party Notices](THIRD_PARTY_NOTICES.md) for the exact pins and license observations.

## 22.4 Publication status

The dedicated public repository has been created under the owner account: [tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine](https://github.com/tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine). Its default branch is `main`. The earlier public `Mythic` repository remains intact and is not used as a publication destination.

The current source and manual update is committed under the project owner's GitHub identity, `tokumochikatozudo-cmd`, as both Git author and committer. No AI assistant or tool provider is listed as project creator, co-author or owner. Existing publication history is preserved rather than rewritten, and the dedicated repository does not import unrelated commits from the historical repository.

The repository includes full-history Gitleaks scanning using a checksum-pinned official CLI release, immutable-pinned GitHub Actions with read-only workflow permissions, and weekly Dependabot monitoring. **Repository protection is not yet configured:** the GitHub API reported no repository rulesets, and the connected integration could not inspect classic branch protection or change repository security settings. Before enabling external contributions, the owner should protect `main` by requiring pull requests and the `MYTHIC regression tests` and `Full-history secret scan` checks, blocking force-pushes and branch deletion, and enabling private vulnerability reporting and Dependabot alerts. The solo-maintainer policy should not require an approval count the owner cannot satisfy alone. No first-party `LICENSE` is present; a licensing decision is still required before granting external reuse rights. The original repository remains intact as the historical project record.

# 23. References and project lineage

The following repositories are the upstream source references recorded by the current submodule configuration:

1. **OpenMythos:** [https://github.com/kyegomez/OpenMythos](https://github.com/kyegomez/OpenMythos) — local intent-routing and reasoning component.
2. **PentestGPT:** [https://github.com/GreyDGL/PentestGPT](https://github.com/GreyDGL/PentestGPT) — bounded source/evidence review component.
3. **ARTEX:** [https://github.com/BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) — separate execution and worker platform.
4. **Earlier MYTHIC repository:** [https://github.com/tokumochikatozudo-cmd/Mythic](https://github.com/tokumochikatozudo-cmd/Mythic) — preserved historical project record.

The current repository also contains stage implementation reports, the migration record, the ARTEX integration specification, the OpenMythos patch record and the current competition-readiness report. Those records provide detailed change-level evidence behind the consolidated architecture and milestone history in this README.

---

**End of project report.**

This README is maintained as the single, consolidated MYTHIC project report and operator manual. Future architecture or capability changes should update the relevant sections here so that a reviewer can understand the project from this document without reconstructing its story from disconnected README fragments.
