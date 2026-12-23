# MYTHIC Architecture Snapshot

**System Architecture | MYTHIC — Adversarial Offensive Intelligence Engine**

## 1. Architectural position

MYTHIC is an AI-assisted adversarial offensive intelligence engine for authorized offensive-security research and red-team operations. It is built as a local-first control plane around specialist reasoning components, a deterministic task registry, a supervised workflow runtime and independent evidence verification. ARTEX is a separate execution service. OpenMythos is a local intent-router/reasoning research component. The local model client provides the natural-language reasoning path. PentestGPT is integrated as a read-only code-review component.

MYTHIC does not equate a model response with policy, a task preview with authorization, a worker report with truth or a workflow completion state with independently verified objective completion.

## 2. Logical component map

| Layer | First-party modules | Responsibility |
|---|---|---|
| Operator experience | `mythic.py`, `start-mythic.sh`, Windows launchers | Shell-aware CLI, status, interactive agent, command parsing and operator feedback |
| Local reasoning | `mythic_brain/ollama_client.py`, `nariq_client.py`, `openmythos_worker.py`, `pentestgpt_worker.py`, `pentestgpt_local_backend.py` | Local provider selection, bounded prompts, route advice and read-only source review |
| Source intake | `mythic_brain/intake.py`, `learning_provenance.py` | Bounded file/archive handling, content-addressed objects and provenance manifests |
| Policy and planning | `policy.py`, `scope_gate.py`, `task_registry.py`, `planning.py`, `unified_orchestrator.py` | Task envelopes, capability constraints, scope validation, previews and approval binding |
| Dispatch/runtime | `adapter_dispatch.py`, `workflow_runtime.py`, `workflow_dispatch.py` | Static adapter binding and common execution lifecycle |
| Supervision | `workflow_supervisor.py` | Durable DAG state, leases, fencing, deadlines, cancellation, one-shot intent and recovery |
| External execution | `artex_adapter.py`, `ctf_workflow.py`, `ctf_crypto_workflow.py`, `ctf_dynamic_paths.py`, `ctf_router_web_workflow.py` | Typed ARTEX integration and task-specific challenge adapters |
| Evidence | `artex_evidence.py`, `execution_telemetry.py`, adapter report stores | Content hashes, append-only records, execution telemetry and component handoffs |
| Verification | `completion_verifier.py` and task-specific verifier functions | Separate contract, scope, artifact and event-chain validation |
| Learning/adaptation | `verified_learning.py`, `adaptive_runtime.py`, `public_vulnerability_intel.py` | Provenance-checked candidates and bounded reviewed runtime settings |
| Local source review | `mythic_defense/` | Static AST/dependency reconnaissance and human finding review; directory name is historical |

## 3. Trust domains and authority model

| Domain | Example component | Default trust | Authority |
|---|---|---|---|
| Operator input | CLI, supplied target/artifact | Untrusted until validated | May request work; cannot define executor or capabilities |
| Advisory intelligence | OpenMythos, local LLM, PentestGPT | Advisory/unverified | May classify, explain and recommend; cannot authorize or expand scope |
| Deterministic policy | Task registry, scope gate, adapter dispatch | Code-owned | Defines accepted task classes, capabilities, input bounds and adapter routes |
| External execution | ARTEX, exact-instance CTF adapter | Executor output unverified | Executes only after required approvals; cannot certify its own evidence |
| Evidence storage | Intake, ledgers, telemetry | Integrity/provenance records | Records observed content and event provenance; hashes do not prove truth |
| Independent verifier | Completion/task-specific verifiers | Deterministic validation | May issue a verification receipt for its registered task contract |
| Human reviewer | Operator | Accountable decision-maker | Reviews findings, approvals, verifier outputs and learning candidates |

No model can add a task class, supply an import path, change adapter capabilities, invent an approval code, override the target gate or mark a result independently verified.

## 4. Task registry and adapter truth

The current task registry contains the following implementation states:

| Task class | State | Executor / route |
|---|---|---|
| `local_artifact_review` | Planner available; no autonomous executor | `mythic_brain.planning.create_plan` |
| `ctf_artifact_analysis` | Contract only; no executor | None |
| `bug_bounty_scope_review` | Contract only; no active testing adapter | None |
| `service_inventory` | Implemented bounded adapter | ARTEX service-inventory profile |
| `ctf_dynamic_paths_execution` | Implemented bounded adapter | HTB Dynamic Paths exact-instance workflow |
| `ctf_crypto_blessed_execution` | Implemented bounded adapter | HTB Crypto Blessed exact-instance workflow |
| `ctf_router_web_firmware_analysis` | Implemented bounded adapter | Local read-only firmware workflow |

The static `ADAPTER_BINDINGS` registry currently maps only the four executable classes above. A capability in the registry may be a declaration used to validate a future contract; it is not proof that an executor exists. `implementation_status` and `validation_status` are separate fields for this reason.

## 5. Request and execution sequence

```text
Operator
  -> Agent / CLI
  -> Local request normalization
  -> OpenMythos intent advice + local-model reasoning
  -> Deterministic task-class selection
  -> Intake (when artifacts are supplied)
  -> Registry-owned contract and scope validation
  -> Non-authorizing plan preview
  -> Human review / approval digest
  -> Durable workflow creation
  -> Static adapter dispatch
  -> Bounded execution under a supervisor lease
  -> Content-addressed artifacts + event/handoff receipts
  -> Independent completion verification
  -> Human review and outcome decision
  -> Optional verified-learning candidate / runtime-profile proposal
```

The sequence separates plan creation from authorization to run it. A change to task identity, scope or immutable plan fields requires a fresh plan/approval path.

## 6. Workflow supervisor

The supervisor stores workflow and step state in a SQLite WAL database under the private-data root. Its runtime contracts include bounded DAG size and validated dependencies; static task/capability/effect checking; transactional step claims and fenced lease tokens; deadlines, heartbeat records and cooperative cancellation; bounded attempts for idempotent local operations; a durable one-shot intent before remote mutation; append-only SHA-256-chained event receipts; and recovery rules that block replay when external mutation outcome is uncertain.

The supervisor owns lifecycle and state, not execution logic. It dispatches only through the registered runtime. It is not safe to replay an interrupted remote mutation based solely on an expired heartbeat; the external system must be reconciled first.

## 7. ARTEX service boundary

ARTEX remains a separate service. MYTHIC communicates through a typed HTTP adapter and consumes task/evidence records. ARTEX owns its worker lifecycle, PostgreSQL database, target gate, approval model, sandbox and egress controls. MYTHIC's bounded profile is a single explicitly authorized private IPv4 host for non-destructive service inventory. The MYTHIC task-creation workflow is not a general target scanner or unrestricted penetration-testing agent.

## 8. Local model provider selection

The `auto` provider policy probes the local NariQ-compatible loopback endpoint and prefers it only when it is actually serving a model. If NariQ is not serving a model, the client checks the configured Ollama endpoint and selects an already-installed local model. It does not download weights, start an extra server or silently use a cloud model. The selection result is briefly cached to avoid repeated probes during one status refresh.

Current validated runtime observation: `qwen3.5:2b` served a real local `READY` smoke response. NariQ was not running at that check. The local model can be slow and its advisory output remains subject to deterministic policy and human review.

## 9. Evidence, telemetry and handoffs

Artifacts are hashed and preserved outside the source repository. Typed handoffs bind component identity, artifact type, output digest, workflow/step and trust state. Evidence states distinguish source provenance from adapter assertions, telemetry from verified completion and independent verifier receipts from ordinary model output.

SQLite event chains and SHA-256 references support local integrity validation. They are not digital signatures, secure enclaves or hardware-backed non-repudiation.

## 10. Completion verification

A verifier must be registered for the task class. Verification checks include exact task/contract/scope identity, expected output set, artifact integrity, source-record references, task-specific event/telemetry completeness and independent verifier report digest. The ARTEX service-inventory verifier uses read-only ARTEX APIs. CTF adapters verify exact spawned instance binding, bounded-session evidence, solver snapshots, event chains and preserved output. Router Web verification binds its static report to the exact intake/archive members and read-only inspection outputs.

A verified result means the registered deterministic checks passed on captured evidence. It is not proof that the source observation is factually correct or a replacement for human review.

## 11. Adaptive and learning paths

Verified-learning candidates require intact, provenance-checked evidence and a human accept/reject decision. Adaptive runtime candidates require a comparable verified evidence cohort, paired benchmark data, error/latency checks, a reviewer decision and a separate activation event. Only model timeout, ARTEX timeout and evidence-page-size settings are tunable. Target scope, credentials, capabilities, approvals, tool permissions and egress controls are outside the adaptive profile schema.

## 12. Local patch and third-party component boundaries

OpenMythos, PentestGPT and ARTEX remain separate upstream submodules. MYTHIC's three local OpenMythos changes are preserved in `patches/openmythos-local.patch` and applied by `scripts/apply_openmythos_local_patch.py`; CI applies the patch after recursive checkout. Upstream history and licenses are not rewritten.

## 13. Reproducibility

- Source: `<MYTHIC_REPOSITORY_ROOT>`
- Private state: `<MYTHIC_PRIVATE_DATA_DIR>`
- Sanitized distribution staging: `<MYTHIC_DISTRIBUTION_DIR>`
- Local patch: `patches/openmythos-local.patch`
- Test suite: `tests_defensive/` (historical path name)
- Runtime path resolver: `mythic_paths.py`

For full component descriptions, research objectives, evaluation criteria and current limitations, see [Competition Publication Brief](docs/COMPETITION_PUBLICATION.md).
