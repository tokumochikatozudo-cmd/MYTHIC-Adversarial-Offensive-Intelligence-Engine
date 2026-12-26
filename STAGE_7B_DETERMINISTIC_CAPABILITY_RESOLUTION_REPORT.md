# Stage 7B — Deterministic Capability Resolution

**Status:** Implemented and validated against the full local defensive regression suite.

**Scope:** Registry-backed goal matching, adapter availability checks, required-input assessment, policy-valid task-contract previews and persistent resolution receipts.

**Runtime:** `D:\MYTHIC-Workspace\MYTHIC` / project Python 3.12 environment.

## 1. Objective

Stage 7B resolves a verified Stage 7A goal against the current code-owned task registry and static adapter bindings. It answers a narrow question: *Does MYTHIC have a specific, registered and sufficiently implemented task contract for this requested outcome, and what exact inputs remain missing?*

The resolver does not use LLM output, OpenMythos labels, goal-record capability hypotheses or model-generated tool names as authority. Matching is deterministic and evidence-backed. A task class existing in the registry does not mean that it has an executor; an adapter binding is accepted only after the existing adapter-binding validator succeeds.

## 2. Implementation

New module: `mythic_brain/capability_resolver.py`.

Public functions:

- `resolve_goal(goal_id, ...)`: reloads and verifies the goal and linked records, snapshots the current task/capability/adapter registry, computes a decision and persists an integrity-bound resolution receipt.
- `load_resolution(resolution_id, ...)`: reloads the receipt, revalidates its goal, checks that the registry snapshot is current, recomputes the deterministic decision and validates any task-contract preview.

The registry snapshot includes task-class versions, input field contracts, capability records, execution modes, validation metadata and the statically registered adapter binding (or an explicit absence). A registry change invalidates the old resolution; the operator must resolve again.

## 3. Resolution outcomes

| Outcome | Meaning |
|---|---|
| `supported_pending_approval` | Exactly one registered adapter matches; all required inputs validate; a non-authorizing task-contract preview was created. No adapter is invoked. |
| `missing_required_inputs` | A task class matches, but one or more required inputs or explicit authorization attestations are missing. |
| `limited_support` | A registered adapter can perform a bounded subset, but cannot satisfy the full requested outcome (for example, generic CTF static triage when the operator asks for a complete solve). |
| `ambiguous` | Multiple distinct registered challenge profiles are named. MYTHIC refuses to guess. |
| `planner_only` | A task class can create a plan, but has no executable adapter binding. |
| `contract_only_unimplemented` | A task contract exists but is explicitly unimplemented and has no executable adapter. |
| `blocked_input_review` | Stage 7A intake is incomplete or has unresolved/unsafe input issues. |
| `unsupported` | No deterministic registered task class matches the goal and available evidence. |
| `contract_validation_failed` | The candidate inputs do not satisfy the current task-contract validator. |

The resolver currently recognizes the existing exact challenge profiles (Dynamic Paths, Crypto Blessed, TunnelMadness and Router Web firmware), generic offline CTF artifact triage, bounded private-host service inventory, local artifact review and bug-bounty scope-document review. It does not invent adapters for arbitrary software-development, exploit-development or campaign goals.

## 4. Input and scope checks

For each match, the resolver derives only task inputs explicitly supported by the goal and verified Stage 7A records. It lists required fields and exactly which remain missing. It creates a contract preview only if the registered task-contract validator accepts the proposed inputs.

Examples:

- A Dynamic Paths goal without an endpoint returns `missing_required_inputs`; the exact `host` and `port` are not invented.
- If one explicit IPv4/TCP endpoint is supplied, the endpoint is bound into the preview. The preview still says operator approval is required and that the contract alone does not authorize execution.
- A service-inventory goal may provide one ordinary RFC1918 host, but it still lacks the separate `operator_authorized` boolean attestation. Text in the goal is not converted into an authorization grant.
- A bug-bounty scope-review goal matches a contract-only class and is reported as `contract_only_unimplemented`, not as a working scanner.
- A generic CTF "solve" request may be eligible for a limited static-triage phase, but it is explicitly not represented as a challenge solver or flag-retrieval capability.

## 5. Persistent resolution receipt

Resolution receipts are stored separately from immutable Stage 7A goal records, under the private goals data root:

```text
private/goals/resolutions/resolution-<sha256-prefix>.json
```

Each receipt includes the goal ID and goal integrity digest, current registry fingerprint, detected task class and candidates, match evidence, required/provided/missing inputs, adapter identity/version/validation state, limitations, task-contract preview and its digest, plus explicit authority and execution invariants.

The resolution ID is deterministic for a given goal integrity digest and registry snapshot. Repeated resolution reuses and verifies the same receipt. Loading a receipt recomputes the match using the current registry, so changing the record and recalculating its unsigned hash does not make a false task-class selection valid.

## 6. Operator interface

Natural-language goals are now passed through Stage 7A goal intake and Stage 7B deterministic resolution in the interactive agent. The agent reports the task profile, adapter identity (if any), missing inputs and limitations. It never dispatches the adapter during goal intake or capability resolution.

Saved goal/receipt inspection is also available through the CLI:

```powershell
py -3.12 .\mythic.py goal show <goal_id>
py -3.12 .\mythic.py goal resolve <goal_id>
py -3.12 .\mythic.py goal resolution-show <resolution_id>
```

Use the equivalent `bash ./start-mythic.sh goal ...` forms from WSL.

## 7. Additional Stage 7A integrity correction

While integrating realistic absolute paths into the resolver tests, the existing intake instruction-reference parser was found to misread Windows drive paths: it could extract a suffix such as `1\AppData\...\challenge.py` and mark a valid input as missing. `mythic_brain/intake.py` now recognizes absolute Windows/POSIX file references first and prevents the legacy basename regex from double-counting path fragments. The resolved basename is compared against the preserved inventory under the existing rule for absolute references.

## 8. Explicit non-goals

Stage 7B does not create a workflow, request approval, invoke ARTEX, connect to any endpoint, start a process, execute a supplied file, change source files or verify task completion. The task-contract preview is an inert validated proposal.

It also does not claim live-target validation for the registered CTF adapters. Their registry validation labels remain `unit_and_regression_tested_no_live_target_validation`; the resolver surfaces this as a limitation. The service-inventory adapter remains a one-host, non-destructive profile whose separate operator authorization and existing workflow approval are required.

## 9. Validation

Validation used the project's local `.venv` (Python 3.12.10, pytest 9.2.0):

| Check | Result |
|---|---:|
| Full `tests_defensive` suite, 26 December 2026 | **588 passed, 3 skipped** |
| Subtests | **102 passed** |
| Full-suite elapsed time | **206.56 seconds** |
| Stage 7B focused integration set | **182 passed, 2 skipped** |
| Python compilation of touched modules/tests | Passed |
| `git diff --check` | Passed in focused integration run; Git emitted pre-existing line-ending conversion warnings only |
| Ruff | Not run; Ruff is not installed in the active project virtual environment |

The resolver tests cover exact and ambiguous profile matches, supported versus limited outcomes, missing endpoints and attestations, planner-only and contract-only status truth, unsupported goals, deterministic receipt reuse, task-contract validation, goal binding and semantic tampering. The full suite additionally covers the existing adapter, workflow, intake, planning, evidence, telemetry and verifier tests.

## 10. Next stage

Stage 7C will add a bounded execution coordinator over existing workflow adapters. It must consume only a current verified resolution receipt, exact matching goal/registry snapshots and the existing task approval requirements. It must persist a durable execution intent before side effects, bind outputs to that workflow and prevent automatic replay of uncertain external operations. The initial execution allowlist will be limited to existing local, read-only adapters. No new general shell or arbitrary remote-execution interface will be introduced.
