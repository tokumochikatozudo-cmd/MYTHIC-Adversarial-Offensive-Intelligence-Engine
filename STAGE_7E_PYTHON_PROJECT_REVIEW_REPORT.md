# Stage 7E Increment — Offline Python Project Defensive Review

**Canonical Stage:** Stage 7E — Solver Development and Validation
**Implementation date:** 26 December 2026
**Status:** Implemented and integrated into the universal goal workflow. Local fixture/regression validation is recorded below.

## 1. Problem identified

MYTHIC already contained a small first-party Python AST scanner, but a user could not point the universal goal interface at an ordinary Python project and receive a durable, independently verified defensive review. The old scanner was a standalone local reconnaissance function, not a registered task class with intake provenance, a supervisor workflow, explicit approval, recovery, typed component handoffs and a completion assessment.

This increment turns that existing defensive analysis into a bounded, code-owned capability in the actual MYTHIC workflow. It does not enable general-purpose static-analysis or active-testing tools and does not claim that pattern matches are confirmed vulnerabilities.

## 2. User-facing behavior

The operator can submit a natural-language request such as:

```text
Review this Python project defensively and explain any risky patterns:
"D:\Work\ExamplePythonProject"
```

The normal console path:

1. Resolves the local project path using the existing bounded Stage 7A input resolver.
2. Preserves source files and safe archive members in the content-addressed intake store.
3. Uses Stage 7B to match the exact `python_project_static_review` task class and current static adapter binding.
4. Prepares the same durable three-step workflow used by other guided profiles.
5. Shows the exact source scope, four static rules, safety boundaries, intake advisories and review limitations.
6. Requires explicit `YES` approval. Any other response starts no workflow step.
7. Runs preflight, AST analysis and independent report reproduction under the existing supervisor, then displays progress and a plain-language result.

The ordinary operator does not need a task ID, adapter name, resolution ID, execution ID, approval code or manual command sequence.

## 3. Static rule set and interpretation

The scanner uses Python's standard-library `ast` parser and only four fixed checks:

| Rule ID | Pattern observed | Why human review is needed |
|---|---|---|
| `PY-DYNAMIC-EVAL` | Calls to built-in `eval` or `exec` | Determine whether the evaluated input is controlled by an untrusted party and whether its execution context is sensitive. |
| `PY-SUBPROCESS-SHELL-TRUE` | Known `subprocess` entry points with literal `shell=True` | Determine how command arguments are constructed and whether values can cross a trust boundary. |
| `PY-TLS-VERIFY-FALSE` | `requests.*` calls with literal `verify=False` | Determine whether this is production code, an isolated test fixture or a narrowly scoped exception. |
| `PY-UNSAFE-PICKLE` | Calls to `pickle.load` or `pickle.loads` | Determine whether deserialized bytes can be influenced by an untrusted source. |

These are direct syntactic pattern matches. The scanner does not resolve import aliases, reassigned names, indirect calls, variable propagation, interprocedural data flow or runtime reachability. A match does **not** establish attacker control, exploitability, severity in context, runtime behavior or impact; no match is **not** evidence that the project is safe. Each finding is marked `pending` human review. Findings include a relative source path and start/end line numbers, rule ID and explanatory metadata. The report does not include source snippets, literal values, secrets, or decoded/project data payloads.

The profile is deliberately not a general SAST engine. It does not install dependencies, import project modules, build the project, run tests, execute scripts, fuzz code, make network requests, modify source files or launch project-specific tools.

## 4. Preserved-source and archive handling

The reviewer consumes only source blobs linked from a validated intake and the matching non-authorizing planning preview. Before scanning each eligible source it checks the preserved blob digest and size. Archive members are read from the already preserved member blobs; the archive is not extracted to the project tree or to an analysis working directory.

The source manifest binds each reviewed/omitted `.py` input to a relative evidence path, SHA-256, size, input kind and scan status. For archive sources, the path uses an explicit `archive.zip!/member/path.py` form. When multiple source inputs are supplied, stable `input-NN` labels avoid collisions between identical relative filenames from different roots.

Only `.py` source files are scanned. Non-Python files are not interpreted as Python; their count and the archive/intake coverage counters are reported. The analyzer does not silently convert a generic project or arbitrary archive into a different task family.

## 5. Resource ceilings

The AST source scanner enforces these code-owned ceilings:

| Limit | Value |
|---|---:|
| Python source files scanned | 256 |
| Total Python source bytes parsed | 64 MiB |
| Single Python source file | 2 MiB |
| AST nodes per file | 100,000 |
| Findings retained | 1,000 |
| Source-tree traversal depth | 16 directories |
| Source-tree directories visited | 2,048 |
| Python files enumerated per source-tree directory | 4,096 |
| Workflow deadline | 1,800 seconds |

The local-intake path separately applies the repository's existing file, archive, directory-depth and total-input ceilings. The source scanner records parse errors, oversized inputs, total-byte skips, file-count skips, AST-node-limit skips, finding truncation and tree traversal exclusions. A limited scan is labeled `completed_with_limits`; it is not presented as complete coverage.

## 6. Intake advisories and blocking conditions

The profile is strictly source-only, so runtime dependency resolution is not a precondition. Two known intake advisories may therefore be treated as non-blocking **for this exact profile only**:

- `python_import_dependencies_not_declared`
- `dependency_manifest_not_detected`

These advisories are shown before approval and copied into the preflight/report coverage record. They mean dependency availability, installability and runtime correctness were not assessed. The profile does not attempt to repair the manifest or install packages.

Missing/ambiguous/unsafe input paths, symlink/junction escapes, intake integrity failures, blob-digest mismatches, malformed archive inventories, other intake issue codes and planning-policy mismatches continue to block execution. The resolver's advisory exception is exact-profile and exact-issue-code scoped; it is not a global downgrade of intake safety.

## 7. Registered architecture integration

The new task class is `python_project_static_review`, version 1, and has its own three code-owned capability bindings:

| Step | Capability | Effect |
|---|---|---|
| Preflight | `python_project_static_review_preflight` | Read-only |
| Analyze | `python_project_static_review_analysis` | Read-only |
| Verify | `python_project_static_review_verification` | Read-only |

Integrated components:

- `task_registry.py`: task class, input contract, capabilities, resource ceilings and task verification requirements.
- `capability_resolver.py`: intent/evidence match, explicit supported status, no-authority resolution and narrowly scoped dependency-manifest advisories.
- `adapter_dispatch.py`: fixed adapter binding and creation of the local-only workflow.
- `workflow_runtime.py`: fixed coordinator route; rejects remote/lab/ARTEX confirmation flags.
- `python_project_review_workflow.py`: preflight → analyze → verify durable DAG, supervisor leases/heartbeats, step receipts and three typed handoffs.
- `workflow_supervisor.py`: read-only capability effects, local receipt schema validation, handoff routes and local receipt-backed recovery.
- `goal_execution.py`: local profile allowlist, exact workflow graph validation, completed handoff restoration and orphan-report recovery only after independent reproduction.
- `completion_assessment.py`: exact three-step capabilities, adapter/component/report identity, digest binding, typed handoffs, current approval and supervisor event-chain verification.
- `goal_guidance.py` and `mythic.py`: ordinary-language submission, plain-language scope/rules/advisory summary, explicit approval, real step progress and a user-facing count of scanned files/pattern matches/coverage limits.

## 8. Workflow and evidence integrity

The workflow produces these transitions:

1. `intake → python_source_review_adapter`: typed `preflight_manifest`, SHA-256 bound, `source_provenance_preserved`.
2. `python_source_review_adapter → completion_verifier`: typed `static_analysis_report`, SHA-256 bound, `adapter_report_unverified`.
3. `completion_verifier → evidence_ledger`: typed `verified_completion_report`, report digest bound to the analysis receipt, `independently_verified`.

The independent verifier reloads the same intake and plan, revalidates every eligible source blob against its SHA-256, reruns the fixed AST rules and rebuilds the full report. It normalizes the report to its persisted JSON representation before hashing and comparison. Any report tampering, input drift, blob mismatch or changed rule output fails verification.

If MYTHIC stops after writing an analysis report but before committing the analyze-step receipt, Stage 7D recovery does not simply trust the report or rerun the work. It validates workflow/intake/plan identity, independently reproduces the report, and only then reconciles the interrupted step and restores its receipt-backed handoff. The new receipt is validated as a local read-only adapter receipt, not an ARTEX dispatch receipt.

The Python-specific source preflight also runs before the durable execution-preparation intent is written. If a source blob has disappeared or changed since intake, preparation fails before creating an incomplete intent that would otherwise require manual reconciliation. The adapter repeats preflight during workflow creation and again as part of analysis, keeping the approved snapshot bound at each boundary.

## 9. Boundaries and limitations

- The profile covers Python source only and four AST syntax patterns.
- It is not a universal SAST product, code auditor, dependency scanner, secret scanner, runtime verifier or vulnerability exploitability assessor.
- It does not execute any reviewed code or install missing dependencies.
- Every finding requires human review; no automatic severity promotion or exploitability claim is made.
- It cannot prove that a broader project objective has been satisfied or that the project is secure.
- Direct ChatGPT attachment-object/cloud-connector ingestion is not yet connected to the local MYTHIC runtime; use a resolvable local workspace path.
- The new guided profile is fixture-tested in the connected Windows/Python 3.12 workspace. Full WSL workflow execution and native Linux parity are not claimed unless separately recorded.

## 10. Validation

Validation was run on the connected Windows workspace using the project Python 3.12 virtual environment. All project fixtures were local and synthetic; no live target, remote repository service or production environment was contacted.

| Validation | Result |
|---|---:|
| Dedicated Python project review module | **8 passed** |
| Expanded Python review/scanner/goal-execution/resolver/completion focused set | **71 passed, 2 skipped** |
| Full `tests_defensive` regression | **673 passed, 5 skipped, 102 subtests passed** |
| Full suite duration | **186.00 seconds** |
| Python compilation of touched modules | Passed |
| `git diff --check` | Passed; Git emitted existing line-ending conversion warnings only |
| New/touched-file trailing-whitespace scan | Passed |
| Internal Stage 7 documentation links | Passed |
| Ruff | Not run; Ruff is not installed in the active project virtual environment |

The eight dedicated review tests include the new Python AST source bounds, natural-language console route, both local project input forms (directory and preserved ZIP member), approval decline, idempotent completed-result reuse, report-tampering rejection, crash recovery, independent completion assessment, and confirmation that preflight failure does not leave a durable `preparing` intent. The full regression also ran the previous goal, resolver, adapter, supervisor, recovery, ARTEX, CTF, policy, intake, telemetry and console tests. A full guided goal execution of this new profile under WSL/Linux was not performed as part of this increment.

## 11. Workspace and publication state

This is a local workspace implementation. No staging, commit or GitHub publication is implied. Pre-existing staged `.gitmodules` and `integrations/ARTEX` entries and all unrelated working-tree changes remain preserved.
