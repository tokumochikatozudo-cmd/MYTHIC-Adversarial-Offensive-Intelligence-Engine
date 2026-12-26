# Stage 7A — Universal Goal Interface

**Status:** Implemented and validated against the full local defensive regression suite.
**Scope:** Natural-language goal intake, bounded local artifact resolution, durable goal contracts, and provenance-bound planning previews.
**Runtime:** `D:\MYTHIC-Workspace\MYTHIC` / Windows Python 3.12.10.

## 1. Objective

Stage 7A removes the requirement that an operator know MYTHIC's internal command names or task-class identifiers before describing a job. The operator states the desired outcome in ordinary language. MYTHIC records that intent in a versioned goal contract, resolves any explicitly referenced local inputs, preserves their source provenance, and exposes the registered task classes that may be relevant for a later deterministic capability resolver.

The governing boundary is:

> The operator supplies intent. Deterministic MYTHIC policy determines what is supported. Preserved evidence and independent verification—not model confidence—determine whether a task is complete.

Stage 7A is an intake and control-plane milestone. It does not claim to be a universal solver and does not start a task executor.

## 2. Operator interaction

At the `MYTHIC>` prompt, an operator can now describe work directly, for example:

```text
Review the project in "D:\Work\Example Project" and explain the failing tests.
Analyze the challenge archive "D:\Downloads\challenge bundle.zip" and report what can be verified.
Build a small offline parser for the supplied log format.
```

The operator does not need to enter `intake_id`, `plan_id`, `workflow_id`, adapter names, or task-class IDs just to submit a goal. Ordinary questions remain available through `ask <question>`. Registered CLI commands remain available in their documented forms.

The universal goal router now runs before the older challenge-specific natural-language routing. The specialized routes remain available as fallbacks, while explicit commands continue to use the normal parser and authorization model.

## 3. Goal contract

New module: `mythic_brain/goal_interface.py`.

The module exposes `create_goal`, `load_goal`, `resolve_artifact_inputs`, and `route_goal_request`. The persisted schema is versioned (`GOAL_SCHEMA_VERSION = 1`) and records:

- Stable goal ID, lifecycle state, UTC creation time, normalized objective and objective SHA-256.
- Request fingerprint and source snapshot fingerprints. Regular files are content-hashed; directories receive a bounded manifest with per-file digests where within the intake budget.
- Original path references, resolved local paths, and reason-coded missing, ambiguous, unsupported or unsafe references.
- Existing intake ID and integrity digest, plus planning-preview ID and integrity digest when local artifacts are preserved.
- Preserved artifact provenance: source locator, relative path, SHA-256, byte size and top-level/archive-member classification.
- Existing domain signals and advisory capability hypotheses.
- Candidate task-class records copied from the deterministic registry. Every candidate remains `selected: false` in this stage.
- Required output categories and independently checkable completion criteria for later stages.
- Explicit authority and execution state, including `approval_state: not_approved`, no granted target scope, no adapter selection, no execution, no network access, no source mutation and no verified-completion claim.

Goal records have a canonical SHA-256 integrity field. `load_goal` verifies the goal record, reloads and re-verifies its linked intake (including preserved blobs), and reloads and verifies its linked planning preview. These hashes provide integrity relationships; they are not signatures or proof that an original observation is truthful.

## 4. Local artifact resolution

The resolver accepts explicit paths and bounded filename references in the goal context. Supported path forms include Windows drive paths, WSL `/mnt/<drive>/...` paths, POSIX local paths, `~`, `$HOME`, `${HOME}`, `%USERPROFILE%`, relative paths, and quoted paths containing spaces. A missing extensionless path may resolve to its `.zip` sibling only when that choice is unambiguous.

When the operator supplies only a bare filename, MYTHIC checks exact direct children of the current working directory and the conventional Downloads, Desktop and Documents folders. It does not recursively crawl disks, enumerate unrelated directories, or infer a challenge file from arbitrary machine contents.

The resolver rejects UNC/network paths, URLs, unresolved environment variables, symlinks/junctions, remote-mounted Windows drives, non-regular filesystem objects, missing paths and ambiguous matches. It accepts at most 32 references. When any submitted reference is unresolved or unsafe, it does not silently process a partial subset.

The existing intake limits remain authoritative: up to 32 input roots, 512 files/entries, 32 MiB per ordinary file and 128 MiB total preserved input. Directory traversal now also has a depth ceiling of 16. Sensitive files/directories and generated/vendor folders remain excluded by the underlying intake policy. Archives are inspected under existing member, byte and compression-ratio limits; supplied code is not executed and members are not extracted into arbitrary source-tree paths.

## 5. Deterministic boundary and lifecycle

The goal interface does not accept model-generated task classes, capabilities, scopes, endpoints, approval codes or authorization claims. Its registry-derived candidates are informational and remain unselected. Stage 7A does not call `create_universal_workflow`, `run_universal_workflow`, ARTEX, a target endpoint, a subprocess, or a model tool to perform work.

Goal lifecycle states currently include:

| State | Meaning |
|---|---|
| `awaiting_capability_resolution` | Goal is recorded. If local inputs were provided, they have been preserved and a non-authorizing plan preview is linked. A creation/research goal may have no local inputs. |
| `input_resolution_failed` | One or more file references were missing, ambiguous or unsafe; no partial subset was ingested. |
| `intake_needs_review` | Inputs were preserved, but the existing intake policy reported unresolved classification, completeness or safety issues. |
| `intake_failed` | Existing intake or plan creation failed. |

Every returned console receipt explicitly reports that execution and network access have not started. A planning preview remains non-authorizing and requires human review under its existing contract.

## 6. Intake safety and recovery properties

- Source artifacts are opened read-only and preserved through the existing content-addressed intake store.
- Goal IDs are derived from the normalized objective and a source fingerprint; repeated identical requests reuse the verified goal/intake/plan records.
- Content changes create a distinct goal snapshot, even when file size and modification time are held constant.
- Goal, intake and planning records are linked through integrity digests and revalidated when a goal is loaded.
- A record that is edited to claim authorization or execution fails integrity validation; the loader also checks authority/execution invariants.
- Incomplete/ambiguous input is visible as a reason-coded issue, not silently treated as successful intake.

## 7. Files changed

| Path | Change |
|---|---|
| `mythic_brain/goal_interface.py` | New versioned goal contract, local path resolver, content fingerprinting, intake/plan binding, lifecycle and reload validation, natural-language router. |
| `mythic_brain/intake.py` | Added a directory-depth ceiling of 16 to the existing bounded traversal. |
| `mythic.py` | Natural-language goal route is now the first intake path; beginner-oriented agent prompt and goal receipt output; disambiguates task verbs from `review`, `assess`, `status` and `ctf` CLI names. |
| `tests_defensive/test_goal_interface.py` | New path, environment expansion, ambiguity, UNC, symlink, provenance, idempotency, content-snapshot, no-execution and routing tests. |
| `tests_defensive/test_mythic_brain.py` | Updated interactive-console title expectation and added a regression for natural-language “Review …” not being parsed as the `review` CLI command. |

## 8. Explicit limitations

Stage 7A does not implement the universal capability resolver (Stage 7B), adaptive multi-step execution (7C), secure autonomy policy orchestration (7D), specialist solver coverage and benchmark validation (7E), independent universal completion verification (7F), or the full end-user progress/recovery experience (7G).

The current artifact resolver accepts local filesystem paths. It does not yet translate a ChatGPT attachment object, external connector file ID, or cloud-drive reference into a MYTHIC-local artifact reference. Such a source must first be made available through an explicitly connected local workspace path. The interface also does not infer authorization from a challenge name, filename, written assertion or model answer.

A generic `local_artifact_review` task class currently has planner-only status, while CTF static review has a bounded registered adapter and bug-bounty scope review remains contract-only. Stage 7A reports these as registry facts/candidates; it does not misrepresent a planner-only or contract-only entry as an executable solver. No new active security-testing or remote-execution capability is introduced here.

## 9. Validation

Validation used the project's local `.venv` (Python 3.12.10, pytest 9.2.0):

| Check | Result |
|---|---:|
| Full `tests_defensive` suite, 26 December 2026 | **574 passed, 3 skipped** |
| Subtests | **102 passed** |
| Full-suite elapsed time | **197.95 seconds** |
| Stage 7A + intake + planning + console + adapter/workflow integration set | **168 passed, 2 skipped** |
| Python compilation of touched modules and tests | Passed |
| `git diff --check` | Passed; Git reported existing line-ending conversion warnings only |
| Ruff for Stage 7A | Not run; Ruff is not installed in the active project virtual environment |

The full regression suite includes the new goal-interface and interactive-console regressions, alongside the existing intake, planning, adapter, CTF, ARTEX, workflow-supervisor, telemetry, evidence and verifier coverage. The skipped tests are reported rather than counted as passes. The Ruff check is an explicit tooling gap, not a successful lint result.

## 10. Next stage

Stage 7B will build the deterministic capability resolver. It must compare the goal contract, preserved evidence, task registry, adapter manifests, implementation status, validation status, input requirements, scope model and required outputs. It may produce a supported-task decision, an explicit unsupported-capability gap, or one concise clarification request. A model may contribute task hypotheses, but it cannot select or authorize an adapter.
