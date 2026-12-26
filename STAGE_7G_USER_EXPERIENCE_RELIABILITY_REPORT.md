# Stage 7G — User Experience and Reliability

**Canonical Stage 7 title:** Stage 7G — User Experience and Reliability
**Canonical subtitle:** Unified interface, understandable progress, simple approvals, failure explanations and cross-platform testing.
**Implementation date:** 26 December 2026
**Status:** Implemented and regression-validated for the two currently permitted local read-only goal profiles. This is a bounded Stage 7G increment, not completion of all Stage 7G goals.

## 1. Foundational operator requirement

MYTHIC must be operable by someone with zero prior knowledge of MYTHIC, command-line tools, security tooling, adapters, task contracts, workflow IDs or approval codes. The system must carry that complexity internally. The normal interaction should be an everyday-language request and, when relevant, a reference to the local challenge file or folder. MYTHIC must determine what it can actually do, explain the next action in plain language, request the necessary approval, manage the supported workflow, and give an evidence-grounded final explanation.

The ordinary operator must not have to manually sequence `goal show`, `goal resolve`, `goal prepare`, `goal run`, or `goal execution-show`, nor copy internal IDs or approval tokens between those commands. Those commands remain available for diagnostics and recovery; they are no longer the ordinary entry path for the supported Stage 7C local profiles.

The fixed Stage 7A–7G titles and subtitles, plus the non-negotiable novice-first architectural rule, are recorded in [STAGE_7_ROADMAP.md](STAGE_7_ROADMAP.md). This is the canonical roadmap for future increments.

## 2. Gap found in the prior workflow

Before this increment, the interactive console already accepted ordinary-language requests, preserved explicitly referenced local artifacts, created a normalized goal, and ran deterministic capability resolution. However, the console stopped there. For the two local profiles which could actually run, the operator still needed to understand and manually operate the separate preparation and execution command flow, including internal goal/execution IDs, the approval code and an additional local-read-only confirmation flag. The initial console also printed component/provider readiness details and specialist subsystem commands before the operator could describe a task.

That was an architectural usability gap: the core workflow existed, but MYTHIC pushed orchestration details onto the user.

## 3. Implemented architecture

### 3.1 Guided goal coordinator

New module: `mythic_brain/goal_guidance.py`.

`run_guided_goal()` is an orchestration facade over existing trusted components; it is not a second capability resolver or an alternate adapter dispatcher. It:

1. Reloads and validates the saved goal.
2. Calls the deterministic Stage 7B resolver and checks the exact matched task class.
3. Proceeds only when the status is `supported_pending_approval` and the match is one of the two hard-coded guided profiles below.
4. Internally prepares the existing Stage 7C goal execution and verifies its exact local-only, read-only, no-network, no-source-mutation, no-supplied-code-execution policy.
5. Builds a plain-language review summary containing the requested outcome, input file names/sizes, planned steps, scope, limitations and safety boundaries.
6. Requires an explicit approval callback. A result other than the literal Boolean `True` returns `approval_declined`; no workflow step is started.
7. On approval, passes the internal approval token and local-read-only confirmation into the existing `run_goal_execution()` path. The token is never sent to the operator-facing console.
8. Polls the durable supervisor state and emits user-friendly progress events when a step changes state. Presentation callback failures are isolated and cannot authorize, alter or certify workflow execution.
9. Returns the saved workflow state, completion assessment, available report reference and an explicit message distinguishing a verified local report from proof that an external objective is solved.

The resolver remains authoritative for capability matching, the Stage 7C allowlist remains authoritative for execution eligibility, and the existing approval/supervisor/verifier stack remains authoritative for policy, execution and completion evidence. The guided facade cannot add a task class, alter a contract, grant authority or choose an arbitrary adapter.

### 3.2 Exact guided profiles

| Task class | User-facing description | Execution boundary |
|---|---|---|
| `ctf_static_artifact_review` | Offline challenge-file analysis | Bounded local static artifact and encoding analysis. No supplied code execution, network interaction, source mutation or remote challenge solving. |
| `ctf_router_web_firmware_analysis` | Offline Router Web firmware analysis | Bounded read-only archive/filesystem/configuration inspection. No firmware boot, challenge code execution or remote device interaction. |

These are the only two classes accepted by the guided coordinator. A task can be recognized by the broader registry and still remain outside this guided allowlist.

### 3.3 Beginner-facing console

Updated `mythic.py`:

- Startup no longer dumps component readiness, local provider/model names or specialist subsystem commands. It gives a short prompt to describe the desired result and include a relevant file/folder path where needed.
- Basic help focuses on ordinary-language work requests, general questions, help and exit. Internal goal/workflow command sequences are removed from the default novice-facing help.
- A supported natural-language request flows directly from Stage 7A intake and Stage 7B deterministic resolution into `run_guided_goal()`.
- The review screen explains what MYTHIC will inspect, the exact planned actions, and the non-network/read-only boundaries. Only an explicit `YES` approves; any other input declines.
- Real persisted step-state changes appear as short progress messages rather than internal step IDs or raw execution receipts.
- Unsupported, ambiguous, incomplete and partially supported requests receive plain-language explanations. MYTHIC does not start a different worker merely to avoid saying that a capability is missing.
- After a declined approval, the request digest is removed from the current console's duplicate-suppression set, allowing the operator to submit the same request again without restarting the console. The saved goal/workflow remains idempotently bound.
- If the same goal is submitted after successful completion, the existing evidence is rechecked and returned without a second execution approval or another analysis run.
- If an earlier workflow is still running, interrupted or otherwise not awaiting its first approval, the guided layer returns `needs_recovery_review` and does not automatically replay any step.

`route_goal_request()` now returns the request digest to the console so that this retry is explicit and narrowly scoped. It is not exposed as an operator-facing identifier.

### 3.4 Documentation and architecture

- Added the canonical [Stage 7 roadmap](STAGE_7_ROADMAP.md) with the exact user-supplied titles/subtitles and novice-first design contract.
- Updated `MYTHIC_ARCHITECTURE.md` to place guided orchestration in the operator-experience layer and to describe the actual natural-language → review → approval → supervised execution → progress → verification path.
- Updated `docs/OPERATOR_GUIDE.md` to make ordinary-language requests the primary usage and move ID/code-based commands into an optional advanced-diagnostics section.
- Updated `README.md` with Stage 7G behavior, limits, report links and validation evidence.

## 4. Ordinary-user workflow

```text
Describe the requested result in everyday language
                  |
                  v
Point to the local challenge file/folder when required
                  |
                  v
MYTHIC validates and preserves input evidence
                  |
                  v
Deterministic capability resolution
          /                       \
         /                         \
unsupported / incomplete      one of two guided profiles
       |                              |
       v                              v
plain-language gap             internal workflow prepare
no execution                         |
                                    v
                           plain-language action review
                                    |
                         explicit YES / any other answer
                                    |
                                    v
                           supervised preflight
                                    |
                                    v
                              local analysis
                                    |
                                    v
                         independent report verification
                                    |
                                    v
                         clear result and limitations
```

The operator sees no goal/resolution/execution ID and no approval token in this ordinary path. The durable workflow continues to record and verify them internally.

## 5. Security and reliability properties retained

- **Explicit authority:** a task request does not authorize execution. One concrete action summary must be approved first.
- **Fail-closed profile check:** only exact supported task-class IDs can enter the guided path.
- **Policy revalidation:** the prepared execution must preserve the expected Stage 7C local/read-only policy exactly.
- **No hidden target escalation:** host/port or remote-target parameters are not added by the guided layer.
- **No supplied-code execution:** artifacts remain inputs to the registered read-only analyzers.
- **No network use:** guided profiles are local-only and tests assert this property.
- **No source mutation:** tests check that the original challenge input remains byte-for-byte unchanged.
- **Independent verification retained:** the existing verifier and Stage 7F evidence assessment decide whether the run can be labeled independently verified.
- **Honest objective status:** successful local report verification is explicitly not described as proof that a remote challenge or arbitrary broader goal is solved.
- **Safe presentation isolation:** exceptions raised by a progress callback do not change workflow authorization or verification.
- **Retry after decline:** the user can re-submit the same request; declining does not execute a step or poison the console-session duplicate filter.
- **Idempotent repeat after completion:** an already completed workflow is independently rechecked and returned without another approval or execution replay.
- **No replay of uncertain work:** active/interrupted/otherwise non-approvable workflows are surfaced for recovery review; the guided path never silently restarts them.

## 6. Validation

Validation was run on the connected Windows workspace using the project Python 3.12.10 virtual environment. All tests used controlled local fixtures; no live target, remote challenge or production environment was contacted.

| Validation | Result |
|---|---:|
| Dedicated Stage 7G guided workflow tests | **7 passed** |
| Full `tests_defensive` regression | **654 passed, 4 skipped, 102 subtests passed** |
| Full suite duration | **175.93 seconds** |
| Python compilation of touched implementation/test modules | Passed |
| `git diff --check` | Passed; Git emitted existing line-ending conversion warnings only |
| Trailing-whitespace scan of new/touched Stage 7G files | Passed |
| WSL agent startup, simplified help display and clean exit from the D: workspace | Passed |
| Ruff | Not run; Ruff is not installed in the active project virtual environment |

The seven new dedicated Stage 7G tests exercise:

1. Review summary and decline path; confirms the persisted workflow stays awaiting approval and every step remains pending.
2. A real guided static challenge-file analysis followed by independent verification; confirms progress events, no network/source mutation/supplied-code execution, an existing report file and unchanged source bytes.
3. A real guided Router Web firmware analysis with a controlled read-only `debugfs` fixture; confirms independent verification and completion of all three supervised steps without booting firmware.
4. An unsupported creation request; confirms that it is not prepared and no approval callback is invoked.
5. The full interactive console path; confirms novice-facing startup, a declined approval followed by successful resubmission of the same request, understandable step progress, and no goal/execution identifiers or approval token in console output.
6. Re-submission after successful completion; confirms the saved outcome is independently rechecked without asking for a second execution approval or starting another analysis step.
7. Re-submission while a prior step is still running; confirms the guided layer returns `needs_recovery_review`, makes no approval request, and leaves the prior step state unchanged rather than silently replaying it.

The full regression includes the new tests and the pre-existing intake, resolver, workflow, policy, supervisor, recovery, evidence, ARTEX, Router Web, static CTF, completion-assessment and console tests.

## 7. Explicit limitations and remaining Stage 7G work

This increment does **not** make MYTHIC a universal autonomous problem solver. It improves the guided operator journey around two workflows that already existed and were separately validated.

- **Only two guided profiles:** generic local CTF artifact triage and Router Web firmware analysis. Remote CTF sessions, ARTEX task creation, bug bounty workflows, arbitrary software builds and unsupported tasks are not run through this guided path.
- **Not universal solving:** static challenge-file triage and bounded encoding hypotheses may produce useful leads; they do not reliably solve every challenge. No representative unseen-task benchmark or broad specialist-solver evaluation is claimed here.
- **No universal objective verifier:** Stage 7F checks the registered local reports/evidence chain. A broader objective-specific success condition is still needed for each new task family.
- **Connected attachments:** direct ChatGPT attachment objects and cloud connector file IDs are not yet ingested directly by the local MYTHIC runtime. The current guided path expects resolvable local paths.
- **Cross-platform validation:** the full regression and both guided execution-profile tests ran in the connected Windows/Python 3.12 workspace. A separate WSL smoke test confirmed startup, simplified help and clean exit from `/mnt/d/MYTHIC-Workspace/MYTHIC`; a complete guided goal execution was not run under WSL, and native Linux parity is not claimed.
- **Universal lifecycle UX:** resumable task inbox, user-friendly cancellation/recovery for every adapter, clarification flows for genuinely ambiguous goals, and broader per-profile progress/deliverable views remain future work.
- **Sandbox and permission unification:** this increment relies on existing Stage 7C controls and does not claim that every MYTHIC execution surface has a single fully unified sandbox or permission-escalation system.

The next increments should extend the same novice-first contract to additional real, validated task profiles and objective-specific verifiers. They must not widen the guided allowlist merely because a task name or adapter manifest exists.

## 8. Workspace and publication state

The implementation, tests and documentation were changed in the local workspace only. No files were staged, no commit was created and no GitHub publication was performed. Existing staged `.gitmodules` and `integrations/ARTEX` entries, along with unrelated working-tree changes, were left untouched.

## 9. Subsequent profile extension and source-decoding correction (26 December 2026)

The two-profile count in this report describes the original Stage 7G implementation snapshot. The later Stage 7E Python project defensive-review increment added `python_project_static_review` to the same guided coordinator without changing the fixed Stage 7G titles or broadening execution authority beyond the registered local read-only profile. The current guided profile count is therefore **three**: CTF static-artifact review, Router Web firmware analysis and Python project static review. The Python path uses the same explicit plain-language approval summary and persisted preflight → analysis → independent-verification progress lifecycle.

A subsequent source-integrity audit found that Python files were being decoded as UTF-8 with replacement characters in both the intake dependency inspector and the AST scanner. Valid projects using a PEP 263 encoding cookie could be incorrectly treated as incomplete before capability resolution or parsed differently by later analysis. The shared strict Python source decoder now honors PEP 263 declarations and UTF-8 BOM consistently across both stages; undecodable input remains an explicit parse/coverage issue. See [Stage 7E source-encoding integrity report](STAGE_7E_PYTHON_SOURCE_ENCODING_INTEGRITY_REPORT.md) for implementation and regression evidence.
