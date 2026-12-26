# MYTHIC — Adversarial Offensive Intelligence Engine | Operator Guide

MYTHIC provides an interactive local adversarial-intelligence console and a CLI over its registered task catalog. The same parser, policy, approvals, workflow supervisor and verifier are used by interactive and non-interactive commands.

## Start directly

Double-click `<MYTHIC_WORKSPACE_ROOT>\Open-MYTHIC-Workspace.bat` to open Ubuntu WSL, show component readiness and enter the agent console.

From WSL:

```bash
cd /mnt/d/MYTHIC-Workspace/MYTHIC
bash ./start-mythic.sh agent
```

From PowerShell:

```powershell
Set-Location '<MYTHIC_REPOSITORY_ROOT>'
$env:MYTHIC_DATA_DIR = '<MYTHIC_PRIVATE_DATA_DIR>'
py -3.12 .\mythic.py agent
```

## Agent prompt and goal intake

- `help` — console help.
- `status` — current service, provider and adapter readiness.
- `ask <question>` — ask the selected local model for an explanation or general guidance.
- Describe the result you need in ordinary language. When the task depends on supplied material, include the local file or folder path. You do not need to know a task name, adapter, workflow ID or command.
- `exit` — leave the agent console.

MYTHIC is designed for a first-time operator. The normal interaction is to say what result is needed and point to the relevant local file/folder. MYTHIC records the goal, resolves safe and bounded local inputs, preserves their hashes, and checks the real task/adapter registry. It then does one of two things: (1) for one of its supported local profiles, explain the exact files, actions, limits and safety boundaries, ask for an explicit `YES`, and manage the approved workflow while showing understandable progress; or (2) explain in ordinary language why the task cannot currently be run and what is missing. Internal goal IDs, resolution IDs, execution IDs and approval codes are not part of the normal interaction.

General questions should use `ask`. Unknown input is never executed as a system shell command. Registered commands go through `mythic.py` and preserve all task/scope/approval checks.

Example work requests:

```text
Review the project in "D:\Work\Example Project" and explain the failing tests.
Analyze the challenge archive "D:\Downloads\challenge bundle.zip".
Build a small offline parser for this log format.
```

The currently guided execution path supports three Stage 7C profiles: generic CTF static-artifact analysis, Router Web firmware analysis, and offline Python project defensive review. All three are local and read-only. The console creates the durable workflow internally, shows the proposed work, and asks the operator to type `YES`. Any other response declines and starts no step. After approval, MYTHIC manages preflight, analysis and independent verification without asking the operator to copy internal IDs or approval codes. The supplied files are not executed and no target/network operation is performed. The Python profile scans preserved `.py` source blobs with four fixed AST rules and records file/line evidence plus coverage limits. Its matches are not confirmed vulnerabilities; every match requires human review. It never imports or executes project code or installs dependencies. A missing dependency manifest or undeclared Python import is shown as an advisory only for this source-only review; other intake issues remain blocking. A verified local report does not prove that a broader challenge or project objective is solved. Remote CTF and ARTEX adapters are not in the Stage 7C guided allowlist. Direct ChatGPT attachment objects and cloud-connector file IDs are not yet converted into MYTHIC-local paths; use an explicitly connected local workspace path. See [Stage 7A report](../STAGE_7A_UNIVERSAL_GOAL_INTERFACE_REPORT.md), [Stage 7B report](../STAGE_7B_DETERMINISTIC_CAPABILITY_RESOLUTION_REPORT.md), [Stage 7C report](../STAGE_7C_LOCAL_READ_ONLY_GOAL_EXECUTION_REPORT.md), and [Stage 7E Python project review report](../STAGE_7E_PYTHON_PROJECT_REVIEW_REPORT.md).

Stage 7D adds bounded cancellation and recovery for the registered local-only workflows, including the Python review profile. A cancellation receipt reports whether any step is still running; cancellation is a cooperative request, not a process-kill signal. Before `goal recover`, the operator must attest that the prior MYTHIC worker has stopped. Recovery may reconcile a preserved report only after independent re-verification, restore a missing handoff from a valid step receipt, or schedule an idempotent read-only retry with supervisor backoff. It never starts a retry; advanced `goal run` remains a separate, approval-gated command. If evidence is missing, mismatched or ambiguous, MYTHIC stops for manual reconciliation. See [Stage 7D report](../STAGE_7D_SECURE_AUTONOMY_AND_RECOVERY_REPORT.md) and [Stage 7E Python project review report](../STAGE_7E_PYTHON_PROJECT_REVIEW_REPORT.md).

The Stage 7E version-2 CTF static-artifact adapter adds bounded offline text-encoding hypotheses for Base64/Base32/hex/URL-percent/binary/Morse/Caesar/ROT13 and two-step pipelines. It binds each hypothesis to preserved source offsets and hashes, redacts flag-like and secret-like values from previews, and independently reproduces the analysis report. These are hypotheses for further review, not proof that a challenge is solved. No supplied code is executed, no decoded output is written as a file, and no remote target is contacted. See [Stage 7E report](../STAGE_7E_OFFLINE_TEXT_ENCODING_ANALYSIS_REPORT.md).

Stage 7F strengthens the final status returned by `goal run` and `goal execution-show`. MYTHIC now checks every step receipt, the verifier-to-analysis report digest, all three typed component handoffs, the current operator approval and the supervisor's event-chain integrity before labeling a local workflow independently verified. A repeated run returns `already_completed_independently_verified` only when the evidence still passes; otherwise it returns `completed_unverified` and does not silently replay the analysis. Even a verified local report does not establish that a challenge or external objective is solved. See [Stage 7F report](../STAGE_7F_UNIFIED_COMPLETION_ASSESSMENT_REPORT.md).

Stage 7G removes the remaining manual orchestration for these supported profiles. The ordinary operator gives one natural-language request and a relevant path; MYTHIC handles the goal/resolution/execution bindings, displays a plain-language approval summary, and reports real step progress. If the person declines, no step begins. Unsupported work gets a truthful explanation rather than a fabricated completion. The `goal show/resolve/prepare/run/execution-show/cancel/recover` commands remain available as advanced diagnostic and recovery tools, but they are not required for the ordinary supported-task path. See [canonical Stage 7 roadmap](../STAGE_7_ROADMAP.md) and [Stage 7G report](../STAGE_7G_USER_EXPERIENCE_RELIABILITY_REPORT.md).

## Advanced workflow diagnostics (optional)

These commands are intended for troubleshooting, explicit recovery or operator-led inspection; ordinary guided use does not require them:

- `goal show <goal_id>` / `goal resolve <goal_id>` / `goal resolution-show <resolution_id>` — inspect and revalidate goal/capability records.
- `goal prepare <goal_id>` — explicitly prepare an awaiting-approval workflow.
- `goal run <execution_id> --approval-code <code> --confirm-local-read-only` — run a prepared local-only workflow.
- `goal execution-show <execution_id>` — inspect durable state and verification.
- `goal cancel <execution_id> --reason <text>` / `goal recover <execution_id> --note <text> --confirm-previous-process-stopped` — bounded cancellation and recovery.

Optional subsystem shortcuts such as `brain catalog`, `artex status`, `orchestrate adapter-catalog` and `ctf --help` are intended for an operator who wants technical diagnostics. They are not part of the ordinary task-submission path.

## Command discovery

```bash
bash ./start-mythic.sh --help
bash ./start-mythic.sh brain --help
bash ./start-mythic.sh brain catalog
bash ./start-mythic.sh goal --help
bash ./start-mythic.sh artex --help
bash ./start-mythic.sh orchestrate --help
bash ./start-mythic.sh orchestrate adapter-catalog
bash ./start-mythic.sh ctf --help
```

PowerShell uses `py -3.12 .\mythic.py ...`; Ubuntu WSL uses `bash ./start-mythic.sh ...`. The startup greeting detects the shell and prints the matching form.

## Runtime model

The default local model provider policy prefers NariQ if its loopback service is genuinely serving a model, and otherwise selects an already-installed Ollama model. The validated local fallback is `qwen3.5:2b`. No weights are downloaded and no duplicate inference server is started automatically. A missing backend remains an explicit unavailable state.

## Workflow catalogue

| Class | Current status | Scope |
|---|---|---|
| `local_artifact_review` | Planner only | Local supplied artifacts |
| `ctf_artifact_analysis` | Contract only | Supplied CTF files/rules, no target interaction |
| `bug_bounty_scope_review` | Contract only | Supplied program policy/scope documents |
| `service_inventory` | Bounded executor | One authorized private lab host |
| `ctf_dynamic_paths_execution` | Bounded executor | One exact spawned CTF instance/session |
| `ctf_crypto_blessed_execution` | Bounded executor | One exact spawned CTF instance/session |
| `ctf_tunnelmadness_execution` | Bounded executor | Registered specialist workflow; not in guided local-only allowlist |
| `ctf_static_artifact_review` | Bounded local read-only executor | Preserved CTF artifacts; format triage and bounded text-encoding hypotheses |
| `ctf_router_web_firmware_analysis` | Bounded executor | Local, read-only firmware analysis |
| `python_project_static_review` | Bounded local read-only executor | Preserved Python source only; fixed AST pattern checks, independent report reproduction and human review |

A task contract in the registry is not evidence that an adapter exists. Seven task classes currently have bounded adapter bindings, but only the three local read-only profiles (CTF static-artifact review, Router Web firmware analysis and Python project defensive review) are admitted to the novice-first Stage 7 guided path. Query `brain catalog` and `orchestrate adapter-catalog` before planning execution.

## Operational safeguards

- Model output is advisory. It cannot create or extend authorization.
- Review task class, inputs, target/scope, objective and approval digest.
- Use only registered adapter routes.
- Remote mutations are one-shot; reconcile uncertain outcomes rather than replaying.
- Verify outputs independently and preserve source references.
- Keep runtime data outside Git under `<MYTHIC_PRIVATE_DATA_DIR>`.

## Python source encoding and coverage

The Python project review and intake dependency inspection share one strict source decoder. It honors PEP 263 encoding declarations and a UTF-8 BOM. An invalid or unknown encoding is recorded as an explicit parse/coverage issue; MYTHIC does not replace undecodable bytes and then analyze altered source text. Findings remain static pattern observations that require human review. See the [Python review implementation report](../STAGE_7E_PYTHON_PROJECT_REVIEW_REPORT.md) and [source-encoding integrity report](../STAGE_7E_PYTHON_SOURCE_ENCODING_INTEGRITY_REPORT.md).
