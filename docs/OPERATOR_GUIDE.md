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

## Agent prompt

- `help` — console help.
- `status` — current service, provider and adapter readiness.
- `ask <question>` — ask the selected local model for an explanation or research plan.
- Enter a registered command such as `brain catalog`, `artex status` or `orchestrate adapter-catalog`.
- `exit` — leave the agent console.

Natural language without a command name is also sent to the model as a question. Unknown input is never executed as a system shell command. Recognized commands go through `mythic.py` and preserve all registered task/scope/approval checks.

## Command discovery

```bash
bash ./start-mythic.sh --help
bash ./start-mythic.sh brain --help
bash ./start-mythic.sh brain catalog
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
| `ctf_router_web_firmware_analysis` | Bounded executor | Local, read-only firmware analysis |

A task contract in the registry is not evidence that an adapter exists. Query `brain catalog` and `orchestrate adapter-catalog` before planning execution.

## Operational safeguards

- Model output is advisory. It cannot create or extend authorization.
- Review task class, inputs, target/scope, objective and approval digest.
- Use only registered adapter routes.
- Remote mutations are one-shot; reconcile uncertain outcomes rather than replaying.
- Verify outputs independently and preserve source references.
- Keep runtime data outside Git under `<MYTHIC_PRIVATE_DATA_DIR>`.
