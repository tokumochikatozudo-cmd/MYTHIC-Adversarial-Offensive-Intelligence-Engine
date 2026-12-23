# MYTHIC — Adversarial Offensive Intelligence Engine | Operator Cheat Sheet

**Workspace:** `<MYTHIC_REPOSITORY_ROOT>`
**Private data:** `<MYTHIC_PRIVATE_DATA_DIR>`
**Full manual:** [README.md](README.md)
**Competition brief:** [docs/COMPETITION_PUBLICATION.md](docs/COMPETITION_PUBLICATION.md)

## Start

Recommended: double-click `<MYTHIC_WORKSPACE_ROOT>\Open-MYTHIC-Workspace.bat`. It opens WSL and enters the interactive agent console.

Ubuntu WSL:

```bash
cd /mnt/d/MYTHIC-Workspace/MYTHIC
bash ./start-mythic.sh agent
```

PowerShell:

```powershell
Set-Location '<MYTHIC_REPOSITORY_ROOT>'
$env:MYTHIC_DATA_DIR = '<MYTHIC_PRIVATE_DATA_DIR>'
py -3.12 .\mythic.py agent
```

## Agent console

```text
help
status
ask Explain MYTHIC's independent verification flow.
brain catalog
artex status
orchestrate adapter-catalog
ctf --help
exit
```

Natural-language text is routed to the local model. Registered MYTHIC commands are dispatched through the normal CLI handlers. The agent does not execute arbitrary shell commands.

## Copy/paste commands for WSL

```bash
bash ./start-mythic.sh status
bash ./start-mythic.sh --help
bash ./start-mythic.sh brain status
bash ./start-mythic.sh brain catalog
bash ./start-mythic.sh orchestrate adapter-catalog
bash ./start-mythic.sh artex status
bash ./start-mythic.sh artex overview
bash ./start-mythic.sh orchestrate --help
bash ./start-mythic.sh ctf --help
```

## Main operator workflows (PowerShell)

```powershell
py -3.12 .\mythic.py assess --help
py -3.12 .\mythic.py brain intake --help
py -3.12 .\mythic.py brain plan --help
py -3.12 .\mythic.py brain review --help
py -3.12 .\mythic.py artex status
py -3.12 .\mythic.py orchestrate adapter-catalog
py -3.12 .\mythic.py orchestrate workflow-show --help
py -3.12 .\mythic.py orchestrate workflow-run-universal --help
py -3.12 .\mythic.py ctf --help
```

## Execution principles

A registered task class does not necessarily have an executor. Inspect `brain catalog` and `orchestrate adapter-catalog`. Review the exact plan, scope, task contract and approval digest before execution. Interrupted remote mutations require reconciliation, not blind retry. Model output is advisory.

## Local model selection

Default provider selection prefers live NariQ, then an already-installed Ollama model (`qwen3.5:2b` currently validated). It does not download a model or start a second service. Check `brain status` for current readiness and actual inference latency.

## Publication

The OpenMythos local patch lives in `patches/openmythos-local.patch`; run `scripts/apply_openmythos_local_patch.py` after cloning recursively. No root LICENSE is added for this personal competition project. Third-party submodule licensing remains upstream. Never publish `private/`, model weights, databases, logs, credentials or case records.
