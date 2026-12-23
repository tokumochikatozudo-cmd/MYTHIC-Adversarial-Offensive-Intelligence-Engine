# Contributing to MYTHIC — Adversarial Offensive Intelligence Engine

MYTHIC is an independently developed AI-assisted security research project. Contributions should improve reproducibility, inspectability, evidence quality and the reliability of governed workflows.

## Development setup

Work from the repository root. Use Python 3.12 and initialize the pinned submodules:

```powershell
git submodule update --init --recursive
py -3.12 -m venv .venv
$python = '.\.venv\Scripts\python.exe'
& $python -m pip install --upgrade pip
& $python -m pip install -r .\requirements-mythic-dev.txt
& $python .\scripts\apply_openmythos_local_patch.py
$env:PYTHONPATH = "$PWD;$PWD\OpenMythos"
$env:MYTHIC_DATA_DIR = (Join-Path $env:LOCALAPPDATA 'MYTHIC\private')
```

From Ubuntu/WSL:

```bash
git submodule update --init --recursive
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-mythic-dev.txt
python scripts/apply_openmythos_local_patch.py
export PYTHONPATH="$PWD:$PWD/OpenMythos"
export MYTHIC_DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/mythic/private"
```

OpenMythos router dependencies and PentestGPT reviewer dependencies are optional and declared separately. Do not merge their large or incompatible dependency stacks into the root environment. Model weights, external services and challenge environments are not downloaded or provisioned by this development setup.

The `tests_defensive/` and `mythic_defense/` names are historical implementation identifiers. They do not change the project's stated focus on authorized security research and adversarial workflow orchestration.

## Engineering requirements

- Add capabilities through the static task registry; never accept model-provided import paths, shell commands, permissions or endpoint scope.
- Bind workflows to immutable task contracts, exact inputs, source hashes and registered adapter versions.
- Keep remote mutations at-most-once and independently verifiable. Local read-only work must not inherit remote authorization.
- Preserve partial results and explicit failure states. Never translate timeouts, missing tools or incomplete evidence into success.
- Add focused regression tests for success, invalid input, scope mismatch, interrupted work and fail-closed paths.
- Keep runtime databases, private challenge artifacts, firmware, flags, logs, secrets and generated reports outside the repository.
- Distinguish implemented adapters from planner-only and contract-only task classes in documentation and status output.
- Update architecture and research documentation when changing a component boundary, trust state, capability or workflow contract.

## OpenMythos local patch

The MYTHIC-specific OpenMythos changes are maintained in `patches/openmythos-local.patch`. The upstream submodule pin and history are preserved.

```powershell
py -3.12 .\scripts\apply_openmythos_local_patch.py
git -C .\OpenMythos diff --check
```

The patch script is idempotent and refuses an unexpected submodule state. CI applies the patch after recursive checkout. See `docs/LOCAL_PATCHES.md` before modifying it.

## Validation

Run the complete MYTHIC regression suite, targeted first-party Ruff checks, Python compilation, the OpenMythos submodule tests and `git diff --check`. Exact validation steps and limitations are documented in `docs/development/github-publication-checklist.md`.

Live model inference, ARTEX write authority, remote challenge sessions, firmware boot and production deployment are not assumed to be CI tests. Report live validation separately from unit and regression results.

## Research and scope quality

Only assess systems, challenge instances and environments that you own or are explicitly authorized to test. Every execution-capable task class must declare its scope, capability effects, approval requirements, resource limits, evidence outputs and independent verifier. Do not add arbitrary-shell or unscoped target behavior as a shortcut around those contracts.

## Pull requests and research contributions

Describe the research question, architecture component, task contract, scope boundary, capabilities, adapter lifecycle, verifier, evidence persistence, tests, local patch changes and live-validation gaps. Do not include challenge flags, live endpoints, private archives, credentials or operator-specific approval material.
