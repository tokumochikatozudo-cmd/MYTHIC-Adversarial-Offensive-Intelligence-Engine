# Repository Map and Reproduction Guide

**Snapshot:** 23 December 2026  
**Default branch:** `main`  
**Purpose:** Help a new reader understand the repository as a connected system, reproduce the documented source snapshot, and distinguish verified implementation from planned or unavailable capability.

## Project authorship and ownership

**Project creator and owner:** `tokumochikatozudo-cmd` (GitHub).

MYTHIC is this creator's project. Project identity, direction, design decisions, implementation roadmap and release ownership are attributed solely to the project creator. No AI assistant is listed as a project creator, co-author or owner. Third-party components remain separately attributed to their upstream authors and maintainers; this project-level attribution does not claim authorship of upstream dependencies.

## Start here

1. Read the [project report and operator manual](../README.md).
2. Read the [architecture snapshot](../MYTHIC_ARCHITECTURE.md).
3. Read the [operator guide](OPERATOR_GUIDE.md).
4. Read the [task-class implementation table](../README.md#10-task-classes-and-implementation-status).
5. Read the [publication status ledger](PUBLICATION_STATUS_2026-12-23.md) before relying on milestone claims.
6. Read [security policy](../SECURITY.md), [contribution rules](../CONTRIBUTING.md), and [third-party notices](../THIRD_PARTY_NOTICES.md).

## Repository topology

```text
MYTHIC/
├── mythic.py                       CLI, agent console, command entry point
├── start-mythic.sh                 WSL-aware launcher
├── mythic_brain/                   First-party intelligence/control plane
│   ├── intake.py                   Bounded input/artifact intake
│   ├── policy.py                   Deterministic policy rules
│   ├── scope_gate.py               Scope and authorization boundary
│   ├── task_registry.py            Versioned task contracts/capabilities
│   ├── planning.py                 Non-authorizing plan construction
│   ├── unified_orchestrator.py     Workflow coordination
│   ├── adapter_dispatch.py         Static task-to-adapter dispatch
│   ├── workflow_runtime.py         Common execution lifecycle
│   ├── workflow_supervisor.py      Durable state, leases, cancellation, events
│   ├── artex_adapter.py            Typed external ARTEX boundary
│   ├── completion_verifier.py      Independent completion checks
│   ├── execution_telemetry.py      Boundary measurements
│   ├── verified_learning.py        Provenance-checked learning records
│   └── adaptive_runtime.py         Human-reviewed bounded runtime profiles
├── mythic_defense/                 Local static source-review subsystem
├── tests_defensive/                First-party regression suite (historical name)
├── integrations/ARTEX/             Pinned ARTEX Git submodule
├── OpenMythos/                     Pinned OpenMythos Git submodule
├── PentestGPT/                     Pinned PentestGPT Git submodule
├── patches/                        MYTHIC-specific OpenMythos patch
├── scripts/                        Patch/reproducibility helper scripts
├── docs/                           Operator, architecture, publication guidance
├── STAGE_*_REPORT.md               Point-in-time milestone engineering records
├── .github/workflows/ci.yml        Regression and full-history secret-scan gates
└── requirements-*.txt              Split dependency sets
```

This is a conceptual map, not an exhaustive file listing. Confirm exact module names against the checked-out commit.

## Architecture: who owns what?

| Concern | Owner | What it does | What it must not do |
|---|---|---|---|
| Operator interaction | `mythic.py` | Parses CLI/agent requests and presents status | Turn arbitrary natural language into shell execution |
| Intent advice | OpenMythos | Suggests a task interpretation/route | Grant permission or define executable adapters |
| Local reasoning | NariQ-compatible provider / Ollama fallback | Explains, classifies and helps plan | Override deterministic policy |
| Code review | PentestGPT integration | Read-only specialist source review | Become an unrestricted execution engine |
| Policy and scope | `policy.py`, `scope_gate.py`, `task_registry.py` | Validates contracts, capabilities, scope and constraints | Trust model-supplied permissions |
| Orchestration | `unified_orchestrator.py`, planning modules | Builds and coordinates registered work | Bypass approval or dispatch controls |
| Execution routing | `adapter_dispatch.py`, workflow runtime | Selects a statically registered adapter | Import arbitrary model-selected code |
| Durable lifecycle | `workflow_supervisor.py` | Persists state, leases, deadlines, cancellation and receipts | Blindly replay uncertain remote mutations |
| External work | ARTEX / exact-instance CTF adapters | Performs bounded, declared task execution | Certify its own output as independently verified |
| Evidence | intake, telemetry, ARTEX evidence modules | Preserves hashes, references and event records | Treat a hash as proof that an observation is true |
| Verification | `completion_verifier.py` and task-specific checks | Validates deliverables against contract and evidence | Claim broader correctness than the checks establish |
| Learning | `verified_learning.py`, `adaptive_runtime.py` | Records reviewed, bounded improvement candidates | Autonomously change scope, authority, credentials or policy |

### End-to-end control flow

```mermaid
flowchart TD
    A[Operator / CLI / Agent] --> B[Request normalization]
    B --> C[OpenMythos route advice + local model reasoning]
    C --> D[Deterministic task contract and scope validation]
    D --> E[Bounded intake and provenance]
    E --> F[Plan preview - not authorization]
    F --> G[Human review / approval]
    G --> H[Durable workflow supervisor]
    H --> I[Static adapter dispatcher]
    I --> J[ARTEX or registered local adapter]
    J --> K[Evidence and telemetry receipts]
    K --> L[Independent completion verifier]
    L --> M[Human outcome review]
    M --> N[Optional reviewed learning / runtime proposal]
```

**Critical rule:** model output is advisory; policy is deterministic; execution is adapter-bound; completion is independently verified. A declared task class is not necessarily executable. The task registry and adapter catalog are the operational source of truth.

## First-party modules and integration boundaries

- `mythic_brain/`: first-party control plane. It owns contracts, scope checks, dispatch, workflow supervision, evidence, verification and learning.
- `integrations/ARTEX/`: separate repository, pinned as a Git submodule. ARTEX remains an external execution service with its own authorization and runtime controls.
- `OpenMythos/`: separate upstream repository, pinned as a submodule. MYTHIC-specific modifications are maintained as a patch under `patches/`, not as rewritten upstream history.
- `PentestGPT/`: separate upstream repository, pinned as a submodule; its role in MYTHIC is a read-only review integration.
- `tests_defensive/`: first-party automated tests. The directory name is historical and does not imply the entire product is a defensive scanner.
- `mythic_defense/`: local source-review logic. Treat results as leads requiring contextual verification.

Submodule URLs and pins are in `.gitmodules` and the Git tree. Submodules are not ordinary copied source folders; they are references to specific commits in separate repositories.

## Branch inventory observed on 23 December 2026

| Branch | Purpose / status |
|---|---|
| `main` | Default published snapshot. Contains the current integrated project source and documentation through Stage 6F plus operator/publication integration. |
| `dependabot/pip/numpy-2.5.5` | Automated dependency-update branch; review its dependency diff and CI before merge. |
| `dependabot/pip/torch-2.16.0` | Automated dependency-update branch; review compatibility, especially model/runtime constraints, before merge. |
| `dependabot/pip/transformers-5.27.1` | Automated dependency-update branch; review compatibility and CI before merge. |
| `docs/repository-map-publication-clarity` | Merged historical branch for PR #4; its changes are included in `main`. Do not treat it as an outstanding review branch. |
| `docs/chronology-publication-record-correction` | Merged historical branch for PR #5; its changes are included in `main`. |

Do not treat a branch name as proof that it is current or safe to merge. Inspect its base, commit diff, submodule gitlinks and CI result. Avoid force-pushing `main`; use a reviewable PR and retain branch history.

## Clean clone and submodule initialization

```bash
git clone https://github.com/tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine.git
cd MYTHIC-Adversarial-Offensive-Intelligence-Engine
git submodule update --init --recursive
git submodule status
```

The `git submodule status` output should match the pins recorded in the repository. A recursive clone is essential: a normal clone without submodule initialization leaves the three integration directories unpopulated.

## Local environment setup

Use Python 3.12. Keep private runtime data outside the checkout.

### Windows PowerShell

```powershell
Set-Location '<MYTHIC_REPOSITORY_ROOT>'
py -3.12 -m venv .venv
$python = '.\.venv\Scripts\python.exe'
& $python -m pip install --upgrade pip
& $python -m pip install -r .\requirements-mythic-dev.txt
& $python .\scripts\apply_openmythos_local_patch.py
$env:PYTHONPATH = "$PWD;$PWD\OpenMythos"
$env:MYTHIC_DATA_DIR = (Join-Path $env:LOCALAPPDATA 'MYTHIC\private')
& $python .\mythic.py --help
& $python .\mythic.py status
& $python .\mythic.py agent
```

### Ubuntu / WSL

```bash
cd /path/to/MYTHIC
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-mythic-dev.txt
python scripts/apply_openmythos_local_patch.py
export PYTHONPATH="$PWD:$PWD/OpenMythos"
export MYTHIC_DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/mythic/private"
python mythic.py --help
python mythic.py status
python mythic.py agent
```

For the project-specific Windows/WSL launcher, see [Operator Guide](OPERATOR_GUIDE.md). The actual launcher chooses a compatible Python runtime; do not assume that every system Python installation has all optional dependencies.

## Reproducibility and validation

From the repository root:

```bash
python -m compileall -q mythic.py mythic_brain mythic_defense tests_defensive
python -m pytest tests_defensive -q
git diff --check
git submodule status
```

The current CI workflow also performs targeted first-party Ruff checks and a full-history Gitleaks scan. See [CI workflow](../.github/workflows/ci.yml). A green CI run establishes that the checked workflow passed on that commit; it does not establish live ARTEX authorization, live CTF validity, model reasoning quality or production deployment.

## Data and secrets

- Keep databases, run records, telemetry, reports, challenge archives, firmware and model weights outside Git.
- Use placeholders for hostnames, targets, tokens, account IDs and approval material in documentation.
- Store service credentials in an OS-backed credential store; do not commit them, paste them into shell history or embed them in environment examples.
- Rotate credentials exposed in chat, issues, logs or source.
- Preserve upstream submodule licenses and notices.
- The repository currently has no root `LICENSE`; public visibility does not grant blanket rights to reuse first-party code. Review third-party notices separately.

## What a reader must not assume

1. The project is not an AGI and does not claim universal autonomous penetration-testing ability.
2. A model response or route classification is not authorization.
3. A task contract may be planner-only or contract-only; check the implementation state table.
4. ARTEX health does not prove that a specific write operation is authorized.
5. Passing regression tests does not prove live target validation or production readiness.
6. SHA-256 digests and event chains establish integrity relationships, not source truth or non-repudiation.
7. Learning/adaptation modules do not establish empirical improvement without a verified cohort and measured comparison.
8. The 23 December public snapshot does not include every later local milestone discussed in project conversations. See the [publication ledger](PUBLICATION_STATUS_2026-12-23.md).

## Related documentation

- [Chronological development changelog](CHANGELOG.md)
- [Project report and operator manual](../README.md)
- [Architecture snapshot](../MYTHIC_ARCHITECTURE.md)
- [ARTEX integration](../ARTEX_INTEGRATION.md)
- [Workspace layout](WORKSPACE_LAYOUT.md)
- [Local patches](LOCAL_PATCHES.md)
- [Publication checklist](development/github-publication-checklist.md)
- [Security baseline](development/repository-security-baseline.md)
- [Security policy](../SECURITY.md)
- [Contribution guide](../CONTRIBUTING.md)
