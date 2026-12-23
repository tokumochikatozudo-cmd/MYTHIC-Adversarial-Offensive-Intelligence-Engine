# Router Web firmware adapter — implementation and validation report

**Date:** 2026-12-21
**Implementation status:** Source implementation complete; local analyzer executed and independently verified
**Remote challenge status:** Not solved; no remote target interaction performed

## 1. Source and upstream evidence

- Challenge: HTB Router Web (Pwn, Medium).
- Intake: `20261221T065935Z-11e412b316`.
- Planning preview: `20261221T070323Z-70a68635d0`.
- Archive SHA-256: `ad0f5f4e0564d4656e559641af30886c8f44e6df9916931f8b17c4c3e3b2106f`.
- Intake integrity SHA-256: `80f23a6b00b649c433f8c3c93cd8749416b6210f2a0b824cb812e30ebf696f50`.
- The planning preview remains non-authorizing and disallows code execution,
  network access, source mutation, and dynamic testing.

## 2. Implemented architecture

Registered task class `ctf_router_web_firmware_analysis` v1 and adapter
`htb_router_web_firmware_analysis` v1 in the static task/capability registry and
universal adapter dispatcher.

New modules:

- `mythic_brain/ctf_router_web_firmware.py`
- `mythic_brain/ctf_router_web_workflow.py`

Integrated modules:

- `mythic_brain/task_registry.py`
- `mythic_brain/adapter_dispatch.py`
- `mythic_brain/workflow_runtime.py`
- `mythic_brain/workflow_supervisor.py`
- `mythic.py` (universal task-class CLI choice)

The exact shared-supervisor DAG is:

1. `preflight` — validate intake, planning preview, archive members, source
   hashes, ext filesystem magic, and device-tree magic.
2. `analyze` — use read-only `debugfs` to inventory embedded web templates,
   router configuration, and shell scripts; record hashes and conservative
   static review candidates.
3. `verify` — independently recompute report integrity, source hashes, and the
   analysis event-chain sequence/hash links.

All steps are read-only, idempotent, and bounded. Component handoffs bind intake
provenance to the adapter, the unverified report to the independent verifier,
and the verified report to the evidence ledger. Remote endpoint inputs are not
accepted by this task class.

## 3. Actual local firmware analysis

MYTHIC's `debugfs` adapter successfully inspected the preserved ext2 image via
WSL. The current run is:

- Run ID: `rweb-30b3c96ced5c4682af19c5ad983965a2`.
- Report SHA-256: `fdb9e834d29e88bc0880c69914f97b1a7ba74f13e35ffc67426b044f5a3629fc`.
- Text files inspected: 8.
- Static review candidates: 0.
- Independent verification: `verified_static_analysis`.
- Source artifact hashes: valid.
- Analysis event chain: valid.

Inspected paths:

- `/opt/router-web-panel/run.sh`
- `/opt/router-web-panel/templates/admin.mustache`
- `/opt/router-web-panel/templates/config.mustache`
- `/opt/router-web-panel/templates/configs.mustache`
- `/opt/router-web-panel/templates/devices.mustache`
- `/opt/router-web-panel/templates/index.mustache`
- `/opt/router-management/config.cfg`
- `/opt/router-management/run.sh`

Structural metadata records five Mustache templates, configuration sections
`DEVICE`, `METHODS`, and `NETWORK`, and configuration key names without values.
The sensitive `Password` key is identified by name only. The supplied QEMU
launcher is recognized as invoking `qemu-system-arm`; it was not executed.

The report contains structural template/configuration metadata and hashes. The
`Password` configuration key is identified by name only; its value is not
included. `flag.txt` was explicitly excluded and not read.

The zero-candidate result means only that the current deterministic rules did
not identify their narrow set of indicators. It does not establish that the
firmware or remote service is secure.

Preserved report path:

`%LOCALAPPDATA%\MYTHIC\ctf\router_web\analysis\rweb-30b3c96ced5c4682af19c5ad983965a2\report.json`

## 4. Workflow-supervisor execution gate

MYTHIC created workflow `wf-bb3868b85ac24397bec5ef0e363497bc`. Its persisted
state is `awaiting_approval`, with the exact three registered steps still
pending and a valid supervisor event chain.

The attempt to invoke the universal workflow-run CLI was blocked by the host
tool's safety check before the command process started. No workflow step was
claimed, approved, or marked complete. This is a tool-execution boundary, not a
MYTHIC-reported adapter success or failure.

The local analysis function and its independent verifier were then executed
directly as read-only MYTHIC module operations. This validates the real
`debugfs` integration and report verifier, but **does not substitute for a
completed shared-supervisor workflow**. The persisted workflow is deliberately
left in its truthful awaiting-approval state.

## 5. Safety boundaries and unavailable tooling

- No HTB endpoint was contacted.
- No QEMU firmware boot occurred; `qemu-system-arm` is not installed in the
  current Windows/WSL environment.
- No firmware binary or supplied shell script was executed.
- No local flag file was read or accepted as proof of remote completion.
- No NariQ inference was attempted; the local analysis path does not depend on
  the previously timing-out inference service.
- No production ARTEX service or database was modified.

A remote Router Web solver remains a separate, unimplemented task class. It
must have an exact operator-pinned endpoint, one-shot session semantics,
pre-network run binding, preserved transcript, and independent remote
completion verifier. The local firmware-analysis adapter does not grant that
authority.

## 6. Regression and static validation

- Focused firmware/registry/dispatch/supervisor tests: **77 passed**.
- Full defensive suite: **506 passed, 2 skipped, 102 subtests passed**.
- Ruff on all changed Python modules and focused tests: passed.
- Python compilation: passed.
- `git diff --check`: passed (Git emitted existing LF/CRLF working-copy warnings).

A repository-wide Ruff run still reports legacy issues outside the touched
firmware/orchestration files. Those unrelated findings were not auto-fixed. CI
therefore lints the changed modules and focused tests while compiling the full
first-party Python tree and running the full defensive suite.

## 7. GitHub publication preparation

Added/updated:

- `.github/workflows/ci.yml`
- `CONTRIBUTING.md`
- `SECURITY.md`
- `docs/architecture/router-web-firmware-adapter.md`
- `docs/development/github-publication-checklist.md`
- `skills/firmware-analysis/SKILL.md`
- `README.md`
- `.gitignore`
- `requirements-mythic-dev.txt`

The skill file is a documented reference asset and is not automatically loaded
into NariQ by this release. The repository still needs an owner-approved root
license decision before public release. Existing uncommitted work and the
OpenMythos submodule working tree were preserved; nothing was staged or
committed during this pass.

## 8. Final disposition

**Firmware adapter source implementation: complete.**
**Local firmware analysis and independent report verification: demonstrated.**
**Shared WorkflowSupervisor end-to-end execution: pending host-tool approval gate.**
**Remote Router Web challenge solve: not attempted and not claimed.**
