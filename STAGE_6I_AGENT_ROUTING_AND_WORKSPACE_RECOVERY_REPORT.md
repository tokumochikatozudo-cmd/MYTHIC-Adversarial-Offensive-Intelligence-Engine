# Stage 6I ? Agent Routing, Capability Truth, and Workspace Recovery

**Date:** 2026-12-24

**Status:** Implemented; focused regression validated; full defensive suite has one pre-existing adaptive-runtime fixture migration blocker

**Canonical workspace:** `D:\MYTHIC-Workspace\MYTHIC`

**Private data:** `D:\MYTHIC-Workspace\private`

**Project attribution:** Creator and ownership remain solely with the project owner/operator.

## 1. Executive result

Stage 6I addresses the two operational failures that made a new local HTB Pwn request fall through to an inaccurate model refusal, and the Windows-to-WSL startup sequence that could not find the canonical D: workspace.

The D: workspace is now the explicitly documented canonical project location. Ubuntu WSL automatically mounts D: at `/mnt/d` after restart. The Windows workspace launcher validates the repo and repairs a missing mount before opening the interactive agent. The `START_INTERACTIVE.bat` and `STATUS.bat` wrappers use MYTHIC's validated project-local Python 3.12 environment.

The agent's advisory prompt now receives the actual deterministic adapter catalog and explicitly distinguishes the model's lack of direct shell/socket invocation from the host's narrow, registered adapter capabilities. Local CTF artifact-analysis requests with an explicit path no longer require the operator to know the words `offline` or `static`. An unambiguous extensionless artifact basename can resolve to a sibling `.zip`; safe, bounded ZIP children are inspected in memory, never extracted to disk or executed.

A separate, real ARTEX full-runtime completion bug was uncovered during whole-suite validation and corrected: the completion report's normalized asset-scope digest was being compared to the supervisor's broader task-contract-scope digest. The supervisor now validates the report against the exact target already pinned in the immutable dispatch binding.

## 2. Root causes

### 2.1 Model capability confusion

The interactive Qwen prompt correctly prohibited model-selected shell/tool execution, but phrased that restriction as though it meant MYTHIC itself lacked filesystem or network capabilities. It also lacked an authoritative current adapter catalog in the model context. This allowed a general refusal to replace a precise statement about which registered capability was missing or available.

### 2.2 Challenge routing depended on operator vocabulary

The generic CTF static-review router required explicit `offline`, `static`, or equivalent wording in addition to the challenge name, analysis action, and local file path. The Void request did not include that vocabulary, so it bypassed the deterministic review workflow and reached the model advisory path.

### 2.3 Artifact path mismatch

The request referred to `pwn_void`, while Downloads contained `pwn_void.zip`. Intake did not resolve that single conventional archive sibling.

### 2.4 Missing D: mount at startup

The Windows launcher and manual shell instructions assumed `/mnt/d` was mounted. WSL can create the mount directory without mounting the Windows volume, so `cd /mnt/d/...` failed even though the project existed on D:.

### 2.5 ARTEX completion scope digest mismatch

The supervisor stored a digest for the complete task-contract scope. The independent completion verifier calculated a digest for the narrower normalized ARTEX asset scope (`[{"kind":"ip","value":target}]`). Comparing those two representations always failed in the full-runtime completion path even when the dispatch receipt and target were correct.

## 3. Implementation

### 3.1 Deterministic agent capability context

`mythic.py` now loads `adapter_dispatch.adapter_catalog()` before invoking the local advisory model. It supplies task-class ID, adapter ID, validation status, scope kind, and capability IDs as read-only facts. The system prompt states that model-level limitations must not be generalized into false host-level claims. Model output remains advisory and cannot select adapters, expand scope, or authorize execution.

### 3.2 Generic local CTF first-stage routing

`mythic_brain/agent_task_router.py` now routes an explicit CTF local-artifact analysis request without requiring the words `offline` or `static`. It recognizes solve/analyze/inspect/reverse-engineer actions, resolves only one unambiguous `.zip` sibling when the exact extensionless path is missing, and keeps local-only scope. Any endpoint mentioned in the same request is not copied into the local analysis contract.

The generic route is a reusable intake and metadata-triage adapter, not an arbitrary binary exploit engine. It does not perform disassembly/decompilation, construct exploits, execute challenge artifacts, connect to remote targets, or retrieve flags. Unsupported active challenge profiles must be reported as missing registered capability, not as a false claim that the entire host has no filesystem or network access.

### 3.3 Bounded archive-member analysis

`mythic_brain/ctf_static_artifacts.py` now reads safe ZIP members in memory under these limits:

- At most 64 members are analyzed per archive.
- At most 2 MiB is read from any one member.
- At most 8 MiB of member data is read across the analysis request.
- Absolute paths, traversal paths, symlinks, encrypted entries, directories, oversized entries, and malformed/CRC-failing members are skipped.
- No member is extracted to disk, no artifact is executed, and no network access is performed.

Supported metadata readers identify formats including ELF, PE, PCAP/PCAPNG, PDF, nested ZIP, gzip, SQLite, PNG, and JPEG. Each analyzed member receives its own SHA-256, bounded metadata, and evidence reference.

### 3.4 ARTEX verifier binding correction

`WorkflowSupervisor.record_completion_verification()` now verifies that the bound dispatch target equals the immutable contract target and recomputes the verifier's normalized single-IP scope hash from that exact bound target. It no longer compares hashes of two different scope schemas. The check still requires the completed workflow, `service_inventory` task class, succeeded dispatch step, exact dispatch-plan binding, approval digest, and one successful dispatch receipt.

### 3.5 Startup and workspace organization

- `/etc/wsl.conf` now enables automounting under `/mnt/` with metadata options; the change survived a real WSL shutdown/restart.
- `D:\MYTHIC-Workspace\Open-MYTHIC-Workspace.bat` verifies the project, mounts D: if needed, checks the canonical WSL project paths, then starts the WSL agent in the D: project with the private data directory set.
- `START_INTERACTIVE.bat` and `STATUS.bat` use `OpenMythos\.venv\Scripts\python.exe` instead of relying on a machine-global `py` selection.
- `D:\MYTHIC-Workspace\README.md` documents PowerShell, WSL manual-recovery, and preferred launcher paths.
- `MYTHIC\README.md` documents the generic CTF triage boundary and the D: runtime environment.
- Pre-change copies of touched files are stored in `D:\MYTHIC-Workspace\private\change_backups\stage-6i-20261224`.

## 4. Verification evidence

| Check | Result |
|---|---:|
| WSL shutdown/restart then D: automount | **Passed** |
| Canonical `start-mythic.sh` and `mythic.py` visible under `/mnt/d` | **Passed** |
| `bash ./start-mythic.sh status` | **Exit 0; model, OpenMythos, PentestGPT, and ARTEX healthy** |
| WSL interactive agent start/exit smoke test | **Exit 0** |
| Direct Windows project-venv `mythic.py status` | **Exit 0** |
| Focused CTF, agent, dispatch, and supervisor tests | **122 passed** |
| Changed Python compilation | **Passed** |
| Ruff `E4,E7,E9,F` on touched Python modules/tests | **All checks passed** |
| Full `tests_defensive` suite | **539 passed, 2 skipped, 18 failed; 102 subtests passed** |

### Remaining full-suite blocker

All 18 failures are in `tests_defensive/test_adaptive_runtime.py`. That test module still uses an older benchmark fixture format with caller-supplied task IDs, synthetic latency/error values, and unattested report files. The current production benchmark API deliberately accepts only case IDs, workflow IDs, and report digests, then derives performance/error metrics from an append-only verified telemetry ledger and completed workflow attestations. Its source-verification path also requires a real workflow event chain and a `completion_verification_recorded` event plus verified-completion evidence handoff.

This is a test-fixture migration gap, not a reason to weaken production verification or accept caller-supplied metrics. The 18 tests remain explicitly unresolved and the full suite is not claimed as green.

## 5. Operator startup commands

**Preferred Windows PowerShell entry:**

```powershell
& 'D:\MYTHIC-Workspace\Open-MYTHIC-Workspace.bat'
```

**Manual recovery from an already-open Ubuntu WSL terminal:**

```bash
if ! mountpoint -q /mnt/d; then
  sudo mkdir -p /mnt/d
  sudo mount -t drvfs D: /mnt/d
fi
cd /mnt/d/MYTHIC-Workspace/MYTHIC
bash ./start-mythic.sh status
bash ./start-mythic.sh agent
```

**Direct Windows Python 3.12 entry:**

```powershell
Set-Location 'D:\MYTHIC-Workspace\MYTHIC'
$env:MYTHIC_DATA_DIR = 'D:\MYTHIC-Workspace\private'
$python = '.\OpenMythos\.venv\Scripts\python.exe'
& $python .\mythic.py status
& $python .\mythic.py agent
```

The older `cd /mnt/d/...` command failed because D: was not mounted in that WSL session. The directory name alone is not proof that the Windows drive is mounted. The preferred launcher and WSL automount configuration now handle this.

## 6. Release disposition and boundaries

- The canonical D: startup path and automatic D: mount are implemented and smoke-tested.
- Generic local CTF artifact routing and bounded in-memory archive triage are implemented and regression-tested.
- Agent capability statements are grounded in the registered catalog, not model assertions.
- ARTEX completion scope binding is corrected and its full-runtime regression tests pass.
- Adaptive-runtime test fixtures still need migration to the attested workflow/telemetry contract; the full defensive suite remains partially failing until that separate migration is complete.
- No HTB network session, remote exploit execution, or flag retrieval was performed during this stage.
- No commit, push, reset, or clean operation was performed. The existing D: worktree?including pre-existing modified/untracked project work?was preserved.
