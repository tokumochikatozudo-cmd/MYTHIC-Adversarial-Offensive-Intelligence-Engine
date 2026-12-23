# Router Web firmware-analysis adapter

## Status

- Task class: `ctf_router_web_firmware_analysis` v1
- Adapter: `htb_router_web_firmware_analysis` v1
- Execution kind: `ctf_firmware_analysis_workflow`
- Scope: `verified_local_intake`
- Validation: unit/regression tested; no live-target validation
- Network: disabled
- Firmware/script execution: disabled

This adapter is the local firmware-analysis stage for HTB Router Web. It is not
the remote challenge solver. Keeping those responsibilities separate prevents a
static-analysis approval from silently authorizing network activity.

## Workflow graph

```text
verified intake + non-authorizing planning preview
                    |
                 preflight
                    |
                  analyze
                    |
             independent verify
                    |
             evidence handoff
```

All three steps are read-only, idempotent, bounded to two attempts, and owned by
the shared `WorkflowSupervisor`. The exact DAG is validated at workflow creation
and again by the task-specific runner. The approval code is bound to the
immutable task contract, scope, graph, and deadline.

## Accepted source profile

The adapter requires a preserved `router_web.zip` containing exactly these four
non-directory members:

| Member | Purpose |
|---|---|
| `router_web/rootfs.ext2` | ext filesystem image |
| `router_web/versatile-pb.dtb` | ARM device tree |
| `router_web/zImage` | ARM kernel image |
| `router_web/run.sh` | QEMU launch metadata; never executed |

The ZIP CRC, member inventory, each preserved blob hash, ext filesystem magic,
device-tree magic, and matching non-authorizing planning-preview references are
checked before analysis. A changed member or preview blocks the workflow.

## Analysis implementation

`mythic_brain/ctf_router_web_firmware.py` uses `debugfs -R` in read-only command
mode. It invokes `debugfs` with an argument vector (never a shell command),
allows only fixed `ls -l` and `cat` operations against enumerated directories,
and bounds command time and output size. On Windows, it invokes the existing WSL
distribution and resolves the content-addressed image path with `wslpath`.

The current static inventory covers:

- `/opt/router-web-panel`
- `/opt/router-web-panel/templates`
- `/opt/router-management`
- regular text files with supported source/config/template suffixes

`flag.txt` is explicitly excluded. Credential-like configuration values and
HTB-formatted tokens are redacted from any excerpt. The analyzer records hashes,
paths, line numbers, and conservative review candidates such as unescaped
Mustache output or dynamic command-evaluation syntax. These indicators are not
confirmed vulnerabilities and must not be reported as such without further
evidence.

## Persistence and verification

Each analysis produces:

- `report.json`: source hashes, file inventory, review candidates, limitations,
  and the static-only policy;
- `events.jsonl`: append-only, SHA-256-linked analysis event history.

The report and event chain are stored outside the Git working tree at:

`%LOCALAPPDATA%\MYTHIC\ctf\router_web\analysis\<run-id>\`

The independent verifier recomputes the report digest, reloads and revalidates
the original intake and planning preview, rechecks all source hashes, and
validates the event sequence/hash chain. The `WorkflowSupervisor` separately
records preflight, analysis, and verifier receipts and cross-component handoffs.

## Explicit non-goals

This task class does not:

- boot QEMU or execute firmware, scripts, binaries, or extracted programs;
- read or accept a local firmware `flag.txt` as proof of success;
- contact, scan, or otherwise interact with an HTB endpoint;
- infer or assume the role of any remote port;
- invoke NariQ as a required dependency;
- mark the Router Web remote challenge solved.

A future remote challenge adapter must have a separate task class, explicit
operator-pinned endpoint, one-shot network contract, pre-network run binding,
preserved transcript, and independent remote completion verifier. It must not
inherit authority from this local analysis workflow.

## Local prerequisites

- Python 3.12 and MYTHIC's declared runtime dependencies.
- Windows: WSL with `e2fsprogs` installed in the default distribution, or Linux
  with `debugfs` available on `PATH`.
- QEMU is not needed for this static workflow. Any future emulation profile must
  be separately sandboxed, resource-limited, and explicitly approved.

## Commands

```powershell
py -3.12 mythic.py orchestrate adapter-catalog
py -3.12 mythic.py orchestrate workflow-create-universal --task-class ctf_router_web_firmware_analysis --intake-id <intake-id> --planning-preview-id <preview-id>
py -3.12 mythic.py orchestrate workflow-show wf-<32-hex-id>
py -3.12 mythic.py orchestrate workflow-run-universal wf-<32-hex-id> --workflow-approval-code MYTHIC-WF-APPROVE-<digest>
```

Do not pass `--confirm-authorized-htb-instance`, `--confirm-authorized-lab`, or
`--confirm-nariq-unavailable` to this local-only workflow. The runtime rejects
those flags for this task class.

## Tests

```powershell
py -3.12 -m pytest tests_defensive/test_ctf_router_web_firmware.py tests_defensive/test_ctf_router_web_workflow.py -q
py -3.12 -m ruff check mythic_brain/ctf_router_web_firmware.py mythic_brain/ctf_router_web_workflow.py
```
