# Router Web dynamic-execution adapter — gap audit and implementation gate

**Date:** 2026-12-21
**Disposition:** Architecture audited; dynamic execution not implemented or attempted.
**Existing static adapter:** Preserved; no source changes made to it in this audit.

## 1. Verified repository state

- Workspace: `<HISTORICAL_WORKSPACE_ROOT>`.
- Existing task class: `ctf_router_web_firmware_analysis` v1.
- Existing adapter: `htb_router_web_firmware_analysis` v1.
- Existing workflow graph: `preflight -> analyze -> verify`.
- Existing workflow persistence: shared `WorkflowSupervisor`.
- Existing report and event-chain verification: implemented.
- Existing workflow `wf-bb3868b85ac24397bec5ef0e363497bc` was reported as
  `awaiting_approval`; this audit did not approve or run it.
- Existing root working tree contains extensive uncommitted work and an
  independently modified `OpenMythos` submodule. Nothing was staged, committed,
  reset, or discarded.

## 2. Critical launch-script finding

The preserved `router_web/run.sh` was read as text and its SHA-256 was checked.
It invokes `qemu-system-arm` with a virtual NIC and QEMU user-mode networking,
including host-forwarding rules for guest ports 1337, 1338, and 31337.

The script was not executed. The dynamic adapter must never invoke it. Its
arguments are untrusted input and are not an acceptable runtime configuration.

Any future emulator command must be constructed from a fixed MYTHIC-owned
profile. It must reject networking, host forwarding, shared folders, host
devices, user-provided QEMU arguments, and arbitrary launcher options.

## 3. Runtime availability

Observed in the connected environment:

- WSL Ubuntu is present.
- `debugfs` is installed and available in WSL.
- `qemu-system-arm` was not found in Windows or the WSL Ubuntu distribution.
- Docker CLI is unavailable.
- Querying the Windows Hyper-V optional feature requires elevation; its state
  was therefore not established.

No QEMU boot, firmware execution, network activity, or remote challenge
interaction occurred in this audit.

## 4. Architectural gaps before implementation

The existing static task must remain unchanged in authority and behavior. A
dynamic capability needs a separate versioned task class and adapter rather
than adding execution permissions to `ctf_router_web_firmware_analysis`.

Required additions:

1. **Task contract:** new task identity, immutable source/preview bindings,
   explicit local-emulation scope, approval requirement, resource limits and
   required execution receipts.
2. **Capability effects:** represent local code execution distinctly from
   `read_only` and `remote_mutation`. Do not label firmware boot as read-only.
3. **Supervisor lifecycle:** exact `preflight -> execute -> verify` graph,
   durable leases/heartbeats, bounded timeout, cancellation, crash recovery,
   and no automatic replay of a partially executed boot.
4. **Disposable root filesystem:** never boot the preserved source image
   writable. Use a disposable copy/overlay and bind its digest to the run.
5. **Isolation provider:** use a disposable VM boundary with no network, no
   host-shared directories, no host devices, and no credentials. QEMU's
   `-nic none` and seccomp options are defense-in-depth, not a substitute for
   isolation from the host.
6. **Fixed emulator profile:** explicit machine, kernel, device tree, disk,
   serial-only output, CPU/RAM limits, wall-clock deadline, process-tree cleanup,
   and a strict allowlist of QEMU options.
7. **Evidence:** preserve stdout/serial output, exit/timeout status, runtime
   version, effective command-profile digest, source hashes, disposable disk
   hash, timestamps, and a hash-linked event chain. Redact secrets before
   model handoff; do not read local flag files.
8. **Independent verifier:** re-open source intake and planning preview, verify
   all hashes, validate the runtime attestation and event chain, and ensure the
   run used the exact approved no-network profile.
9. **Reasoning boundary:** NariQ/OpenMythos may interpret bounded evidence and
   suggest hypotheses; neither may supply shell commands, QEMU arguments,
   change scope, authorize execution, or mark completion. Deterministic
   fallback must preserve uncertainty rather than invent a result.
10. **Separate web-service observation:** serial boot is not proof that the web
    application is reachable. Any future guest-service interaction requires a
    separately reviewed, host-isolated virtual network design; it must not
    reuse the supplied host-forwarding rules.

## 5. Required workflow separation

The intended architecture is:

```text
verified intake + non-authorizing static preview
                    |
       existing static firmware adapter
                    |
      independently verified static report
                    |
      separate dynamic-boot task contract
                    |
       isolation-provider preflight
                    |
       disposable serial-only boot
                    |
       runtime evidence verification
                    |
       evidence ledger / advisory reasoning
```

Static approval must not authorize dynamic execution. Dynamic-boot approval must
not authorize network access. Neither capability authorizes remote challenge
interaction.

## 6. Validation performed during this audit

- Focused Router Web/registry/dispatch/supervisor regression: **77 passed**.
- Full defensive suite: **506 passed, 2 skipped, 102 subtests passed**.
- Targeted Ruff checks across the existing Router Web and orchestration modules:
  passed.
- Python compilation: passed.
- `git diff --check`: passed, with existing LF/CRLF working-copy warnings.

These results validate the existing code baseline, not a dynamic-execution
implementation.

## 7. Exit criteria for the dynamic milestone

The milestone must not be called complete until all of the following are true:

- A separate dynamic task class and statically registered adapter pass contract
  and dispatch validation.
- The shared supervisor runs the exact approved graph end-to-end.
- The isolation provider is positively attested and rejects network/host-sharing
  configurations.
- The supplied launcher is never executed; QEMU arguments are policy-generated.
- The firmware boots only from a disposable disk image under bounded resources.
- Timeout, cancellation, crash, tampering, and interrupted-run tests pass.
- The independent verifier validates the full provenance and runtime evidence.
- A real local boot is demonstrated in the approved isolated environment.

Remote Router Web solving is explicitly outside this milestone and remains
unimplemented/not demonstrated.
