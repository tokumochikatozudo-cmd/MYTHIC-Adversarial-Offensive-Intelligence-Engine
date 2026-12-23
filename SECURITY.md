# Security and Responsible Research Policy

## Project context

MYTHIC is a personal AI/AGI competition and authorized red-team research project. This repository contains source code, model/orchestration integrations, bounded execution adapters and research documentation. Operational data and private challenge artifacts are stored outside the repository.

## Reporting a vulnerability in MYTHIC

Use GitHub's **Report a vulnerability** / private security advisory feature when enabled. Do not open a public issue for an unpatched vulnerability or include credentials, private keys, personal data, live target details or challenge flags in a report.

Include the affected commit, component, impact, reproducible evidence and a suggested mitigation where possible. Use a local test fixture or environment you control when reproducing the issue.

## Authorized testing boundary

Only assess systems you own or have explicit permission to test. The existence of a task contract or adapter does not grant authorization. Every execution-capable workflow remains bound to its registered scope, task capabilities, operator approvals and the relevant external service's own target/egress gates.

Model-generated analysis and scanner findings are research leads, not proof of exploitability. Report the exact task class, execution mode, test environment, evidence source and verification status when describing a result.

## Trust and execution policy

- Language models are advisory and do not grant permission, widen scope or self-verify.
- The adapter registry is code-owned and static; model output cannot select arbitrary imports or shell commands.
- Interrupted remote mutations are reconciled, not blindly replayed.
- Local artifact intake does not execute supplied code or firmware.
- Router Web firmware analysis is read-only; it does not boot firmware or contact a live device.
- CTF session adapters require exact operator-spawned instance binding and explicit confirmation.
- Keep service credentials in the approved local credential store; never commit them or place them in examples, fixtures or reports.

## Supported versions

Security fixes are developed against the default branch. No formal release-support matrix has been published yet.

## Disclosure

Coordinate disclosure with the project owner before publishing details that could expose a private environment, third-party target or active challenge instance.
