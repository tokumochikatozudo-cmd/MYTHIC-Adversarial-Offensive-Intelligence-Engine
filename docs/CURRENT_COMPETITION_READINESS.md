# Current Competition Readiness — MYTHIC

**Environment observation:** 2026-12-22
**Latest validation:** 2026-12-23
**Product:** MYTHIC — Adversarial Offensive Intelligence Engine
**Canonical repository:** `<MYTHIC_REPOSITORY_ROOT>`

## Current operator experience

- Run `START_INTERACTIVE.bat` from the repository root to open the Windows interactive operator console, or use `bash ./start-mythic.sh agent` from Ubuntu WSL.
- At the console, use `help`, `status`, `ask <question>`, a registered command such as `brain catalog` / `artex status` / `orchestrate adapter-catalog`, or `exit`.
- Natural-language requests are answered by the selected local model. Recognized MYTHIC commands are routed through the same parser and workflow gates as non-interactive CLI calls. The agent does not execute arbitrary operating-system commands.
- In Ubuntu WSL, use `bash ./start-mythic.sh ...`. In PowerShell, use `py -3.12 .\mythic.py ...`. The startup greeting detects WSL mode and prints the matching syntax.

## Current local services

| Component | Observed state | Qualification |
|---|---|---|
| Ollama | Available | `qwen3.5:2b` returned a real `READY` smoke response (10.25 seconds) |
| NariQ dedicated endpoint | Offline during snapshot | Automatic selection falls back to the installed Ollama model; no model download/server start |
| OpenMythos | Environment/checkpoint/taxonomy ready | Small synthetic-data intent classifier; advisory only |
| PentestGPT | Local environment ready | Read-only review adapter; not an autonomous executor |
| ARTEX | Health/readiness healthy | Separate service; task creation still depends on its own identity and server-side controls |

## Implemented task adapters

- `service_inventory`: one explicitly authorized RFC1918 lab host, non-destructive ARTEX inventory profile.
- `ctf_dynamic_paths_execution`: one exact operator-spawned instance, bounded session.
- `ctf_crypto_blessed_execution`: one exact operator-spawned instance, bounded session.
- `ctf_router_web_firmware_analysis`: local, read-only firmware/configuration/template analysis.

`local_artifact_review` is planner-only. `ctf_artifact_analysis` and `bug_bounty_scope_review` are contract-only, without an executor. The registry and adapter catalog (not a model response or roadmap document) are authoritative for execution availability.

## Research architecture

The competition brief and architecture reference detail the interaction layer, OpenMythos intent classifier, automatic local provider selection, read-only PentestGPT review, deterministic intake/task contracts, scope and approval path, static adapter registry, durable supervisor, ARTEX boundary, handoff receipts, append-only telemetry/evidence, independent completion verification and bounded verified-learning/adaptive-runtime paths.

OpenMythos-specific local changes are stored in `patches/openmythos-local.patch`, documented in `docs/LOCAL_PATCHES.md`, applied by `scripts/apply_openmythos_local_patch.py` and included by CI after recursive submodule checkout.

## Validation status

<!-- Update this section only from the latest recorded run. -->

- Full MYTHIC regression suite: **518 passed, 2 skipped, 102 subtests passed** (72.07 seconds).
- Focused interactive-agent/provider tests: 35 passed.
- Crypto Blessed workflow module: 11 passed, including OS-specific interpreter-path setup.
- Focused ARTEX adapter integration tests: 50 passed, 61 subtests passed.
- Patched OpenMythos suite: 76 passed.
- Targeted first-party Ruff: passed.
- Python compilation: passed.
- WSL agent startup, live local-model Q&A (`READY`) and graceful exit: passed.
- `git diff --check`: passed after Markdown whitespace normalization.
- Automatic-provider cache transport-identity regression: passed.
- Full-history Gitleaks scan of the clean publication commit: passed with zero findings.
- GitHub Actions run [#9](https://github.com/tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine/actions/runs/51296402471): both jobs passed; Ubuntu/Python 3.12 regression **520 passed, 102 subtests passed, zero failures** (11.67 seconds).
- Recursive clean-checkout verification: all three pinned submodule commits initialized successfully.
- GitHub Actions: final hosted run passed both the full-history secret scan and the clean-checkout MYTHIC regression job. The Windows/POSIX isolated solver-interpreter path is covered by regression tests.

## Publication position

This is a personal AI/AGI competition and research project. No root `LICENSE` is being added; that is not a blocker to publishing a viewable GitHub repository. Without a root license, the public repository does not grant blanket reuse rights for first-party MYTHIC code. Third-party submodules retain their own upstream license terms/notices.

The complete clean-history source snapshot is published on `main` at `https://github.com/tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine`. The latest commit is `a0a5eb002744016fc3dc0585e648d8c78ceacd05`. Both publication commits identify `tokumochikatozudo-cmd` as author and committer. The hosted Ubuntu regression and secret-scan jobs are green. The historical `Mythic` repository remains untouched. GitHub branch protection and private vulnerability reporting are still owner-side configuration tasks; no `main` ruleset was detected. No root `LICENSE` is present, so first-party reuse rights are not granted.
