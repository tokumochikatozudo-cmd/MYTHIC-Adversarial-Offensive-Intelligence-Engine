# GitHub Publication and Release Checklist — MYTHIC

This checklist defines the controlled publication path for the dedicated MYTHIC repository. The historical repository is retained and must not be used as the new publication destination.

## 1. Repository and submodule integrity

- Preserve OpenMythos, PentestGPT and ARTEX as pinned submodules with upstream URLs and exact commits.
- Preserve MYTHIC's OpenMythos modifications in `patches/openmythos-local.patch`; do not rewrite upstream submodule history.
- Verify that the patch applies to the pinned OpenMythos base and reports already-applied on the local patched tree.
- Review the root source snapshot, staged state, submodule pointers and `.gitmodules` independently.
- Publish a clean, curated source snapshot. Do not copy `.git/`, local virtual environments, ignored files or private workspace directories.

## 2. Licensing and provenance

No first-party `LICENSE` is present in this project snapshot. The absence of a license does not grant permission to copy, modify or redistribute first-party MYTHIC code. Do not describe the project as open-source under a permissive license until its owner selects and adds one.

OpenMythos includes an MIT license at the pinned commit. ARTEX includes an AGPL-3.0 license at the pinned commit. The pinned PentestGPT checkout has no root `LICENSE` file in the inspected snapshot; do not infer or claim a license. See `THIRD_PARTY_NOTICES.md` and verify upstream terms before any vendoring or redistribution beyond the pinned submodule reference.

## 3. Privacy and secret hygiene

- Keep `.env` files, credentials, tokens, certificates, private keys, challenge flags, approval material and operator secrets out of source, fixtures, logs and reports.
- Keep `private/`, `distribution/`, runtime databases, model weights, inference caches, local virtual environments and generated evidence outside Git.
- Use documentation-only addresses such as `192.0.2.0/24` and reserved example domains in examples.
- Review the complete staged file list and scan the complete reachable Git history before publication.
- Scan pinned third-party submodule working trees separately; MYTHIC's root Git-history scan does not inspect upstream submodule history. Review every match and record any unresolved upstream findings without silently allowlisting them.
- Treat `.gitignore` as a guardrail, not as proof that a file or secret was never committed.

## 4. Reproducible local validation

From PowerShell at the repository root:

```powershell
git submodule update --init --recursive
$python = '.\.venv\Scripts\python.exe'
$env:PYTHONPATH = "$PWD;$PWD\OpenMythos"
$env:MYTHIC_DATA_DIR = (Join-Path $env:LOCALAPPDATA 'MYTHIC\private')
& $python -m compileall -q .\mythic.py .\mythic_brain .\mythic_defense .\tests_defensive
& $python -m ruff check .\mythic_brain\ctf_router_web_firmware.py .\mythic_brain\ctf_router_web_workflow.py .\mythic_brain\task_registry.py .\mythic_brain\adapter_dispatch.py .\mythic_brain\workflow_runtime.py .\mythic_brain\workflow_supervisor.py .\tests_defensive\test_ctf_router_web_firmware.py .\tests_defensive\test_ctf_router_web_workflow.py .\tests_defensive\test_adapter_dispatch.py .\tests_defensive\test_task_registry.py
& $python -m pytest .\tests_defensive -q
& $python .\scripts\apply_openmythos_local_patch.py
git diff --check
git submodule status --recursive
```

The CI workflow performs the same compile, scoped lint, patch and regression checks on a clean recursive checkout. The separate Gitleaks job scans the complete reachable Git history. Weekly Dependabot runs monitor GitHub Actions and Python requirements.

## 5. Current validation evidence

Record the actual run date, commit, Python version, exact passed/skipped counts and any subtests. Do not carry forward stale test counts after source changes. Report OpenMythos tests and Ruff findings separately from the MYTHIC root suite.

CI does not establish live NariQ inference, Ollama model availability, ARTEX production state, target authorization, external challenge sessions, firmware boot or production database migration. Those require separate evidence and must not be inferred from unit tests.

## 6. GitHub repository controls

After the dedicated repository is created:

- Set the intended default branch to `main`.
- Require the `MYTHIC regression tests` and `Full-history secret scan` checks before merging changes to `main`.
- Block force pushes and branch deletion on `main`.
- Keep Actions workflow permissions read-only unless an individual workflow documents a narrowly scoped requirement.
- Enable private vulnerability reporting, Dependabot security updates and repository security alerts where available.
- Keep secrets out of repository and Actions settings unless a specific reviewed workflow requires them.
- Protect the account with two-factor authentication or a passkey; never place account passwords or long-lived tokens in this repository.

Recommended solo-maintainer baseline: require pull requests and successful checks, but do not require an approval count that the repository owner cannot satisfy alone.

**Current configuration status:** the repository is public and deployed, but no branch ruleset was found. The connected GitHub integration cannot inspect classic branch protection or write repository security settings. The owner must apply the ruleset and security features above in GitHub Settings before enabling outside contributions.

## 7. Release discipline

Do not create a release tag until the repository has passed clean-clone validation, source and history secret scanning, submodule initialization, patch application and all CI checks. A later release should identify an immutable commit and state the exact scope, environment, dependency and validation limitations.

## 8. Publication state

The dedicated public repository is deployed at `https://github.com/tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine`, default branch `main`, latest commit `a0a5eb002744016fc3dc0585e648d8c78ceacd05`. Both published commits identify `tokumochikatozudo-cmd` as author and committer. Hosted GitHub Actions run [#9](https://github.com/tokumochikatozudo-cmd/MYTHIC-Adversarial-Offensive-Intelligence-Engine/actions/runs/51296402471) passed its full-history Gitleaks and MYTHIC regression jobs. The local regression result is 518 passed, 2 skipped and 102 subtests; the hosted Linux run is 520 passed and 102 subtests. The historical `tokumochikatozudo-cmd/Mythic` repository remains unchanged. Branch protection and vulnerability-reporting configuration still require owner action; the root project license is also intentionally undecided.
