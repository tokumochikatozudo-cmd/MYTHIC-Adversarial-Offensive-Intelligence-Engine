# GitHub and Portable Distribution Procedure

## Current disposition

**The D: workspace is prepared for an owner-reviewed GitHub publication pass. No commit, push, release tag, public archive or USB export has been performed.**

MYTHIC is a personal AI/AGI competition and research project. The owner has decided not to add a root `LICENSE` for this publication. That is not a blocker to making the repository viewable on GitHub. It does mean that no blanket reuse or redistribution rights are granted for first-party MYTHIC code by default. OpenMythos, PentestGPT and ARTEX remain separate upstream submodules and retain their own license terms/notices.

## 1. Review the actual source tree

1. Review the staged and unstaged root diff separately. The original D: branch was an older baseline, so the current source, test, documentation and CI additions need deliberate staging.
2. Review `OpenMythos/`, `PentestGPT/` and `integrations/ARTEX/` as separate repositories/submodules. Preserve their remotes, commits and notices.
3. Keep the three MYTHIC-specific OpenMythos changes in `patches/openmythos-local.patch`. The source patch is applied by `scripts/apply_openmythos_local_patch.py` and by CI after recursive submodule checkout. Do not rewrite the upstream submodule history or commit the patched working tree as an upstream commit.
4. Verify `.gitmodules` and the staged ARTEX gitlink entry; those were present in the pre-migration D: repository and have been preserved.
5. Inspect every new source, test, report and documentation file. Historical stage reports must be understood as point-in-time implementation records, not as proof of current live-service readiness.

## 2. Privacy, credentials and history

- Keep `private/`, migration backups, case records, model checkpoints, local reports, databases and run evidence outside Git.
- Keep `.venv/`, local model caches, solver environments, `node_modules/`, build output and WSL virtual disks out of Git.
- Keep `.env` files, tokens, passwords, certificates, private keys, challenge flags, approval codes and operator credentials out of source/examples/fixtures/logs/reports.
- Use placeholders for target addresses, ports, identifiers and approval material in documentation.
- Run a secret scanner and manually review the suspicious matches it returns. Test fixtures may intentionally contain fake secret-like patterns; inspect context before deciding.
- Review all reachable Git history, not only the current tree. `.gitignore` cannot remove sensitive information from a prior commit. Any history rewrite requires its own backup and coordinated operation.

## 3. Validation

From PowerShell:

```powershell
Set-Location '<MYTHIC_REPOSITORY_ROOT>'
$env:MYTHIC_DATA_DIR = '<MYTHIC_PRIVATE_DATA_DIR>\validation'
$env:PYTHONPATH = "$PWD;$PWD\OpenMythos"
$py = '.\OpenMythos\.venv\Scripts\python.exe'
& $py --version
& $py -m pytest .\tests_defensive -q
& $py -m ruff check .\mythic_brain\ollama_client.py .\mythic_brain\execution_telemetry.py .\tests_defensive\test_mythic_brain.py
py -3.12 -m compileall -q .\mythic.py .\mythic_brain .\mythic_defense .\tests_defensive
py -3.12 .\scripts\apply_openmythos_local_patch.py
git diff --check
git status --short --branch
git diff --stat
git submodule status
```

From Ubuntu WSL, invoke the actual CLI via `bash ./start-mythic.sh ...`; do not paste Windows-only `py -3.12` commands into Ubuntu. The regression suite currently uses the isolated Windows Python 3.12 environment under `OpenMythos/.venv`.

The patched OpenMythos submodule suite has passed 76 tests. Its broader Ruff invocation reports pre-existing style findings in upstream files; MYTHIC does not mass-reformat upstream code and uses separate first-party lint gates. Record the latest full MYTHIC test result after the final source changes are complete.

## 4. CI scope

CI checks out pinned submodules recursively, installs Python 3.12, applies the MYTHIC-specific OpenMythos patch, installs root dependencies, compiles first-party modules, runs targeted first-party Ruff checks and the MYTHIC regression suite.

Live inference quality/throughput, ARTEX write authority, remote CTF sessions, firmware boot and production deployment are separate live checks and are not inferred from CI success. State exactly which components were online during any reported live test.

## 5. Competition publication pack

Include first-party source, tests, operator manual, system architecture, competition brief, local patch and application script, CI, contribution instructions and security policy. Ensure the publication brief distinguishes working adapters from planner-only/contract-only task classes and clearly states limitations and evaluation methodology.

## 6. Sanitized source bundle

`<MYTHIC_DISTRIBUTION_DIR>` is reserved for an owner-reviewed, source-only export. Do not copy the live workspace wholesale. Include first-party source, tests, safe documentation, CI, requirements and pinned submodule references. Keep submodules separate unless a distinct rights review authorizes another approach.

Exclude at minimum:

- `private/`, `migration-backups/`, `case-records/`, local reports, databases, intake blobs and evidence transcripts;
- virtual environments, model weights, caches, solver runtimes, build output and WSL virtual disks;
- `.env` files, credentials, certificates, private keys and credential databases;
- challenge archives, flags, extracted firmware, live target endpoints and operator-specific run identifiers;
- local approval codes, task tokens and service secrets.

A portable bundle should include the setup instructions, dependency declarations, submodule pins, patch digest, checksum manifest and validation results for the exact bundle. Test it in a clean temporary directory before distribution.

## 7. USB handling

A USB export is a copy of an already-reviewed sanitized bundle, not a backup of the live workspace. Use an encrypted medium for any permitted private backup. Never copy operational credentials or private evidence into an unencrypted portable drive.

## 8. Explicit publication operation

No file has been staged/committed/pushed by this procedure. After the owner reviews the root/submodule diffs, history, privacy scan and validation results, a separate deliberate operation can stage approved content, create a commit, verify a clean recursive clone and push to the configured GitHub remote. This document does not perform those actions.
