# MYTHIC Workspace Layout

## Canonical locations

- **Source repository:** `<MYTHIC_REPOSITORY_ROOT>`
- **Private operational data:** `<MYTHIC_PRIVATE_DATA_DIR>`
- **Sanitized release staging:** `<MYTHIC_DISTRIBUTION_DIR>`
- **Workspace launcher:** `<MYTHIC_WORKSPACE_ROOT>\Open-MYTHIC-Workspace.bat`
- **WSL entry point:** `MYTHIC/start-mythic.sh`

The older `<HISTORICAL_WORKSPACE_ROOT>` tree is retained as a rollback/reference copy. Do not use it for new development. Do not delete it until its remaining local dependencies and project state have been reconciled deliberately.

## Repository layout

```text
MYTHIC/
├── mythic.py                     # CLI entry point and terminal status UI
├── mythic_art.py                 # cyan/blue portrait ASCII artwork
├── mythic_title.py               # MYTHIC wordmark
├── mythic_paths.py               # central private-data path resolver
├── mythic_brain/                 # intake, orchestration, adapters and evidence
├── mythic_defense/               # source-reconnaissance implementation (historic module path)
├── tests_defensive/              # regression and boundary tests
├── OpenMythos/                   # upstream source submodule
├── PentestGPT/                   # upstream source submodule
├── integrations/ARTEX/           # pinned ARTEX source submodule
├── scripts/                      # harnesses and maintenance helpers
├── skills/                       # documented analysis skill assets
├── docs/                         # architecture, operator and release docs
└── .github/workflows/            # CI checks
```

Virtual environments are local runtime assets, not repository content. The root `.venv` and submodule `.venv` folders are deliberately excluded from publication. Use the OpenMythos Python 3.12 environment for the MYTHIC regression suite and the Windows Python 3.12 launcher for the MYTHIC CLI. OpenMythos and PentestGPT keep their own dependency graphs.

## Runtime data organization

`mythic_paths.private_data_root()` resolves to the sibling `private/` folder by default. `MYTHIC_DATA_DIR` may override this deliberately. Standard data buckets include reports, intake blobs, planning previews, orchestration state, supervisor databases, evidence ledgers, telemetry, model checkpoints, completion-verification output, learning candidates, adaptive profiles, public vulnerability-intelligence cache and local logs.

Historical operator data imported from the C: workspace is retained under `private/legacy-debrief/`, `private/case-records/` and `private/migration-backups/`. Those folders are private and must not be copied to a public Git repository or an unencrypted portable bundle.

The separate one-shot Crypto Blessed solver environment remains under `%LOCALAPPDATA%\MYTHIC\ctf-runtime`. It is intentionally not copied as a portable environment; provision it on a new machine using the documented setup procedure when that adapter is needed.

## Submodule boundaries

| Submodule | Purpose | Publication rule |
|---|---|---|
| OpenMythos | Recurrent-depth transformer and MYTHIC router dependency | Preserve upstream remote, commit and license. Review local modifications separately. |
| PentestGPT | Separate upstream reviewer source | Preserve upstream remote, commit and license. |
| ARTEX | Separate worker/orchestration source reference | Preserve pinned upstream commit and license; this is not an active ARTEX runtime. |

The OpenMythos working tree has local modifications. Review those files in the submodule diff separately from MYTHIC's root diff before any commit. No submodule changes should be silently discarded.

## Launcher flow

The workspace batch launcher opens Ubuntu WSL in the D: repository and invokes `start-mythic.sh`. That script uses Windows `py.exe -3.12` so CLI, dependency and PyTorch behavior stays consistent with the documented Windows runtime. It refuses an incompatible Python 3.14 fallback. The WSL distribution itself remains in its existing Windows-managed location; only the project working directory and MYTHIC private data are on D:.

See [Operator Guide](OPERATOR_GUIDE.md), the root [MYTHIC MANUAL](../README.md) and the [migration/validation record](../MIGRATION_2026-12-22.md) for commands and runtime constraints.
## Interactive entry

The workspace launcher opens Ubuntu WSL, shows component readiness and starts the MYTHIC interactive red-team agent console. Natural-language questions use the automatically selected local model; recognized MYTHIC commands use the same CLI handlers and approval gates. Arbitrary shell commands are not executed inside the agent.

## Local research patch

OpenMythos remains a pinned upstream submodule. MYTHIC-specific modifications are kept in `patches/openmythos-local.patch` and applied by `scripts/apply_openmythos_local_patch.py`; CI applies the patch after recursive checkout.
