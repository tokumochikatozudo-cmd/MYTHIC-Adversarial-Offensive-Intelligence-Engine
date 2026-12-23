# Local Research Patches

## Why this patch exists

MYTHIC uses OpenMythos as an upstream submodule. Three local changes are required for the MYTHIC competition configuration and its current model tests. They are maintained as a **first-party patch**, not as untracked edits to the upstream checkout and not as rewritten upstream commits.

The patch is stored at `patches/openmythos-local.patch` and is applied by `scripts/apply_openmythos_local_patch.py`.

## Patch contents

| Upstream path | Local change | Rationale |
|---|---|---|
| `example.py` | UTF-8 terminal output handling and a spectral-radius diagnostic using matrix eigenvalues | Makes demonstration output reproducible and reports the relevant stability quantity rather than a matrix-element approximation. |
| `open_mythos/main.py` | Bounds the recurrent LTI decay parameter to a finite, strictly stable interval | Avoids unstable or non-finite values in recurrent-depth runs. |
| `tests/test_main.py` | Corrects RoPE test shape/index expectations and asserts finite positive decay | Aligns regression tests with the implementation tensor layout and stability contract. |

The patch does not replace OpenMythos history, remote, license or submodule pin. The submodule remains at its pinned upstream commit; MYTHIC applies the local patch in its own build/test workflow.

## Apply and verify

From PowerShell at the MYTHIC repository root:

```powershell
py -3.12 .\scripts\apply_openmythos_local_patch.py
git -C .\OpenMythos diff --check
```

From Ubuntu WSL:

```bash
python3 scripts/apply_openmythos_local_patch.py
git -C OpenMythos diff --check
```

The script is idempotent. It applies the patch when the checkout is at the expected unpatched base, reports success when the patch is already applied, and fails closed if the submodule content matches neither state. It never resets, checks out or discards a user's changes.

The GitHub Actions workflow applies this patch after recursive submodule checkout. A clean clone therefore reproduces the evaluated MYTHIC/OpenMythos source state without committing a forked OpenMythos tree.

## Validation and maintenance

The patched OpenMythos submodule test suite passed **76 tests**. Its broader Ruff run reports style findings in upstream files (legacy import ordering, exception style, typing conventions and test formatting); this patch does not claim that the upstream repository is globally Ruff-clean. Root MYTHIC CI keeps first-party lint scope separate.

To update the patch after intentionally changing the local OpenMythos research layer:

1. Review the upstream change and its licensing/provenance requirements.
2. Update the working-tree changes in `OpenMythos/`.
3. Run the OpenMythos tests and review the full submodule diff.
4. Regenerate `patches/openmythos-local.patch` from `git -C OpenMythos diff --binary`.
5. Verify forward application on a clean checkout at the pinned submodule commit and reverse-check against the patched tree.
6. Update this document and the competition publication record.

Do not use destructive submodule reset/update commands to make the patch apply.
