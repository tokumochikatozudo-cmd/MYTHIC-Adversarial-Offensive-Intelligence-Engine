# Third-Party Notices and Component Provenance

MYTHIC references the following upstream projects as Git submodules. The root repository records exact commit pins; clone with `git clone --recurse-submodules` to obtain the corresponding source trees.

| Component | Upstream repository | Pinned commit | License observation |
|---|---|---|---|
| OpenMythos | <https://github.com/kyegomez/OpenMythos> | `155430a88d2a98322fc4c79b2a067792c3c9579a` | MIT license present in the pinned source tree. |
| PentestGPT | <https://github.com/GreyDGL/PentestGPT> | `e8b1bb77d1ac00329675cec3b060aba971ec1ac8` | No root `LICENSE` file was present in the inspected pinned checkout; verify upstream rights before reuse or redistribution. |
| ARTEX | <https://github.com/BaaRai/ARTEX> | `1418228fc374b9df6bcb2fa1dded695571bf7ceb` | AGPL-3.0 license present in the pinned source tree. |

The OpenMythos-specific changes required by MYTHIC are maintained as a patch at `patches/openmythos-local.patch`. The upstream submodule commit is not rewritten. The patch application process and its validation are documented in `docs/LOCAL_PATCHES.md`.

These references do not relicense any third-party code. Each upstream component retains its own license and terms. The MYTHIC root repository does not include a first-party `LICENSE` file in this snapshot; no permission to reuse or redistribute first-party MYTHIC code is implied. Review the actual license files at the pinned commits before redistributing a combined work.

## Secret-scanning scope note

The MYTHIC first-party commit history and first-party source archive both passed Gitleaks v8.30.1 with zero findings. A separate recursive directory scan of the checked-out pinned submodules reported 26 heuristic matches: one in the PentestGPT `.env.example` and 25 in ARTEX source/test/example files. The inspected contexts were example environment declarations, test-only dummy values, request/redaction fixtures, and fixed upstream revision identifiers; no MYTHIC first-party credential was identified. These upstream files were not modified and no Gitleaks allowlist was added. Re-run and review the scan whenever a submodule pin is updated; the MYTHIC root scan does not certify third-party source histories.
