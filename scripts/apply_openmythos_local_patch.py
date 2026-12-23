#!/usr/bin/env python3
"""Apply MYTHIC's explicit local OpenMythos patch to its pinned submodule."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUBMODULE = ROOT / "OpenMythos"
PATCH = ROOT / "patches" / "openmythos-local.patch"


def git_apply(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(SUBMODULE), "apply", *arguments, str(PATCH)],
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> int:
    if not (SUBMODULE / ".git").exists() and not (SUBMODULE / ".git").is_file():
        print("OpenMythos submodule is not initialized. Clone with --recurse-submodules.", file=sys.stderr)
        return 2
    if not PATCH.is_file() or PATCH.stat().st_size == 0:
        print(f"Local patch is missing or empty: {PATCH}", file=sys.stderr)
        return 2

    forward = git_apply("--check")
    if forward.returncode == 0:
        applied = git_apply()
        if applied.returncode != 0:
            print(applied.stderr.strip() or applied.stdout.strip(), file=sys.stderr)
            return applied.returncode or 1
        print("Applied MYTHIC's local OpenMythos research patch.")
        return 0

    reverse = git_apply("--reverse", "--check")
    if reverse.returncode == 0:
        print("MYTHIC's local OpenMythos patch is already applied.")
        return 0

    print(
        "OpenMythos does not match the expected pinned source; refusing to "
        "overwrite or partially apply the local patch.\n"
        f"Forward check: {forward.stderr.strip()}\n"
        f"Reverse check: {reverse.stderr.strip()}",
        file=sys.stderr,
    )
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
