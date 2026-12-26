from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from mythic_brain.solver_generalization import main as benchmark_main

    return benchmark_main()


if __name__ == "__main__":
    raise SystemExit(main())
