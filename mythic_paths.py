"""Canonical paths for local MYTHIC state kept outside the Git repository."""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent


def private_data_root() -> Path:
    """Return workspace-level private storage unless explicitly overridden."""
    configured = os.environ.get("MYTHIC_DATA_DIR", "").strip()
    root = Path(configured).expanduser() if configured else REPO_ROOT.parent / "private"
    return root.resolve(strict=False)
