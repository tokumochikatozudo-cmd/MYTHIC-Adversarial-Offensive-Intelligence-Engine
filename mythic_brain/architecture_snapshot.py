"""Build the bounded, content-addressed MYTHIC architecture snapshot."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

MAX_ARCHITECTURE_SNAPSHOT_BYTES = 24 * 1024
_VERSION_PREFIX = "v1"
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def load_architecture_snapshot(root: Path | None = None) -> dict[str, str]:
    """Read only MYTHIC_ARCHITECTURE.md and return ARTEX's validated payload.

    The version includes a content hash prefix, so a changed snapshot always
    receives a new immutable ARTEX version while an identical retry is stable.
    """
    repository_root = (root or Path(__file__).resolve().parents[1]).resolve(strict=True)
    source = repository_root / "MYTHIC_ARCHITECTURE.md"
    if source.is_symlink() or source.resolve(strict=True).parent != repository_root:
        raise ValueError("MYTHIC architecture snapshot must be a regular file in the repository root")
    try:
        raw = source.read_bytes()
    except OSError as exc:
        raise ValueError("MYTHIC architecture snapshot file could not be read") from exc
    if not 1 <= len(raw) <= MAX_ARCHITECTURE_SNAPSHOT_BYTES:
        raise ValueError("MYTHIC architecture snapshot must be between 1 byte and 24 KiB")
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("MYTHIC architecture snapshot must be valid UTF-8") from exc
    if not content.strip() or "\x00" in content:
        raise ValueError("MYTHIC architecture snapshot is empty or contains NUL bytes")
    digest = hashlib.sha256(raw).hexdigest()
    version = f"{_VERSION_PREFIX}-{digest[:16]}"
    if not _VERSION_RE.fullmatch(version):
        raise ValueError("MYTHIC architecture snapshot version is invalid")
    return {"version": version, "sha256": digest, "content": content}
