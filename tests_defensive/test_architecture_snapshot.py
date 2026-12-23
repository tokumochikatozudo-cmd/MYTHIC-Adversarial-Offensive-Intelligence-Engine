from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mythic_brain.architecture_snapshot import (
    MAX_ARCHITECTURE_SNAPSHOT_BYTES,
    load_architecture_snapshot,
)


class ArchitectureSnapshotTests(unittest.TestCase):
    def test_snapshot_is_content_addressed_and_stable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "MYTHIC_ARCHITECTURE.md"
            source.write_text("Architecture v1\n", encoding="utf-8")
            first = load_architecture_snapshot(root)
            second = load_architecture_snapshot(root)
            self.assertEqual(first, second)
            self.assertEqual(len(first["sha256"]), 64)
            self.assertTrue(first["version"].startswith("v1-"))
            source.write_text("Architecture v2\n", encoding="utf-8")
            changed = load_architecture_snapshot(root)
            self.assertNotEqual(changed["sha256"], first["sha256"])
            self.assertNotEqual(changed["version"], first["version"])

    def test_snapshot_rejects_oversized_and_symlink_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "MYTHIC_ARCHITECTURE.md"
            source.write_bytes(b"x" * (MAX_ARCHITECTURE_SNAPSHOT_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "24 KiB"):
                load_architecture_snapshot(root)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            external = root / "outside.md"
            external.write_text("not in repository root", encoding="utf-8")
            try:
                (root / "MYTHIC_ARCHITECTURE.md").symlink_to(external)
            except OSError:
                self.skipTest("Windows symlink creation is not enabled for this account")
            with self.assertRaisesRegex(ValueError, "regular file"):
                load_architecture_snapshot(root)


if __name__ == "__main__":
    unittest.main()
