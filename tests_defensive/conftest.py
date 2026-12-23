from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def isolate_execution_telemetry(tmp_path, monkeypatch):
    """Keep mocked adapter transports from contaminating the operator ledger."""
    from mythic_brain import execution_telemetry

    monkeypatch.setattr(
        execution_telemetry,
        "default_telemetry_path",
        lambda: tmp_path / "execution-telemetry.sqlite3",
    )
