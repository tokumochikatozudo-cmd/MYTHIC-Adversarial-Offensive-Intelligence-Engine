from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mythic_brain.ctf_tunnelmadness import (
    TunnelMadnessError,
    analyze_tunnelmadness_binary,
    execute_tunnelmadness_session,
)
from mythic_brain.agent_task_router import route_complete_htb_request


def _synthetic_elf() -> bytes:
    """Build a tiny-profile ELF header and valid 20-cube table for parser tests."""
    side = 20
    cell_size = 16
    maze_size = side**3 * cell_size
    maze_offset = 0x1000
    maze_address = 0x4000
    text_offset = maze_offset + maze_size
    text_address = 0x1000

    path = []
    x = y = z = 0
    path.append((x, y, z))
    for _ in range(19):
        z += 1
        path.append((x, y, z))
    for _ in range(19):
        y += 1
        path.append((x, y, z))
    for _ in range(19):
        x += 1
        path.append((x, y, z))

    maze = bytearray()
    walk = {point: 1 for point in path}
    walk[(0, 0, 0)] = 0
    walk[(19, 19, 19)] = 3
    for ix in range(side):
        for iy in range(side):
            for iz in range(side):
                cell_type = walk.get((ix, iy, iz), 2)
                maze.extend(struct.pack("<iiii", ix, iy, iz, cell_type))

    shstr = b"\x00.shstrtab\x00.strtab\x00.symtab\x00.rodata\x00.text\x00"
    shname = {
        ".shstrtab": shstr.index(b".shstrtab"),
        ".strtab": shstr.index(b".strtab"),
        ".symtab": shstr.index(b".symtab"),
        ".rodata": shstr.index(b".rodata"),
        ".text": shstr.index(b".text"),
    }
    strtab = b"\x00main\x00get_cell\x00prompt_and_update_pos\x00get_flag\x00maze\x00"
    names = {
        "main": strtab.index(b"main"),
        "get_cell": strtab.index(b"get_cell"),
        "prompt_and_update_pos": strtab.index(b"prompt_and_update_pos"),
        "get_flag": strtab.index(b"get_flag"),
        "maze": strtab.index(b"maze"),
    }
    strtab_offset = text_offset + 1
    shstr_offset = strtab_offset + len(strtab)
    symtab_offset = (shstr_offset + len(shstr) + 7) & ~7
    symbols = bytearray(24)
    for name in ("main", "get_cell", "prompt_and_update_pos", "get_flag"):
        symbols.extend(
            struct.pack("<IBBHQQ", names[name], 0x12, 0, 5, text_address, 1)
        )
    symbols.extend(
        struct.pack("<IBBHQQ", names["maze"], 0x11, 0, 4, maze_address, maze_size)
    )
    shoff = (symtab_offset + len(symbols) + 7) & ~7
    shnum = 6

    ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, 3, 62, 1, text_address, 0, shoff, 0,
        64, 0, 0, 64, shnum, 1,
    )
    raw = bytearray(shoff + shnum * 64)
    raw[:64] = header
    raw[maze_offset : maze_offset + maze_size] = maze
    raw[text_offset] = 0xC3
    raw[strtab_offset : strtab_offset + len(strtab)] = strtab
    raw[shstr_offset : shstr_offset + len(shstr)] = shstr
    raw[symtab_offset : symtab_offset + len(symbols)] = symbols

    def sh(index: int, name: str, kind: int, flags: int, addr: int,
           offset: int, size: int, link: int, info: int,
           align: int, entsize: int) -> None:
        raw[shoff + index * 64 : shoff + (index + 1) * 64] = struct.pack(
            "<IIQQQQIIQQ", shname.get(name, 0), kind, flags, addr,
            offset, size, link, info, align, entsize
        )

    sh(1, ".shstrtab", 3, 0, 0, shstr_offset, len(shstr), 0, 0, 1, 0)
    sh(2, ".strtab", 3, 0, 0, strtab_offset, len(strtab), 0, 0, 1, 0)
    sh(3, ".symtab", 2, 0, 0, symtab_offset, len(symbols), 2, 1, 8, 24)
    sh(4, ".rodata", 1, 2, maze_address, maze_offset, maze_size, 0, 0, 16, 0)
    sh(5, ".text", 1, 6, text_address, text_offset, 1, 0, 0, 16, 0)
    return bytes(raw)


def test_static_elf_parser_derives_reproducible_route() -> None:
    report = analyze_tunnelmadness_binary(_synthetic_elf())

    assert report["format"] == "ELF64"
    assert report["architecture"] == "x86-64"
    assert report["maze"]["dimensions"] == [20, 20, 20]
    assert report["maze"]["start"] == [0, 0, 0]
    assert report["maze"]["exit"] == [19, 19, 19]
    assert report["route"] == "U" * 19 + "F" * 19 + "R" * 19
    assert report["route_length"] == 57
    assert report["route_endpoint"] == [19, 19, 19]


@pytest.mark.parametrize("raw", [b"", b"not an elf", b"\x7fELF" + bytes(60)])
def test_static_parser_rejects_invalid_or_truncated_elf(raw: bytes) -> None:
    with pytest.raises(TunnelMadnessError):
        analyze_tunnelmadness_binary(raw)


class _FakeSocket:
    def __init__(self, response: bytes) -> None:
        self.response = response
        self.sent: list[bytes] = []
        self.closed = False
        self.timeout: float | None = None

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def sendall(self, payload: bytes) -> None:
        self.sent.append(payload)

    def shutdown(self, _how: int) -> None:
        pass

    def recv(self, limit: int) -> bytes:
        if not self.response:
            return b""
        chunk, self.response = self.response[:limit], self.response[limit:]
        return chunk

    def close(self) -> None:
        self.closed = True


def test_transport_is_one_connection_with_only_registered_moves() -> None:
    fake = _FakeSocket(b"Welcome HTB{MOCK_ONLY}\n")
    calls: list[tuple[tuple[str, int], float]] = []

    def connector(address: tuple[str, int], *, timeout: float) -> _FakeSocket:
        calls.append((address, timeout))
        return fake

    result = execute_tunnelmadness_session(
        "154.57.164.77", 35089, "UFR", connector=connector
    )

    assert len(calls) == 1
    assert calls[0][0] == ("154.57.164.77", 35089)
    assert fake.sent == [b"U\nF\nR\n"]
    assert fake.closed is True
    assert result["connection_count"] == 1
    assert result["automatic_retry"] is False
    assert result["flag"] == "HTB{MOCK_ONLY}"
    assert result["status"] == "completed_verified"


def test_transport_rejects_non_movement_input_before_connecting() -> None:
    calls: list[Any] = []

    def connector(*args: Any, **kwargs: Any) -> None:
        calls.append((args, kwargs))
        raise AssertionError("connector must not be called")

    with pytest.raises(TunnelMadnessError):
        execute_tunnelmadness_session(
            "154.57.164.77", 35089, "U; whoami", connector=connector
        )
    assert calls == []


def test_agent_router_requires_complete_explicit_challenge_context(
    tmp_path: Path,
) -> None:
    result = route_complete_htb_request(
        ["TunnelMadness sounds interesting."],
        downloads_dir=tmp_path,
    )
    assert result is None

    result = route_complete_htb_request(
        [
            "Solve the authorized Hack The Box TunnelMadness challenge "
            "from rev_tunnelmadness.zip at 154.57.164.77:35089."
        ],
        downloads_dir=tmp_path,
    )
    assert result is not None
    assert result["status"] == "blocked"
    assert "archive was not found" in result["message"]


def test_agent_router_creates_only_pinned_approval_gated_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive = tmp_path / "rev_tunnelmadness.zip"
    archive.write_bytes(b"test-archive-placeholder")
    calls: dict[str, Any] = {}

    import mythic_brain.intake as intake_module
    import mythic_brain.planning as planning_module
    import mythic_brain.adapter_dispatch as dispatch_module

    def fake_intake(paths: list[Path], *, instructions: str) -> dict[str, str]:
        calls["intake_paths"] = paths
        return {"intake_id": "intake-test"}

    def fake_plan(intake_id: str) -> dict[str, str]:
        calls["plan_intake"] = intake_id
        return {"plan_id": "plan-test"}

    def fake_workflow(
        task_class_id: str, **kwargs: Any
    ) -> dict[str, Any]:
        calls["workflow_task"] = task_class_id
        calls["workflow_args"] = kwargs
        return {
            "workflow_id": "wf-test",
            "state": "awaiting_approval",
            "approval_code": "APPROVAL-TEST",
        }

    monkeypatch.setattr(intake_module, "create_intake", fake_intake)
    monkeypatch.setattr(planning_module, "create_plan", fake_plan)
    monkeypatch.setattr(dispatch_module, "create_universal_workflow", fake_workflow)

    request = (
        "Solve the authorized Hack The Box reverse-engineering challenge "
        "TunnelMadness using rev_tunnelmadness at 154.57.164.77:35089."
    )
    seen: set[str] = set()
    result = route_complete_htb_request(
        [request], processed_digests=seen, downloads_dir=tmp_path
    )

    assert result is not None and result["status"] == "workflow_created"
    assert result["workflow_state"] == "awaiting_approval"
    assert result["execution_started"] is False
    assert result["network_access"] is False
    assert result["endpoint"] == {
        "host": "154.57.164.77", "port": 35089, "protocol": "TCP"
    }
    assert calls["workflow_task"] == "ctf_tunnelmadness_execution"
    assert calls["workflow_args"]["host"] == "154.57.164.77"
    assert calls["workflow_args"]["port"] == 35089
    assert "tunnelmadness-workflow-run" in result["next_command"]

    duplicate = route_complete_htb_request(
        [request], processed_digests=seen, downloads_dir=tmp_path
    )
    assert duplicate is not None and duplicate["status"] == "already_routed"
