from __future__ import annotations

"""Static ELF/maze analysis and one-shot transport for HTB TunnelMadness.

The solver never executes the supplied binary. It validates the challenge ELF
profile, reads the embedded maze table, and computes a shortest path. The
optional transport accepts only that route and opens one TCP connection to the
exact operator-pinned IPv4/port. It never scans, retries, or expands scope.
"""

import collections
import hashlib
import re
import socket
import struct
import time
from typing import Any, Callable

from .ctf_instance import CTFInstanceError, validate_ctf_endpoint

CHALLENGE_ID = "tunnelmadness"
EXPECTED_ARCHIVE_NAME = "rev_tunnelmadness.zip"
EXPECTED_MEMBER_NAME = "rev_tunnelmadness/tunnel"
EXPECTED_BINARY_SHA256 = "58f55828da6e94c33731837d127f68742ac66dcea43958080bcf09eec2aac29d"
GRID_SIDE = 20
CELL_BYTES = 16
MAX_BINARY_BYTES = 2_000_000
MAX_SERVER_OUTPUT_BYTES = 128 * 1024
SESSION_CONNECT_TIMEOUT = 8.0
SESSION_READ_TIMEOUT = 1.5
SESSION_TOTAL_SECONDS = 18.0

DIRECTIONS = {
    "L": (-1, 0, 0),
    "R": (1, 0, 0),
    "B": (0, -1, 0),
    "F": (0, 1, 0),
    "D": (0, 0, -1),
    "U": (0, 0, 1),
}
FLAG_RE = re.compile(rb"HTB\{[^\r\n\x00]{1,160}\}")


class TunnelMadnessError(RuntimeError):
    """A TunnelMadness artifact or single-session operation is invalid."""


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _slice(raw: bytes, offset: int, size: int, label: str) -> bytes:
    if type(offset) is not int or type(size) is not int or offset < 0 or size < 0:
        raise TunnelMadnessError(f"invalid {label} bounds")
    if offset + size > len(raw):
        raise TunnelMadnessError(f"truncated ELF {label}")
    return raw[offset : offset + size]


def _c_string(table: bytes, offset: int, label: str) -> str:
    if type(offset) is not int or not 0 <= offset < len(table):
        raise TunnelMadnessError(f"ELF {label} name offset is invalid")
    end = table.find(b"\x00", offset)
    if end < 0:
        raise TunnelMadnessError(f"ELF {label} name is unterminated")
    try:
        return table[offset:end].decode("ascii")
    except UnicodeDecodeError as exc:
        raise TunnelMadnessError(f"ELF {label} name is not ASCII") from exc


def analyze_tunnelmadness_binary(raw: bytes) -> dict[str, Any]:
    """Validate the registered ELF profile and solve its embedded 3-D maze."""
    if not isinstance(raw, bytes) or not 64 <= len(raw) <= MAX_BINARY_BYTES:
        raise TunnelMadnessError("challenge binary is missing or exceeds its size limit")
    if raw[:4] != b"\x7fELF":
        raise TunnelMadnessError("challenge member is not an ELF executable")

    header = struct.unpack("<16sHHIQQQIHHHHHH", _slice(raw, 0, 64, "header"))
    ident, e_type, e_machine, e_version = header[:4]
    e_shoff, e_shentsize, e_shnum, e_shstrndx = (
        header[6], header[11], header[12], header[13]
    )
    if (
        ident[4:7] != bytes((2, 1, 1))
        or e_type not in {2, 3}
        or e_machine != 62
        or e_version != 1
        or e_shentsize != 64
        or not 1 <= e_shnum <= 128
        or not 0 <= e_shstrndx < e_shnum
    ):
        raise TunnelMadnessError(
            "ELF class, endianness, architecture or section table is outside the registered profile"
        )

    sections: list[dict[str, Any]] = []
    for index in range(e_shnum):
        values = struct.unpack(
            "<IIQQQQIIQQ",
            _slice(raw, e_shoff + index * e_shentsize, 64, "section header"),
        )
        sections.append({
            "name_offset": values[0],
            "type": values[1],
            "address": values[3],
            "offset": values[4],
            "size": values[5],
            "link": values[6],
            "entry_size": values[9],
        })
    name_section = sections[e_shstrndx]
    section_names = _slice(
        raw, name_section["offset"], name_section["size"], "section-name table"
    )
    for section in sections:
        section["name"] = _c_string(
            section_names, section["name_offset"], "section"
        )

    symbols: dict[str, dict[str, int]] = {}
    for section in sections:
        if section["type"] != 2:  # SHT_SYMTAB
            continue
        if section["entry_size"] != 24 or not 0 <= section["link"] < len(sections):
            raise TunnelMadnessError("ELF symbol table has an unsupported layout")
        string_section = sections[section["link"]]
        strings = _slice(
            raw, string_section["offset"], string_section["size"], "symbol strings"
        )
        if section["size"] % 24:
            raise TunnelMadnessError("ELF symbol table has a partial entry")
        for offset in range(
            section["offset"], section["offset"] + section["size"], 24
        ):
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack(
                "<IBBHQQ", _slice(raw, offset, 24, "symbol entry")
            )
            if not st_name:
                continue
            name = _c_string(strings, st_name, "symbol")
            if name:
                symbols[name] = {
                    "value": st_value,
                    "size": st_size,
                    "section_index": st_shndx,
                    "type": st_info & 0x0F,
                }

    required = {"main", "get_cell", "prompt_and_update_pos", "get_flag", "maze"}
    missing = sorted(required - set(symbols))
    if missing:
        raise TunnelMadnessError(
            "ELF does not match the registered TunnelMadness symbol profile: "
            + ", ".join(missing)
        )
    maze_symbol = symbols["maze"]
    if maze_symbol["section_index"] >= len(sections):
        raise TunnelMadnessError("maze symbol references an invalid ELF section")
    maze_section = sections[maze_symbol["section_index"]]
    expected_size = GRID_SIDE**3 * CELL_BYTES
    if (
        maze_section["name"] != ".rodata"
        or maze_symbol["size"] != expected_size
        or maze_symbol["value"] < maze_section["address"]
        or maze_symbol["value"] + maze_symbol["size"]
        > maze_section["address"] + maze_section["size"]
    ):
        raise TunnelMadnessError(
            "embedded maze symbol is outside the expected read-only data profile"
        )
    maze_offset = (
        maze_section["offset"] + maze_symbol["value"] - maze_section["address"]
    )
    maze_raw = _slice(raw, maze_offset, expected_size, "maze data")

    cells: list[tuple[int, int, int, int]] = []
    counts: collections.Counter[int] = collections.Counter()
    starts: list[tuple[int, int, int]] = []
    exits: list[tuple[int, int, int]] = []
    for index in range(GRID_SIDE**3):
        x, y, z, cell_type = struct.unpack_from(
            "<iiii", maze_raw, index * CELL_BYTES
        )
        expected = (index // 400, (index // 20) % 20, index % 20)
        if (x, y, z) != expected or cell_type not in {0, 1, 2, 3}:
            raise TunnelMadnessError(
                "maze cell coordinates or type values do not match the registered profile"
            )
        cells.append((x, y, z, cell_type))
        counts[cell_type] += 1
        if cell_type == 0:
            starts.append((x, y, z))
        elif cell_type == 3:
            exits.append((x, y, z))
    if starts != [(0, 0, 0)] or len(exits) != 1:
        raise TunnelMadnessError(
            "maze must contain one start at origin and exactly one exit"
        )

    walkable = {
        (x, y, z)
        for x, y, z, cell_type in cells
        if cell_type in {0, 1, 3}
    }
    start, goal = starts[0], exits[0]
    queue = collections.deque([start])
    previous: dict[tuple[int, int, int], tuple[int, int, int] | None] = {
        start: None
    }
    previous_move: dict[tuple[int, int, int], str] = {}
    while queue:
        current = queue.popleft()
        if current == goal:
            break
        for command, delta in DIRECTIONS.items():
            next_cell = tuple(
                current[axis] + delta[axis] for axis in range(3)
            )
            if next_cell in walkable and next_cell not in previous:
                previous[next_cell] = current
                previous_move[next_cell] = command
                queue.append(next_cell)
    if goal not in previous:
        raise TunnelMadnessError("maze exit is not reachable from its start")

    route: list[str] = []
    cursor = goal
    while cursor != start:
        route.append(previous_move[cursor])
        parent = previous[cursor]
        if parent is None:
            raise TunnelMadnessError("maze path reconstruction failed")
        cursor = parent
    route_text = "".join(reversed(route))
    position = start
    for command in route_text:
        delta = DIRECTIONS[command]
        position = tuple(position[axis] + delta[axis] for axis in range(3))
    if position != goal:
        raise TunnelMadnessError(
            "computed route does not terminate at the registered exit"
        )

    return {
        "challenge_id": CHALLENGE_ID,
        "format": "ELF64",
        "endianness": "little",
        "architecture": "x86-64",
        "file_type": "PIE/shared-object form" if e_type == 3 else "executable",
        "binary_sha256": sha256(raw),
        "binary_bytes": len(raw),
        "required_symbols": {
            name: {
                "value": symbols[name]["value"],
                "size": symbols[name]["size"],
            }
            for name in sorted(required)
        },
        "maze": {
            "dimensions": [GRID_SIDE, GRID_SIDE, GRID_SIDE],
            "cell_bytes": CELL_BYTES,
            "cell_type_counts": {
                str(key): counts[key] for key in sorted(counts)
            },
            "start": list(start),
            "exit": list(goal),
            "reachable_cells": len(previous),
            "maze_sha256": sha256(maze_raw),
        },
        "input_model": {
            "accepted_moves": list(DIRECTIONS),
            "direction_vectors": {
                key: list(value) for key, value in DIRECTIONS.items()
            },
            "wall_cell_type": 2,
            "exit_cell_type": 3,
        },
        "route": route_text,
        "route_length": len(route_text),
        "route_endpoint": list(position),
    }


def execute_tunnelmadness_session(
    host: str,
    port: int,
    route: str,
    *,
    connector: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Send a validated movement sequence in one connection; never reconnect."""
    try:
        normalized_host, normalized_port = validate_ctf_endpoint(host, port)
    except CTFInstanceError as exc:
        raise TunnelMadnessError(str(exc)) from exc
    if not isinstance(route, str) or not 1 <= len(route) <= GRID_SIDE**3:
        raise TunnelMadnessError(
            "solver route is missing or outside the registered move limit"
        )
    if any(move not in DIRECTIONS for move in route):
        raise TunnelMadnessError(
            "solver route contains a command outside the six registered moves"
        )

    payload = b"\n".join(move.encode("ascii") for move in route) + b"\n"
    connect = connector or socket.create_connection
    received = bytearray()
    started = time.monotonic()
    connection = connect(
        (normalized_host, normalized_port), timeout=SESSION_CONNECT_TIMEOUT
    )
    try:
        connection.settimeout(SESSION_READ_TIMEOUT)
        connection.sendall(payload)
        try:
            connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        while time.monotonic() - started < SESSION_TOTAL_SECONDS:
            try:
                chunk = connection.recv(
                    min(8192, MAX_SERVER_OUTPUT_BYTES + 1 - len(received))
                )
            except socket.timeout:
                break
            if not chunk:
                break
            received.extend(chunk)
            if len(received) > MAX_SERVER_OUTPUT_BYTES:
                raise TunnelMadnessError(
                    "challenge response exceeded the output limit"
                )
    finally:
        connection.close()

    server_output = bytes(received)
    flag_match = FLAG_RE.search(server_output)
    return {
        "endpoint": {
            "host": normalized_host,
            "port": normalized_port,
            "protocol": "TCP",
        },
        "connection_count": 1,
        "automatic_retry": False,
        "client_input": payload,
        "server_output": server_output,
        "client_input_sha256": sha256(payload),
        "server_output_sha256": sha256(server_output),
        "flag": flag_match.group(0).decode("ascii", "replace")
        if flag_match
        else None,
        "status": "completed_verified" if flag_match else "response_without_flag",
    }
