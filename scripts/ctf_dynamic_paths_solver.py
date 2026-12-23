"""One-session, one-endpoint solver for HTB Dynamic Paths.

The client accepts only the spawned endpoint pinned by the MYTHIC adapter. It
does not scan, resolve alternate hosts, retry, or execute remote commands.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import sys
import time
from pathlib import Path
from typing import Any

EXPECTED_HOST = "154.57.164.72"
EXPECTED_PORT = 44911
TOTAL_ROUNDS = 100
FLAG_RE = re.compile(rb"HTB\{[^}\r\n]{1,200}\}")
ALLOW_LOOPBACK_TEST = False


class ProtocolError(RuntimeError):
    pass


class SolverFailure(RuntimeError):
    def __init__(self, message: str, metrics: dict[str, Any]):
        super().__init__(message)
        self.metrics = metrics


class Wire:
    def __init__(self, sock: socket.socket, transcript_path: Path):
        self.sock = sock
        self.buffer = bytearray()
        self.transcript_path = transcript_path
        self.transcript = bytearray()
        self.bytes_sent = 0
        self.bytes_received = 0

    def _record_recv(self, data: bytes) -> None:
        self.bytes_received += len(data)
        self.transcript.extend(b"< SERVER " + str(len(data)).encode() + b" >\n")
        self.transcript.extend(data)

    def _record_send(self, data: bytes) -> None:
        self.bytes_sent += len(data)
        self.transcript.extend(b"< CLIENT " + str(len(data)).encode() + b" >\n")
        self.transcript.extend(data)

    def _recv(self) -> None:
        data = self.sock.recv(65536)
        if not data:
            raise ProtocolError("remote endpoint closed the connection")
        self._record_recv(data)
        self.buffer.extend(data)
        if len(self.transcript) > 4 * 1024 * 1024:
            raise ProtocolError("session transcript exceeded the 4 MiB safety limit")

    def read_until(self, marker: bytes, *, max_bytes: int = 1024 * 1024) -> bytes:
        if not marker:
            raise ValueError("read marker cannot be empty")
        while True:
            index = self.buffer.find(marker)
            if index >= 0:
                end = index + len(marker)
                result = bytes(self.buffer[:end])
                del self.buffer[:end]
                return result
            if len(self.buffer) > max_bytes:
                raise ProtocolError("server output exceeded the bounded parser window")
            self._recv()

    def read_line(self, *, max_bytes: int = 16384) -> bytes:
        while True:
            index = self.buffer.find(b"\n")
            if index >= 0:
                result = bytes(self.buffer[: index + 1])
                del self.buffer[: index + 1]
                return result.rstrip(b"\r\n")
            if len(self.buffer) > max_bytes:
                raise ProtocolError("server line exceeded the bounded parser limit")
            self._recv()

    def send_line(self, value: str) -> None:
        data = value.encode("ascii") + b"\n"
        self.sock.sendall(data)
        self._record_send(data)

    def save_transcript(self) -> str | None:
        self.transcript_path.parent.mkdir(parents=True, exist_ok=True)
        raw = bytes(self.transcript)
        temporary = self.transcript_path.with_suffix(
            self.transcript_path.suffix + ".tmp"
        )
        with temporary.open("wb") as handle:
            handle.write(raw)
            handle.flush()
        temporary.replace(self.transcript_path)
        return hashlib.sha256(raw).hexdigest()


def minimum_path_sum(rows: int, cols: int, values: list[int]) -> int:
    if (
        type(rows) is not int
        or type(cols) is not int
        or not (2 <= rows <= 100 and 2 <= cols <= 100)
    ):
        raise ProtocolError("grid dimensions are outside the documented 2..100 range")
    if not isinstance(values, list) or len(values) != rows * cols:
        raise ProtocolError("grid cell count does not match its dimensions")
    if any(type(value) is not int or not 1 <= value <= 50 for value in values):
        raise ProtocolError("grid values are outside the documented 1..50 range")

    # One-dimensional DP: dp[c] is the best cost to reach the current row/column.
    dp = [0] * cols
    for r in range(rows):
        for c in range(cols):
            value = values[r * cols + c]
            if r == 0 and c == 0:
                dp[c] = value
            elif r == 0:
                dp[c] = dp[c - 1] + value
            elif c == 0:
                dp[c] += value
            else:
                dp[c] = min(dp[c], dp[c - 1]) + value
    return dp[-1]


def _nonempty_line(wire: Wire) -> bytes:
    for _ in range(8):
        line = wire.read_line()
        if line.strip():
            return line.strip()
    raise ProtocolError("could not locate the grid dimensions line")


def _parse_round(wire: Wire, round_number: int) -> tuple[int, int, list[int]]:
    dims = _nonempty_line(wire).split()
    if len(dims) != 2 or any(not token.isdigit() for token in dims):
        raise ProtocolError(f"round {round_number}: malformed grid dimensions")
    rows, cols = map(int, dims)
    if not (2 <= rows <= 100 and 2 <= cols <= 100):
        raise ProtocolError(f"round {round_number}: grid dimensions out of range")
    payload = wire.read_until(b"> ", max_bytes=rows * cols * 8 + 32768)
    # The prompt segment must contain exactly rows*cols integer cells.
    tokens = re.findall(rb"(?<![A-Za-z0-9_])-?\d+", payload[:-2])
    if len(tokens) != rows * cols:
        raise ProtocolError(
            f"round {round_number}: expected {rows * cols} cells, received {len(tokens)}"
        )
    values = [int(token) for token in tokens]
    if any(not 1 <= value <= 50 for value in values):
        raise ProtocolError(f"round {round_number}: cell value out of range")
    return rows, cols, values


def solve(
    host: str,
    port: int,
    transcript_path: Path,
    *,
    allow_loopback_test: bool = False,
) -> dict[str, Any]:
    started = time.monotonic()
    stage = "endpoint_validation"
    wire: Wire | None = None
    connected = False
    completed_rounds = 0
    answers: list[int] = []
    transcript_sha256 = None
    try:
        address = ipaddress.ip_address(host)
        if (
            address.version != 4
            or type(port) is not int
            or not 1 <= port <= 65535
            or (
                not address.is_global
                and not (allow_loopback_test and address.is_loopback)
            )
        ):
            raise ProtocolError(
                "endpoint must be the pinned public IPv4/port (loopback only in test harness)"
            )
        if not allow_loopback_test and (
            str(address) != EXPECTED_HOST or port != EXPECTED_PORT
        ):
            raise ProtocolError(
                "endpoint differs from the operator-pinned Dynamic Paths instance"
            )

        stage = "connect"
        with socket.create_connection((str(address), port), timeout=12) as sock:
            connected = True
            sock.settimeout(12)
            wire = Wire(sock, transcript_path)
            stage = "initial_banner"
            banner = wire.read_until(b"Test 1/100", max_bytes=65536)
            if b"Test 1/100" not in banner:
                raise ProtocolError("challenge did not announce round 1/100")
            for round_number in range(1, TOTAL_ROUNDS + 1):
                if round_number > 1:
                    stage = f"round_{round_number}_banner"
                    banner = wire.read_until(
                        f"Test {round_number}/100".encode("ascii"), max_bytes=65536
                    )
                    if f"Test {round_number}/100".encode("ascii") not in banner:
                        raise ProtocolError(
                            f"challenge did not announce round {round_number}/100"
                        )
                stage = f"round_{round_number}_parse"
                rows, cols, values = _parse_round(wire, round_number)
                answer = minimum_path_sum(rows, cols, values)
                stage = f"round_{round_number}_submit"
                wire.send_line(str(answer))
                answers.append(answer)
                completed_rounds = round_number

            stage = "flag_response"
            tail = wire.read_until(b"}", max_bytes=65536)
            match = FLAG_RE.search(tail)
            if not match:
                # The flag prefix may have arrived in a preceding receive chunk.
                transcript = bytes(wire.transcript)
                match = FLAG_RE.search(transcript)
            if not match:
                raise ProtocolError("100 rounds completed but no HTB flag was returned")
            flag = match.group(0).decode("ascii")
            stage = "transcript_persistence"
            transcript_sha256 = wire.save_transcript()
            return {
                "schema_version": 1,
                "challenge_id": "dynamic_paths",
                "host": str(address),
                "port": port,
                "flag": flag,
                "duration_ms": max(1, int((time.monotonic() - started) * 1000)),
                "request_bytes": wire.bytes_sent,
                "response_bytes": wire.bytes_received,
                "connection_established": True,
                "completed_rounds": completed_rounds,
                "total_rounds": TOTAL_ROUNDS,
                "answers_sha256": hashlib.sha256(
                    ",".join(map(str, answers)).encode()
                ).hexdigest(),
                "transcript_sha256": transcript_sha256,
                "protocol": "100 sequential grid minimum-path-sum rounds; right/down moves",
            }
    except (
        OSError,
        TimeoutError,
        ValueError,
        TypeError,
        ProtocolError,
        OverflowError,
    ) as exc:
        if wire is not None:
            try:
                transcript_sha256 = wire.save_transcript()
            except OSError:
                pass
        metrics = {
            "duration_ms": max(1, int((time.monotonic() - started) * 1000)),
            "request_bytes": wire.bytes_sent if wire is not None else 0,
            "response_bytes": wire.bytes_received if wire is not None else 0,
            "connection_established": connected,
            "failed_stage": stage,
            "completed_rounds": completed_rounds,
            "answers_sha256": hashlib.sha256(
                ",".join(map(str, answers)).encode()
            ).hexdigest(),
            "transcript_sha256": transcript_sha256,
        }
        raise SolverFailure(f"{stage}: {type(exc).__name__}: {exc}", metrics) from exc


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--transcript-path", type=Path, required=True)
    parser.add_argument(
        "--confirm-authorized-htb-instance", action="store_true", required=True
    )
    args = parser.parse_args()
    try:
        print(
            json.dumps(
                solve(args.host, args.port, args.transcript_path), separators=(",", ":")
            )
        )
        return 0
    except SolverFailure as exc:
        print(
            json.dumps(
                {
                    "error": type(exc).__name__,
                    "message": str(exc),
                    "metrics": exc.metrics,
                }
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
