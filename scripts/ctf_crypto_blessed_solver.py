"""Single-instance HTB crypto_blessed client.

This client is intentionally pinned to the operator-provided challenge endpoint.
It does not scan, resolve alternate hosts, retry, or accept arbitrary commands.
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
from typing import Any

from py_ecc.bls.ciphersuites import G2ProofOfPossession as bls
from py_ecc.bls.g2_primitives import G1_to_pubkey, pubkey_to_G1
from py_ecc.bls.point_compression import compress_G1
from py_ecc.optimized_bls12_381 import G1, add, curve_order, multiply, neg

EXPECTED_HOST = "154.57.164.74"
EXPECTED_PORT = 37961
MAX_FRAME_BYTES = 128 * 1024
MAX_SESSION_SECONDS = 240
ALLOW_LOOPBACK_TEST = False
FLAG_RE = re.compile(r"^HTB\{[^}\r\n]{1,160}\}$")


class ProtocolError(RuntimeError):
    pass


class SolverFailure(ProtocolError):
    def __init__(self, message: str, metrics: dict[str, Any]) -> None:
        super().__init__(message)
        self.metrics = metrics


class Wire:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buffer = bytearray()
        self.bytes_sent = 0
        self.bytes_received = 0

    def send_line(self, value: str) -> None:
        payload = value.encode("ascii") + b"\n"
        self.sock.sendall(payload)
        self.bytes_sent += len(payload)

    def read_until(
        self, markers: tuple[bytes, ...], deadline: float
    ) -> tuple[bytes, bytes]:
        while True:
            matches = [(self.buffer.find(marker), marker) for marker in markers]
            matches = [(index, marker) for index, marker in matches if index >= 0]
            if matches:
                index, marker = min(matches, key=lambda item: item[0])
                end = index + len(marker)
                frame = bytes(self.buffer[:end])
                del self.buffer[:end]
                return frame, marker
            if len(self.buffer) > MAX_FRAME_BYTES:
                raise ProtocolError("challenge response exceeded the frame limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("challenge protocol deadline expired")
            self.sock.settimeout(min(10.0, remaining))
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ProtocolError("challenge closed the connection unexpectedly")
            self.buffer.extend(chunk)
            self.bytes_received += len(chunk)

    @staticmethod
    def response_json(frame: bytes) -> Any:
        for line in frame.splitlines():
            candidate = line.strip()
            if candidate.startswith((b"{", b"[")):
                try:
                    value = json.loads(candidate.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(value, (dict, list)):
                    return value
        raise ProtocolError("challenge response did not contain a JSON object")


def _expect_ok(value: dict[str, Any], operation: str) -> dict[str, Any]:
    if "error" in value:
        raise ProtocolError(f"{operation} rejected by challenge: {value['error']}")
    return value


def solve(host: str, port: int) -> dict[str, Any]:
    if not isinstance(host, str):
        raise ProtocolError("challenge host must be a literal IPv4 string")
    try:
        parsed_host = ipaddress.ip_address(host)
    except (TypeError, ValueError) as exc:
        raise ProtocolError("challenge host must be a literal IP address") from exc
    if (
        parsed_host.version != 4
        or not (
            parsed_host.is_global or (ALLOW_LOOPBACK_TEST and parsed_host.is_loopback)
        )
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        raise ProtocolError(
            "challenge endpoint is outside the approved single-instance policy"
        )
    host = str(parsed_host)

    started = time.monotonic()
    deadline = started + MAX_SESSION_SECONDS
    stage = "connect"
    wire: Wire | None = None
    connection_established = False
    try:
        connection = socket.create_connection((host, port), timeout=12.0)
        connection_established = True
        stage = "initial_prompt"
        with connection as sock:
            sock.settimeout(10.0)
            wire = Wire(sock)
            wire.read_until((b"> ",), deadline)

            # Create one known verified key. Its secret key is used only in memory
            # to authenticate the list request and is never written to an artifact.
            stage = "create_robot"
            wire.send_line(json.dumps({"cmd": "create"}, separators=(",", ":")))
            created_frame, _ = wire.read_until((b"> ",), deadline)
            created = _expect_ok(Wire.response_json(created_frame), "create")
            secret_key = int(created["sk"], 16)
            robot_id = str(created["robot_id"])
            if secret_key <= 0 or secret_key >= curve_order:
                raise ProtocolError("challenge returned an invalid secret-key scalar")

            stage = "authenticated_robot_list"
            list_signature = bls.Sign(secret_key, b"list").hex()
            wire.send_line(
                json.dumps(
                    {"cmd": "list", "robot_id": robot_id, "sig": list_signature},
                    separators=(",", ":"),
                )
            )
            listed_frame, _ = wire.read_until((b"> ",), deadline)
            listed = Wire.response_json(listed_frame)
            if not isinstance(listed, list) or not listed:
                raise ProtocolError(
                    "authenticated robot listing was empty or malformed"
                )

            aggregate_public_key = None
            for item in listed:
                if not isinstance(item, dict) or not isinstance(item.get("pk"), str):
                    raise ProtocolError("robot listing contains a malformed public key")
                point = pubkey_to_G1(bytes.fromhex(item["pk"]))
                aggregate_public_key = (
                    point
                    if aggregate_public_key is None
                    else add(aggregate_public_key, point)
                )
            if aggregate_public_key is None:
                raise ProtocolError("no registered public keys were returned")

            # Rogue-key aggregation: choose the new key so the sum of all verified
            # public keys becomes the standard G1 generator. The challenge's proof
            # transcript is also bypassable: x=-1 makes C=-pk; either branch can
            # then be answered with -1 or 0 respectively, without knowing its key.
            stage = "join_rogue_public_key"
            rogue_point = add(G1, neg(aggregate_public_key))
            rogue_public_key = G1_to_pubkey(rogue_point).hex()
            stage = "64_round_proof_of_possession"
            wire.send_line(
                json.dumps(
                    {"cmd": "join", "pk": rogue_public_key}, separators=(",", ":")
                )
            )
            joined_frame, _ = wire.read_until((b"> ",), deadline)
            joined = _expect_ok(Wire.response_json(joined_frame), "join")
            rogue_robot_id = str(joined["robot_id"])

            wire.send_line(
                json.dumps(
                    {"cmd": "verify", "robot_id": rogue_robot_id},
                    separators=(",", ":"),
                )
            )
            wire.read_until(
                (b"Take a random value x and send me C = x * pk (hex): ",), deadline
            )
            x = curve_order - 1
            compressed_c = format(int(compress_G1(multiply(rogue_point, x))), "x")
            branch_markers = (b"Give me x (hex): ", b"Give me (sk + x) (hex): ")
            for round_index in range(64):
                wire.send_line(compressed_c)
                _frame, marker = wire.read_until(branch_markers, deadline)
                wire.send_line(format(x, "x") if marker == branch_markers[0] else "0")
                if round_index != 63:
                    wire.read_until(
                        (b"Take a random value x and send me C = x * pk (hex): ",),
                        deadline,
                    )
            verified_frame, _ = wire.read_until((b"> ",), deadline)
            verified = _expect_ok(Wire.response_json(verified_frame), "verify")
            if verified.get("msg") != "Robot verified":
                raise ProtocolError("challenge did not confirm robot verification")

            stage = "aggregate_signature_authorization"
            aggregate_signature = bls.Sign(1, b"unveil_secrets").hex()
            wire.send_line(
                json.dumps(
                    {"cmd": "unveil_secrets", "sig": aggregate_signature},
                    separators=(",", ":"),
                )
            )
            result_frame, _ = wire.read_until((b"> ",), deadline)
            result = _expect_ok(Wire.response_json(result_frame), "unveil_secrets")
            flag = result.get("flag")
            if result.get("msg") != "Secrets have been unveiled!" or not isinstance(
                flag, str
            ):
                raise ProtocolError(
                    "challenge response did not contain the expected success result"
                )
            if not FLAG_RE.fullmatch(flag):
                raise ProtocolError(
                    "returned value does not match the expected HTB flag format"
                )

            return {
                "schema_version": 1,
                "challenge_id": "crypto_blessed",
                "host": host,
                "port": port,
                "flag": flag,
                "duration_ms": max(1, int((time.monotonic() - started) * 1000)),
                "request_bytes": wire.bytes_sent,
                "response_bytes": wire.bytes_received,
                "connection_established": True,
                "final_stage": "completed",
                "verified_rounds": 64,
                "registered_robot_count_before_join": len(listed),
                "protocol_steps": [
                    "create",
                    "list",
                    "join",
                    "verify_64_rounds",
                    "unveil_secrets",
                ],
                "server_result_sha256": hashlib.sha256(result_frame).hexdigest(),
            }
    except (
        ProtocolError,
        OSError,
        TimeoutError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        OverflowError,
    ) as exc:
        metrics = {
            "duration_ms": max(1, int((time.monotonic() - started) * 1000)),
            "request_bytes": wire.bytes_sent if wire is not None else 0,
            "response_bytes": wire.bytes_received if wire is not None else 0,
            "connection_established": connection_established,
            "failed_stage": stage,
        }
        raise SolverFailure(f"{stage}: {type(exc).__name__}: {exc}", metrics) from exc


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=EXPECTED_HOST)
    parser.add_argument("--port", type=int, default=EXPECTED_PORT)
    parser.add_argument(
        "--confirm-authorized-htb-instance", action="store_true", required=True
    )
    args = parser.parse_args()
    try:
        print(json.dumps(solve(args.host, args.port), separators=(",", ":")))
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
    except (
        ProtocolError,
        OSError,
        TimeoutError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        OverflowError,
    ) as exc:  # bounded CLI boundary; details go to stderr only
        print(
            json.dumps({"error": type(exc).__name__, "message": str(exc)}),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
