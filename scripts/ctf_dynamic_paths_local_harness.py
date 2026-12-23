"""Loopback-only 100-round protocol harness for the Dynamic Paths solver."""

from __future__ import annotations

import json
import socketserver
import threading
from pathlib import Path

from ctf_dynamic_paths_solver import solve


class DynamicPathsHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.wfile.write(b"HTB Dynamic Paths local integration\nTest 1/100\n")
        self.wfile.flush()
        for round_number in range(1, 101):
            rows = 2 + (round_number % 5)
            cols = 2 + ((round_number * 3) % 5)
            values = [
                ((index * 7 + round_number * 11) % 50) + 1
                for index in range(rows * cols)
            ]
            self.wfile.write(f"{rows} {cols}\n".encode())
            self.wfile.write((" ".join(map(str, values)) + "\n> ").encode())
            self.wfile.flush()
            received = self.rfile.readline(64).strip()
            expected = solve_expected(rows, cols, values)
            if received != str(expected).encode():
                self.wfile.write(b"Incorrect answer\n")
                self.wfile.flush()
                return
            if round_number < 100:
                self.wfile.write(f"\nTest {round_number + 1}/100\n".encode())
                self.wfile.flush()
        self.wfile.write(b"\nAll tests passed! HTB{LOCAL_TEST_ONLY}\n")
        self.wfile.flush()


def solve_expected(rows: int, cols: int, values: list[int]) -> int:
    dp = [0] * cols
    for row in range(rows):
        for col in range(cols):
            value = values[row * cols + col]
            if row == 0 and col == 0:
                dp[col] = value
            elif row == 0:
                dp[col] = dp[col - 1] + value
            elif col == 0:
                dp[col] += value
            else:
                dp[col] = min(dp[col], dp[col - 1]) + value
    return dp[-1]


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    server = Server(("127.0.0.1", 0), DynamicPathsHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    transcript = Path(__file__).resolve().parent / "dynamic_paths_local_transcript.bin"
    try:
        result = solve(
            "127.0.0.1", server.server_address[1], transcript, allow_loopback_test=True
        )
        if (
            result.get("flag") != "HTB{LOCAL_TEST_ONLY}"
            or result.get("completed_rounds") != 100
        ):
            raise SystemExit(
                "local protocol integration did not complete all 100 rounds"
            )
        print(
            json.dumps(
                {
                    "status": "passed",
                    "transport": "loopback_only",
                    "rounds": "100/100",
                    "flag_assertion": "HTB{LOCAL_TEST_ONLY}",
                    "duration_ms": result["duration_ms"],
                    "request_bytes": result["request_bytes"],
                    "response_bytes": result["response_bytes"],
                    "transcript_sha256": result["transcript_sha256"],
                },
                indent=2,
            )
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        transcript.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
