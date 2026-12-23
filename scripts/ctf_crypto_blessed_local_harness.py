"""Loopback-only integration harness for the crypto_blessed client and source."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from mythic_paths import private_data_root


class ChallengeBridge(socketserver.BaseRequestHandler):
    server: LoopbackServer

    def handle(self) -> None:
        process = subprocess.Popen(
            [sys.executable, str(self.server.source_path)],
            cwd=self.server.source_path.parent,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            shell=False,
        )

        def send_output() -> None:
            assert process.stdout is not None
            while chunk := process.stdout.read(4096):
                try:
                    self.request.sendall(chunk)
                except OSError:
                    break

        def send_input() -> None:
            assert process.stdin is not None
            try:
                while chunk := self.request.recv(4096):
                    process.stdin.write(chunk)
                    process.stdin.flush()
            except OSError:
                pass
            finally:
                process.stdin.close()

        def drain_stderr() -> None:
            assert process.stderr is not None
            while process.stderr.read(4096):
                pass

        threads = [
            threading.Thread(target=send_output, daemon=True),
            threading.Thread(target=send_input, daemon=True),
            threading.Thread(target=drain_stderr, daemon=True),
        ]
        for thread in threads:
            thread.start()
        threads[1].join(timeout=20)
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


class LoopbackServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, source_path: Path):
        self.source_path = source_path
        super().__init__(("127.0.0.1", 0), ChallengeBridge)


def main() -> int:
    local_app_data = private_data_root()
    source_blob = (
        local_app_data
        / "MYTHIC"
        / "intake"
        / "objects"
        / "sha256"
        / "13"
        / "13c44f1232cb393c1dd2861f1dbf2379d2622e44173a1bc2adeafd2760d26aeb"
    )
    if not source_blob.is_file():
        raise SystemExit("preserved challenge source blob is missing")
    temp_root = Path(tempfile.mkdtemp(prefix="mythic-ctf-local-"))
    try:
        source_path = temp_root / "server.py"
        shutil.copyfile(source_blob, source_path)
        (temp_root / "flag.txt").write_text("HTB{LOCAL_TEST_ONLY}\n", encoding="utf-8")
        solver_path = Path(__file__).with_name("ctf_crypto_blessed_solver.py")
        spec = importlib.util.spec_from_file_location(
            "crypto_blessed_solver", solver_path
        )
        if spec is None or spec.loader is None:
            raise SystemExit("cannot load solver module")
        solver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(solver)
        server = LoopbackServer(source_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            solver.ALLOW_LOOPBACK_TEST = True
            result = solver.solve("127.0.0.1", server.server_address[1])
            if result.get("flag") != "HTB{LOCAL_TEST_ONLY}":
                raise SystemExit(
                    "loopback integration returned an unexpected test flag"
                )
            print(
                json.dumps(
                    {
                        "status": "passed",
                        "transport": "loopback_only",
                        "flag_assertion": "HTB{LOCAL_TEST_ONLY}",
                        "verified_rounds": result["verified_rounds"],
                        "request_bytes": result["request_bytes"],
                        "response_bytes": result["response_bytes"],
                    },
                    indent=2,
                )
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        try:
            solver.solve("127.0.0.1", server.server_address[1])
        except solver.SolverFailure as exc:
            if (
                exc.metrics.get("failed_stage") != "connect"
                or exc.metrics.get("connection_established") is not False
                or exc.metrics.get("request_bytes") != 0
                or exc.metrics.get("response_bytes") != 0
            ):
                raise SystemExit(
                    "connect-failure telemetry did not reflect measured state"
                )
            print("connect_failure_metrics: passed (no TCP session established)")
        else:
            raise SystemExit(
                "closed loopback endpoint unexpectedly accepted a connection"
            )
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
