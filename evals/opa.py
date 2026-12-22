"""Start and stop a local Open Policy Agent (OPA) server loaded with the gateway policy.

Used by the test suite (through tests/conftest.py) and by the gateway evaluation runner.
Honours OPA_URL: when it is set, no server is started and that address is used instead.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_DIR = REPO_ROOT / "policy" / "gateway"


class OpaUnavailableError(RuntimeError):
    """No OPA binary on PATH and OPA_URL is not set."""


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _wait_until_healthy(url: str, process: subprocess.Popen[bytes], timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"opa exited with status {process.returncode}")
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=1) as response:  # noqa: S310
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.1)
    raise RuntimeError(f"opa did not become healthy within {timeout} seconds")


class OpaServer:
    """Context manager. `with OpaServer() as url:` yields the base URL of a running server."""

    def __init__(self, policy_dir: Path = POLICY_DIR) -> None:
        self._policy_dir = policy_dir
        self._process: subprocess.Popen[bytes] | None = None
        self.url = ""

    def __enter__(self) -> str:
        configured = os.environ.get("OPA_URL")
        if configured:
            self.url = configured
            return self.url
        binary = shutil.which("opa")
        if binary is None:
            raise OpaUnavailableError("opa binary not found on PATH and OPA_URL is not set")
        self.url = f"http://127.0.0.1:{free_port()}"
        self._process = subprocess.Popen(  # noqa: S603 - fixed argument list
            [
                binary,
                "run",
                "--server",
                "--addr",
                self.url.removeprefix("http://"),
                str(self._policy_dir),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            _wait_until_healthy(self.url, self._process)
        except Exception:
            self.__exit__(None, None, None)
            raise
        return self.url

    def __exit__(self, *exc: object) -> None:
        if self._process is not None:
            self._process.terminate()
            self._process.wait(timeout=10)
            self._process = None
