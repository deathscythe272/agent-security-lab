"""Session-wide fixtures. `opa_url` is a real Open Policy Agent server loaded with
policy/gateway. Tests that need it are skipped without the `opa` binary (or OPA_URL),
unless REQUIRE_OPA=1 turns the skip into a failure, as CI does."""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from evals.opa import OpaServer, OpaUnavailableError


@pytest.fixture(scope="session")
def opa_url() -> Iterator[str]:
    server = OpaServer()
    try:
        url = server.__enter__()
    except OpaUnavailableError as missing:
        if os.environ.get("REQUIRE_OPA") == "1":
            pytest.fail(str(missing))
        pytest.skip(str(missing))
    try:
        yield url
    finally:
        server.__exit__(None, None, None)
