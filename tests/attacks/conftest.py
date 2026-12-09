"""Fixtures for the attack suite. Helpers are in tests/attack_support.py."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from attack_support import Decide, RawGateway, make_decide
from gateway_support import Lab

pytestmark = pytest.mark.opa


@pytest.fixture
def lab(tmp_path: Path, opa_url: str) -> Lab:
    return Lab(tmp_path, opa_url)


@pytest.fixture
def raw(tmp_path: Path, opa_url: str) -> RawGateway:
    return RawGateway(tmp_path, opa_url)


@pytest.fixture(scope="session")
def decide() -> Decide:
    binary = shutil.which("opa")
    if binary is None:
        message = "opa binary not found on PATH"
        if os.environ.get("REQUIRE_OPA") == "1":
            pytest.fail(message)
        pytest.skip(message)
    return make_decide(binary)
