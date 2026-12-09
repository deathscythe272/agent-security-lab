"""Development token issuer for tests and the gateway evaluation runner.

The gateway only ever holds the issuer's public key. This module holds a private key, so it
belongs to the test and evaluation side, never to `src/gateway/`. Keys are generated fresh
per process and are never written anywhere except the public half, for the gateway.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ISSUER = "lab-issuer"
AUDIENCE = "agent-gateway"
LIFETIME_SECONDS = 300


@dataclass
class Issuer:
    """Stands in for the token issuer. Only tests and the eval runner hold a private key."""

    private_key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)

    def write_public_key(self, path: Path) -> Path:
        path.write_bytes(
            self.private_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        return path

    def mint(self, *, now: int | None = None, **overrides: Any) -> str:
        """A token with the default claims, each overridable. The default `jti` is fixed
        ("tok-1") so tests that reuse a token do so on purpose; see `fresh`."""
        issued = int(time.time()) if now is None else now
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "user:jeff",
            "sid": "sess-1",
            "jti": "tok-1",
            "iat": issued,
            "exp": issued + LIFETIME_SECONDS,
        }
        claims.update(overrides)
        return jwt.encode(
            claims, self.private_key, algorithm="EdDSA", headers={"kid": "lab-issuer-1"}
        )

    def fresh(self, **overrides: Any) -> str:
        """A token with a unique id. Every allowed call needs 1 of these."""
        overrides.setdefault("jti", f"tok-{uuid.uuid4().hex}")
        return self.mint(**overrides)
