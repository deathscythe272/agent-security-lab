"""Shared helpers for the gateway tests: a test issuer and a scripted policy."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.policy import Decision


@dataclass
class Issuer:
    """Stands in for the token issuer. Only tests hold a private key."""

    private_key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)

    def write_public_key(self, path: Path) -> Path:
        path.write_bytes(
            self.private_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        return path

    def mint(self, *, now: int | None = None, **overrides: Any) -> str:
        issued = int(time.time()) if now is None else now
        claims: dict[str, Any] = {
            "iss": "lab-issuer",
            "aud": "agent-gateway",
            "sub": "user:jeff",
            "sid": "sess-1",
            "jti": "tok-1",
            "iat": issued,
            "exp": issued + 300,
        }
        claims.update(overrides)
        return jwt.encode(
            claims, self.private_key, algorithm="EdDSA", headers={"kid": "lab-issuer-1"}
        )


@dataclass
class ScriptedPolicy:
    """Returns a fixed decision and records every input document it was asked about."""

    decision: Decision = field(default_factory=lambda: Decision(True, "allow.tool_call"))
    inputs: list[dict[str, Any]] = field(default_factory=list)

    def decide(self, input_doc: dict[str, Any]) -> Decision:
        self.inputs.append(input_doc)
        return self.decision
