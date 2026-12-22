"""Token verification for the agent gateway.

A token is a JSON Web Token (JWT) signed with Ed25519. The gateway holds only the
issuer's public key, so it can verify tokens but cannot mint them.

This module checks the signature and nothing else. It reports facts: was a token present,
did the signature verify, and what the claims say. Whether those claims are acceptable
(expiry, lifetime, audience, issuer, required claims) is decided in Rego, in
policy/gateway/decision.rego.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

# Key of the token inside `params._meta` of a tools/call request.
TOKEN_META_KEY = "agent-security-lab/token"  # noqa: S105 - a key name, not a secret

# The only accepted signature algorithm. A token whose header names anything else
# ("none", or a shared-secret algorithm keyed with the public key) fails verification.
ALGORITHMS = ["EdDSA"]

# Signature only. Claim checks are policy decisions and live in Rego.
_DECODE_OPTIONS = {
    "verify_signature": True,
    "verify_exp": False,
    "verify_nbf": False,
    "verify_iat": False,
    "verify_aud": False,
    "verify_iss": False,
    "verify_sub": False,
    "verify_jti": False,
}


@dataclass(frozen=True)
class TokenFacts:
    """What the gateway observed about a token. Claims are empty unless the signature verified."""

    present: bool
    signature_valid: bool
    claims: dict[str, Any] = field(default_factory=dict)

    def as_policy_input(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "signature_valid": self.signature_valid,
            "claims": self.claims,
        }

    def verified_claim(self, name: str) -> str | None:
        """A string claim from a verified token, or None. Used for audit attribution."""
        value = self.claims.get(name) if self.signature_valid else None
        return value if isinstance(value, str) and value else None


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return key


def verify(token: object, public_key: Ed25519PublicKey) -> TokenFacts:
    """Check the signature of `token` and return the facts. Never raises on a bad token."""
    if token is None:
        return TokenFacts(present=False, signature_valid=False)
    if not isinstance(token, str):
        return TokenFacts(present=True, signature_valid=False)
    try:
        claims = jwt.decode(token, public_key, algorithms=ALGORITHMS, options=_DECODE_OPTIONS)
    except jwt.InvalidTokenError:
        return TokenFacts(present=True, signature_valid=False)
    return TokenFacts(present=True, signature_valid=True, claims=claims)
