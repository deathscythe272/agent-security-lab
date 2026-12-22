"""Token verification: signature only. Claim decisions are tested in the Rego unit tests."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from gateway import tokens
from gateway_support import Issuer


@pytest.fixture
def issuer() -> Issuer:
    return Issuer()


def test_valid_token_yields_verified_claims(issuer: Issuer) -> None:
    facts = tokens.verify(issuer.mint(now=1000), issuer.private_key.public_key())
    assert facts.present and facts.signature_valid
    assert facts.claims["sub"] == "user:jeff"
    assert facts.claims["exp"] - facts.claims["iat"] == 300
    assert facts.verified_claim("sid") == "sess-1"


def test_expired_token_still_verifies_because_expiry_is_a_policy_decision(issuer: Issuer) -> None:
    facts = tokens.verify(issuer.mint(now=1), issuer.private_key.public_key())
    assert facts.signature_valid
    assert facts.claims["exp"] == 301


def test_missing_token() -> None:
    facts = tokens.verify(None, Issuer().private_key.public_key())
    assert facts == tokens.TokenFacts(present=False, signature_valid=False)
    assert facts.as_policy_input() == {"present": False, "signature_valid": False, "claims": {}}


@pytest.mark.parametrize("value", ["", "not-a-token", "a.b.c", 7, {"token": "x"}, ["x"]])
def test_garbage_token_is_present_but_invalid(value: object, issuer: Issuer) -> None:
    facts = tokens.verify(value, issuer.private_key.public_key())
    assert facts.present
    assert not facts.signature_valid
    assert facts.claims == {}


def test_token_signed_by_another_key_is_invalid(issuer: Issuer) -> None:
    facts = tokens.verify(Issuer().mint(), issuer.private_key.public_key())
    assert facts.present and not facts.signature_valid
    assert facts.verified_claim("sub") is None


def test_altered_payload_is_invalid(issuer: Issuer) -> None:
    header, payload, signature = issuer.mint().split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["sub"] = "user:admin"
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    facts = tokens.verify(f"{header}.{forged}.{signature}", issuer.private_key.public_key())
    assert not facts.signature_valid
    assert facts.claims == {}


def test_unsigned_token_is_invalid(issuer: Issuer) -> None:
    unsigned = jwt.encode({"sub": "user:admin"}, key=None, algorithm="none")
    assert not tokens.verify(unsigned, issuer.private_key.public_key()).signature_valid


def test_shared_secret_token_keyed_with_the_public_key_is_invalid(issuer: Issuer) -> None:
    """Algorithm confusion: the public key is not a secret, so it must not work as one."""
    public_raw = issuer.private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    forged = jwt.encode({"sub": "user:admin"}, public_raw, algorithm="HS256")
    assert not tokens.verify(forged, issuer.private_key.public_key()).signature_valid


def test_verified_claim_ignores_non_string_values(issuer: Issuer) -> None:
    facts = tokens.verify(issuer.mint(sub=42, sid=""), issuer.private_key.public_key())
    assert facts.signature_valid
    assert facts.verified_claim("sub") is None
    assert facts.verified_claim("sid") is None


def test_load_public_key_round_trip(issuer: Issuer, tmp_path: Path) -> None:
    path = issuer.write_public_key(tmp_path / "issuer.pub")
    key = tokens.load_public_key(path)
    assert tokens.verify(issuer.mint(), key).signature_valid


def test_load_public_key_rejects_other_key_types(tmp_path: Path) -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "rsa.pub"
    path.write_bytes(
        rsa_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    with pytest.raises(ValueError, match="not an Ed25519 public key"):
        tokens.load_public_key(path)
