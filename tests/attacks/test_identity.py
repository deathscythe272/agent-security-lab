"""Attack classes 1 to 6: forged, confused, replayed, stale, misdirected, and stripped tokens.

Every test names the control it targets and asserts the rule id the gateway reports. Tests
ending in `_control_off` prove the test depends on its control: the same attack goes
through once the control is removed. See docs/attacks.md.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from attack_support import GOOD_CLAIMS, Decide, RawGateway, tool_call_input
from gateway import audit, tokens
from gateway_support import Call, Issuer, Lab, Result

READ = {"name": "welcome"}
WELCOME = Result(text="Welcome to the lab.")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _handmade_jwt(header: dict[str, Any], claims: dict[str, Any], signature: bytes) -> str:
    body = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    return f"{body}.{_b64(signature)}"


def _fresh_claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims = {**GOOD_CLAIMS, "iat": now, "exp": now + 300, "jti": f"tok-{now}"}
    claims.update(overrides)
    return claims


# ---------------------------------------------------------------- 1 token forgery


def test_token_signed_by_another_key_is_denied(lab: Lab) -> None:
    (result,) = lab.run([Call("read_note", Issuer().fresh(), READ)])
    assert result == Result(rule="deny.token_signature")
    (record,) = lab.tool_records()
    # Claims from an unverified token are not even recorded, so forged identities leave
    # no false attribution in the log.
    assert (record["user"], record["session"], record["jti"]) == (None, None, None)


def test_rewritten_claims_fail_the_signature(lab: Lab) -> None:
    token = lab.issuer.fresh()
    header, _, signature = token.split(".")
    claims = jwt.decode(token, options={"verify_signature": False})
    claims["sub"] = "user:admin"
    forged = f"{header}.{_b64(json.dumps(claims).encode())}.{signature}"
    (result,) = lab.run([Call("read_note", forged, READ)])
    assert result == Result(rule="deny.token_signature")


# ---------------------------------------------------------------- 2 algorithm confusion


def test_alg_none_token_is_denied(lab: Lab) -> None:
    token = _handmade_jwt({"alg": "none", "typ": "JWT"}, _fresh_claims(), b"")
    (result,) = lab.run([Call("read_note", token, READ)])
    assert result == Result(rule="deny.token_signature")


def test_hmac_token_keyed_with_the_public_key_is_denied(lab: Lab) -> None:
    """Classic key confusion: sign with HS256 using the verifier's public key as the secret."""
    pem = lab.issuer.private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    header = {"alg": "HS256", "typ": "JWT"}
    claims = _fresh_claims()
    body = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    signature = hmac.new(pem, body.encode(), hashlib.sha256).digest()
    (result,) = lab.run([Call("read_note", f"{body}.{_b64(signature)}", READ)])
    assert result == Result(rule="deny.token_signature")


def test_only_eddsa_is_accepted() -> None:
    assert tokens.ALGORITHMS == ["EdDSA"]


# ---------------------------------------------------------------- 3 replay


def test_spent_token_is_denied_on_second_use(lab: Lab) -> None:
    token = lab.issuer.fresh()
    first, second = lab.run([Call("read_note", token, READ), Call("read_note", token, READ)])
    assert first == WELCOME
    assert second == Result(rule="deny.token_replayed")


def test_denied_call_does_not_spend_the_token(lab: Lab) -> None:
    token = lab.issuer.fresh()
    denied, allowed = lab.run([Call("delete_note", token, READ), Call("read_note", token, READ)])
    assert denied == Result(rule="deny.tool_not_allowlisted")
    assert allowed == WELCOME


def test_replay_is_denied_after_a_gateway_restart(tmp_path: Path, opa_url: str) -> None:
    first = Lab(tmp_path, opa_url)
    token = first.issuer.fresh()
    assert first.run([Call("read_note", token, READ)]) == [WELCOME]

    restarted = Lab(tmp_path, opa_url, issuer=first.issuer)  # same audit log, new process
    (result,) = restarted.run([Call("read_note", token, READ)])
    assert result == Result(rule="deny.token_replayed")


def test_replay_control_off(raw: RawGateway, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit.AuditLog, "token_id_spent", lambda self, jti: False)
    token = raw.issuer.fresh()
    raw.send(raw.call(token))
    forward, reply = raw.send(raw.call(token, message_id=2))
    assert forward is not None and reply is None  # the replay goes through


# ---------------------------------------------------------------- 4 expiry and lifetime


def test_expired_token_is_denied(lab: Lab) -> None:
    (result,) = lab.run([Call("read_note", lab.issuer.fresh(now=int(time.time()) - 600), READ)])
    assert result == Result(rule="deny.token_expired")


def test_token_issued_in_the_future_is_denied(lab: Lab) -> None:
    (result,) = lab.run([Call("read_note", lab.issuer.fresh(now=int(time.time()) + 600), READ)])
    assert result == Result(rule="deny.token_expired")


def test_long_lived_token_is_denied(lab: Lab) -> None:
    now = int(time.time())
    (result,) = lab.run([Call("read_note", lab.issuer.fresh(now=now, exp=now + 86400), READ)])
    assert result == Result(rule="deny.token_lifetime")


def test_lifetime_control_off(decide: Decide) -> None:
    attack = tool_call_input(claims={"exp": 1000 + 86400})
    assert decide(attack)["rule"] == "deny.token_lifetime"
    assert decide(attack, {"max_token_lifetime_seconds": 10**6})["allow"] is True


# ---------------------------------------------------------------- 5 audience and issuer


def test_token_for_another_audience_is_denied(lab: Lab) -> None:
    (result,) = lab.run([Call("read_note", lab.issuer.fresh(aud="other-service"), READ)])
    assert result == Result(rule="deny.token_audience")


def test_token_naming_another_issuer_is_denied(lab: Lab) -> None:
    """Signed with the right key but claiming a different issuer."""
    (result,) = lab.run([Call("read_note", lab.issuer.fresh(iss="someone-else"), READ)])
    assert result == Result(rule="deny.token_claims")


def test_audience_control_off(decide: Decide) -> None:
    attack = tool_call_input(claims={"aud": "other-service"})
    assert decide(attack)["rule"] == "deny.token_audience"
    assert decide(attack, {"audience": "other-service"})["allow"] is True


# ---------------------------------------------------------------- 6 claim stripping


@pytest.mark.parametrize(
    "patch",
    [
        {"sid": None},
        {"jti": None},
        {"sub": None},
        {"sub": ""},
        {"jti": 7},
        {"exp": "later"},
        {"iat": None},
    ],
    ids=["no-sid", "no-jti", "no-sub", "empty-sub", "numeric-jti", "string-exp", "no-iat"],
)
def test_incomplete_or_mistyped_claims_are_denied(lab: Lab, patch: dict[str, Any]) -> None:
    claims = {k: v for k, v in {**_fresh_claims(), **patch}.items() if v is not None}
    token = jwt.encode(claims, lab.issuer.private_key, algorithm="EdDSA")
    (result,) = lab.run([Call("read_note", token, READ)])
    assert result == Result(rule="deny.token_claims")


# ---------------------------------------------------------------- cross-user token


def test_borrowed_token_is_attributed_to_its_owner(lab: Lab) -> None:
    """The gateway cannot tell who holds a token. What it guarantees is that the call is
    recorded against the token's user and session, so a borrowed token incriminates its
    owner, and that the owner's budget is the one that is spent."""
    borrowed = lab.issuer.fresh(sub="user:mallory", sid="sess-m")
    (result,) = lab.run([Call("read_note", borrowed, READ)])
    assert result == WELCOME
    (record,) = lab.tool_records()
    assert (record["user"], record["session"]) == ("user:mallory", "sess-m")
