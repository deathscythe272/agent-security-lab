"""Policy client: asks Open Policy Agent (OPA) for a decision and fails closed.

The gateway never decides allow or deny itself. It posts an input document to a running
OPA server and acts on `data.gateway.decision`. The 1 exception is here: when OPA cannot
be reached, or its answer is not a well-formed decision, there is no policy answer to act
on, so the call is denied with the rule id `deny.policy_unavailable`.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

DECISION_PATH = "/v1/data/gateway/decision"
RULE_POLICY_UNAVAILABLE = "deny.policy_unavailable"


@dataclass(frozen=True)
class Decision:
    allow: bool
    rule: str


class Policy(Protocol):
    def decide(self, input_doc: dict[str, Any]) -> Decision: ...


UNAVAILABLE = Decision(allow=False, rule=RULE_POLICY_UNAVAILABLE)


def parse_decision(body: object) -> Decision:
    """Turn an OPA response body into a Decision. Anything unexpected is a deny."""
    if not isinstance(body, dict):
        return UNAVAILABLE
    result = body.get("result")
    if not isinstance(result, dict):
        return UNAVAILABLE
    allow = result.get("allow")
    rule = result.get("rule")
    if not isinstance(allow, bool) or not isinstance(rule, str) or not rule:
        return UNAVAILABLE
    # An allow must carry an allow rule id. A mismatch means the policy is broken.
    if allow != rule.startswith("allow."):
        return UNAVAILABLE
    return Decision(allow=allow, rule=rule)


class OpaClient:
    """Queries an OPA server over HTTP, for example one started with `opa run --server`."""

    def __init__(self, base_url: str, timeout_seconds: float = 2.0) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError(f"policy URL must be http or https: {base_url!r}")
        self._url = base_url.rstrip("/") + DECISION_PATH
        self._timeout = timeout_seconds

    def decide(self, input_doc: dict[str, Any]) -> Decision:
        try:
            payload = json.dumps({"input": input_doc}).encode("utf-8")
            request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
                self._url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=self._timeout) as response:  # noqa: S310
                if response.status != 200:
                    return UNAVAILABLE
                body = json.loads(response.read().decode("utf-8"))
        except (OSError, ValueError, TypeError):
            # OSError covers connection failures, timeouts, and HTTP errors.
            return UNAVAILABLE
        return parse_decision(body)
