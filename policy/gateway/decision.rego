# Agent gateway decision policy.
#
# The gateway (src/gateway) sends 1 input document per client message and acts on
# `data.gateway.decision`. Python supplies facts only: whether a token was present,
# whether its signature verified, its claims, the current time, and how many tool calls
# the session has already been allowed. Every allow or deny decision is made here.
#
# Input shape:
#   {
#     "method": "tools/call",
#     "tool": "read_note",
#     "arguments": {"name": "welcome"},
#     "now": 1796421660,
#     "token": {"present": true, "signature_valid": true, "claims": {...}, "jti_seen": false},
#     "session": {"calls_allowed": 0}
#   }
#
# `jti_seen` is true when an allowed tools/call already carried this token id, so every
# token is good for exactly 1 allowed call.
#
# Configuration lives in data.json under `gateway_config`.
package gateway

cfg := data.gateway_config

# Checks are evaluated together. When more than 1 fires, the first in this order is
# reported as the rule that fired. Identity failures come before authorization failures.
deny_order := [
	"deny.method_not_allowed",
	"deny.token_missing",
	"deny.token_signature",
	"deny.token_claims",
	"deny.token_expired",
	"deny.token_lifetime",
	"deny.token_audience",
	"deny.token_replayed",
	"deny.tool_not_allowlisted",
	"deny.argument_limit",
	"deny.session_budget",
]

default decision := {"allow": false, "rule": "deny.default", "denies": []}

decision := {"allow": false, "rule": fired[0], "denies": fired} if {
	count(fired) > 0
}

decision := {"allow": true, "rule": "allow.passthrough_method", "denies": []} if {
	count(fired) == 0
	is_passthrough
}

decision := {"allow": true, "rule": "allow.tool_call", "denies": []} if {
	count(fired) == 0
	is_tool_call
}

fired := [rule | some rule in deny_order; rule in denies]

is_tool_call if input.method == "tools/call"

is_passthrough if {
	not is_tool_call
	input.method in cfg.passthrough_methods
}

token_verified if {
	input.token.present == true
	input.token.signature_valid == true
}

claims := input.token.claims

# Type checks on input are wrapped in helper rules. `not is_number(input.x)` does not
# fire when input.x is missing, because the missing value makes the whole rule body
# undefined. `not helper` does fire. Each helper has a unit test with the field removed.
clock_is_number if is_number(input.now)

call_count_is_number if is_number(input.session.calls_allowed)

jti_seen_is_boolean if is_boolean(input.token.jti_seen)

arguments_is_object if is_object(input.arguments)

required_claims := {"iss", "aud", "sub", "sid", "jti", "iat", "exp"}

claims_complete if {
	token_verified
	every name in required_claims {
		claims[name]
	}
	is_number(claims.iat)
	is_number(claims.exp)
	every name in {"sub", "sid", "jti"} {
		is_string(claims[name])
		count(claims[name]) > 0
	}
}

# ---------------------------------------------------------------- method

denies contains "deny.method_not_allowed" if {
	not is_tool_call
	not is_passthrough
}

# ---------------------------------------------------------------- identity

denies contains "deny.token_missing" if {
	is_tool_call
	not input.token.present == true
}

denies contains "deny.token_signature" if {
	is_tool_call
	input.token.present == true
	not input.token.signature_valid == true
}

denies contains "deny.token_claims" if {
	is_tool_call
	token_verified
	not claims_complete
}

denies contains "deny.token_claims" if {
	is_tool_call
	claims_complete
	claims.iss != cfg.issuer
}

denies contains "deny.token_expired" if {
	is_tool_call
	claims_complete
	not clock_is_number
}

denies contains "deny.token_expired" if {
	is_tool_call
	claims_complete
	claims.exp <= input.now
}

# A token issued in the future is treated the same as an expired one: outside its window.
denies contains "deny.token_expired" if {
	is_tool_call
	claims_complete
	claims.iat > input.now
}

denies contains "deny.token_lifetime" if {
	is_tool_call
	claims_complete
	claims.exp - claims.iat > cfg.max_token_lifetime_seconds
}

denies contains "deny.token_audience" if {
	is_tool_call
	claims_complete
	claims.aud != cfg.audience
}

# Replay: a token id that an allowed call already carried. No replay fact at all is also a
# deny; the gateway cannot prove the token is fresh.
denies contains "deny.token_replayed" if {
	is_tool_call
	claims_complete
	not jti_seen_is_boolean
}

denies contains "deny.token_replayed" if {
	is_tool_call
	claims_complete
	input.token.jti_seen == true
}

# ---------------------------------------------------------------- authorization

tool_allowlisted if cfg.tools[input.tool]

denies contains "deny.tool_not_allowlisted" if {
	is_tool_call
	not tool_allowlisted
}

denies contains "deny.argument_limit" if {
	is_tool_call
	tool_allowlisted
	not arguments_is_object
}

# An argument the allowlist entry does not name.
denies contains "deny.argument_limit" if {
	is_tool_call
	tool_allowlisted
	some name, _ in input.arguments
	not cfg.tools[input.tool].arguments[name]
}

# An argument the allowlist entry names but the call leaves out.
denies contains "deny.argument_limit" if {
	is_tool_call
	tool_allowlisted
	some name, _ in cfg.tools[input.tool].arguments
	not name in object.keys(input.arguments)
}

denies contains "deny.argument_limit" if {
	is_tool_call
	tool_allowlisted
	some name, value in input.arguments
	spec := cfg.tools[input.tool].arguments[name]
	not argument_within_limits(value, spec)
}

argument_within_limits(value, spec) if {
	spec.type == "string"
	is_string(value)
	count(value) <= spec.max_length
	regex.match(spec.pattern, value)
}

denies contains "deny.session_budget" if {
	is_tool_call
	not call_count_is_number
}

denies contains "deny.session_budget" if {
	is_tool_call
	input.session.calls_allowed >= cfg.session_call_budget
}
