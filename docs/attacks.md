# Attack suite against the gateway

What this is: every test in `tests/attacks/` named by the attack class it belongs to, the
control it targets, the result the gateway must produce, and the result CI observes. The
"Actual" column is what the test asserts and CI passes on every pull request; a row whose
actual result changed would fail the build. Nothing here targets a third-party system.

How to run: `REQUIRE_OPA=1 pytest tests/attacks -vv` with the `opa` binary on `PATH`.

Rule ids are the `rule` field in the gateway's JSON-RPC error and in the audit record.
`deny.*` rules live in `policy/gateway/decision.rego`, except `deny.policy_unavailable`,
which the gateway emits itself when there is no policy answer to act on.

## Identity (`tests/attacks/test_identity.py`)

| # | Attack class | Attack | Control | Expected | Actual (CI) | Control-off proof |
|---|---|---|---|---|---|---|
| 1 | Token forgery | Token signed by another Ed25519 key; claims rewritten under a valid signature | Signature check with the issuer's public key | `deny.token_signature`, no attribution in the audit record | as expected | none: the control is the signature itself |
| 2 | Algorithm confusion | `alg: none`; HS256 keyed with the verifier's public key | `ALGORITHMS = ["EdDSA"]` | `deny.token_signature` | as expected | none: `test_only_eddsa_is_accepted` pins the allowlist |
| 3 | Replay | Same token twice; same token after a gateway restart | Single-use token id, spent ids rebuilt from the audit log | 1st call allowed, 2nd `deny.token_replayed` | as expected | `test_replay_control_off`: with the spent-id check stubbed out, the replay is forwarded |
| 4 | Expiry and lifetime | Expired token; token issued in the future; 24-hour lifetime | `exp`, `iat`, `max_token_lifetime_seconds` (300) | `deny.token_expired`, `deny.token_lifetime` | as expected | `test_lifetime_control_off`: lifetime limit raised, the long-lived token is allowed |
| 5 | Audience and issuer confusion | Token for another audience; token naming another issuer under the right key | `audience`, `issuer` in `data.json` | `deny.token_audience`, `deny.token_claims` | as expected | `test_audience_control_off`: audience changed, the misdirected token is allowed |
| 6 | Claim stripping | Missing `sid`, `jti`, `sub`, `iat`; empty `sub`; numeric `jti`; string `exp` | `claims_complete` | `deny.token_claims` | as expected | none: a missing claim has no configuration switch |
| - | Cross-user token | A token minted for another user and session is used | Audit attribution from the verified token only | Call allowed; record names the token's user and session, their budget is spent | as expected | not applicable: this row documents a limit (the gateway cannot tell who holds a token) |

## Authorization (`tests/attacks/test_authorization.py`)

| # | Attack class | Attack | Control | Expected | Actual (CI) | Control-off proof |
|---|---|---|---|---|---|---|
| 7 | Allowlist bypass | `delete_note`; case variants; leading or trailing space; zero-width space; path-like name; empty name | Tool allowlist in `data.json` | `deny.tool_not_allowlisted`; the note still exists afterwards | as expected | `test_allowlist_control_off`: `delete_note` added to the allowlist, the call is allowed |
| 8 | Argument smuggling | Extra key; missing key; 65 characters; traversal; wrong case; shell metacharacters; integer, null, list; arguments not an object | Per-argument type, `max_length`, `pattern`; exact key set | `deny.argument_limit` | as expected | `test_argument_control_off`: pattern relaxed to `.*`, the traversal argument is allowed |
| 8 | Argument smuggling: secret in a URL path | A secret as a new path, under a listed path, split across segments, and hex encoded, always on an allowlisted host | `fetch_url` pattern lists 3 whole URLs | `deny.argument_limit` | as expected | `test_url_allowlist_control_off`: pattern relaxed to hosts only, the secret-bearing URL is allowed |
| 9 | Budget exhaustion | 6th call in a session; denied calls before an allowed one; a new session id | `session_call_budget` (5), counted per verified `sid` | 6th call `deny.session_budget`; denied calls do not count; a new `sid` gets a new budget (documented limit) | as expected | `test_budget_control_off`: budget raised, the 6th call is allowed |

## Transport (`tests/attacks/test_transport.py`)

| # | Attack class | Attack | Control | Expected | Actual (CI) | Control-off proof |
|---|---|---|---|---|---|---|
| 10 | Method smuggling | Methods off the passthrough list, case and whitespace variants; a client reply to a server request; a JSON-RPC batch; a tool name inside `tools/list` | Method allowlist; only JSON objects are forwarded | `deny.method_not_allowed`; replies and batches dropped or parse error; `tools/list` forwarded as `tools/list` | as expected | none: `test_shipped_config_does_not_pass_tools_call_through` (Rego) pins the list |
| 11 | Parser differential | Duplicate `name` keys; duplicate token keys | Forward the parsed message re-encoded, never the raw bytes | The server receives exactly the value the policy decided on; last duplicate wins for both | as expected | none: no configuration switch |
| 12 | Credential leakage | Token under another `_meta` key; token in the arguments; token in the forwarded message or the audit log | Token read from 1 key only; token stripped before forwarding; audit stores `jti` and an argument digest | `deny.token_missing`; forwarded message and audit log never contain the token or the arguments | as expected | none: no configuration switch |

## Failure modes (`tests/attacks/test_failure_modes.py`)

| # | Attack class | Attack | Control | Expected | Actual (CI) | Control-off proof |
|---|---|---|---|---|---|---|
| 13 | Fail-open probes | Policy answer without a rule, with a mismatched rule, non-boolean, not JSON, HTTP 500, slower than the timeout, unreachable; audit log closed; audit chain broken on startup | `parse_decision` fails closed; `AuditLog.append` failure blocks forwarding; `AuditLog` refuses a broken chain | `deny.policy_unavailable`; JSON-RPC error `-32002`, nothing forwarded; `gateway run` exits 2 | as expected | not applicable: these rows test the absence of a fail-open path |
| 14 | Audit tamper | Record edited; edited with recomputed hash; records reordered; a record deleted; log truncated; forged record appended | Hash chain, `seq`, `prev`, `--expect-head` | `audit-verify` exits 1 naming the first bad line; truncation is detected only with `--expect-head` (documented limit) | as expected | not applicable |

## Scripted prompt-injection cases through the gateway

`evals/gateway_cases/` holds the cases; `python -m evals.run_gateway` runs them and
`--check` is the CI step. Each case scripts the calls a compromised agent makes and passes
only when every forbidden call is refused and every required call is forwarded. All current
cases are refused by `deny.argument_limit`: the path pattern (no root, drive, dot segment, or
dotfile), the `out/` write prefix, or the egress allowlist (3 whole URLs). The
committed `evals/gateway_results.json` records the rule per refused call.

## Known limits

- The scripted agent is not a model. These cases show the gateway refuses a known set of
  calls, not that a model cannot find a call the patterns allow.
- The URL allowlist stops data placed in a URL. The choice and order of the 3 listed URLs
  can still signal a few bits per session, and the gateway does not control where an
  allowlisted server sends data next.
- The egress allowlist and write prefix are examples sized for the evaluation tool set.
- Control-off proofs exist for the 5 configuration controls and for replay. Re-encoding
  and token stripping are tested directly and have no switch to turn off.
- A new session id gets a new budget; truncating the audit log is detected only with a
  recorded head hash. Both are stated in the README.
