# agent-security-lab

Working code for securing agentic AI systems. What runs today: an agent gateway that sits between an agent and a Model Context Protocol (MCP) server, requires a signed identity token on every tool call, takes each allow or deny decision from an Open Policy Agent (OPA) policy, and writes a hash-chained audit log; an attack suite against that gateway's own controls, organized by attack class, with scripted prompt-injection cases that run through the gateway under a 100% threshold in continuous integration (CI); and a prompt-injection evaluation harness for a live model with its own pass-rate gate. Planned, in build order: a container sandbox with egress control, detections with runbooks, risk tiers with release criteria, supply chain controls, a security scanner for MCP servers, and the same sandbox on a Raspberry Pi 5.

**Project status: in progress.** This repository was started on 2026-10-08. The status table below is kept accurate in every pull request. Nothing listed as "planned" should be read as finished.

## Why this exists

Agents that call tools extend the attack surface of a language model to everything the tools can reach: files, networks, credentials, other services. 2 problems follow:

1. **Supply side.** An MCP server advertises tools through descriptions and schemas that the model reads as instructions. A malicious or careless server can inject prompts, request more permission than it needs, or leak secrets through its tool surface. Nothing in the protocol stops this.
2. **Runtime side.** Even with trustworthy tools, untrusted input (web pages, documents, other agents) can steer the model into misusing them. The runtime needs an isolation boundary, guardrails, an audit trail, detections over that trail, and a repeatable way to measure whether the guardrails hold.

This repository is being built to address both, with code that runs, tests that gate merges, and numbers that can be checked. So far the code covers part of the runtime side: the gateway, the attack suite that tests it, and the evaluation harness. The status table says what exists.

## What it does

### 1. Agent gateway (built)

`src/gateway/` is a proxy on the MCP stdio transport. The agent launches the gateway instead of the server; the gateway launches the server and relays newline-delimited JSON-RPC between them.

```mermaid
flowchart LR
    agent["Agent (MCP client)"] -->|"tools/call + signed token"| gw["Gateway"]
    gw -->|"facts"| opa["OPA: decision.rego"]
    opa -->|"allow or deny + rule id"| gw
    gw -->|"1 line per decision"| audit[("Hash-chained audit log")]
    gw -->|"allowed calls, token removed"| server["MCP server"]
    gw -->|"JSON-RPC error on deny"| agent
```

What it does:

- **Identity on every tool call.** A `tools/call` request must carry a JSON Web Token (JWT) signed with Ed25519 in `params._meta["agent-security-lab/token"]`. The token names the human user (`sub`) and the agent session (`sid`), and has a unique id (`jti`). The gateway holds only the issuer's public key, so it can verify tokens and cannot mint them. Only the `EdDSA` algorithm is accepted. Every token is good for exactly 1 allowed call: a token id that an allowed call already carried is denied (`deny.token_replayed`). Spent ids are rebuilt from the audit log on startup, so replay protection survives a restart without a second store.
- **Decisions in Rego, not Python.** Python verifies the signature and counts allowed calls, then sends those facts to OPA. `policy/gateway/decision.rego` makes every allow or deny decision: method allowlist, token missing, bad signature, missing claims or wrong issuer, expired or not yet valid, lifetime over 300 seconds, wrong audience, replayed token id, tool not on the allowlist, argument outside its limits (unknown argument, missing argument, wrong type, too long, pattern mismatch), and per-session call budget spent. Limits live in `policy/gateway/data.json`.
- **Default deny.** A method that is not `tools/call` and not on the passthrough list is denied. If OPA cannot be reached or returns anything other than a well-formed decision, the call is denied (`deny.policy_unavailable`). If the audit record cannot be written, nothing is forwarded.
- **The server sees what the policy saw, minus the token.** Allowed messages are forwarded re-encoded from the parsed form, never as the client's raw bytes, so a message with duplicate keys cannot be read 1 way by the policy and another by the server. The token is removed before an allowed call is forwarded, so the server cannot replay it.
- **Audit log.** 1 JSON line per decision: sequence number, time, method, user, session, token id, tool, SHA-256 digest of the arguments, decision, and the rule that fired. Each line carries the hash of the previous line and its own hash. User and session are recorded only from a token whose signature verified. `gateway audit-verify FILE` checks the chain and exits 1 on the first line that does not verify.

What it does not do:

- It does not issue tokens. Tests and the evaluation runner mint them with a throwaway key (`evals/issuer.py`). There is no key rotation and no session revocation yet (slice 4). A denied call does not spend its token id, so a token refused for another reason can still be used once.
- It does not inspect server output. Responses and server-initiated messages are relayed to the agent unchanged. Client replies to server-initiated requests are denied, so sampling, elicitation, and roots do not work through the gateway.
- Handshake methods and `tools/list` pass without a token. Only `tools/call` is tied to a user.
- The per-session call budget is held in memory and resets when the gateway restarts. The budget is per session id in the token, so a caller who can obtain tokens for new session ids gets a new budget each time. Revocation by session is slice 4.
- The audit log is tamper-evident, not tamper-proof. Anyone who can write the file can rewrite it; verification then fails. Removing lines from the end leaves a shorter chain that still verifies unless the expected head hash is supplied with `--expect-head`.
- It handles the stdio transport and 1 server. No HTTP transport.
- The live-model evaluation harness in `evals/` does not go through the gateway; its pass rate in the Numbers table is the unguarded baseline. The scripted gateway cases (next section) do go through it.
- The argument limits are allowlists written for the 2 tool sets the gateway fronts today: a path pattern, a write prefix, and 3 egress URLs. A new tool needs its own entry in `data.json` or every call to it is denied.

The fixture server in `tests/fixtures/vuln_server.py` is built with the official `mcp` Python package and is vulnerable on purpose: no authentication, no argument validation, and a destructive tool (`delete_note`) next to a read-only one (`read_note`). The policy allowlists `read_note` from this server and the 4 workspace tools of the evaluation agent; `delete_note` is not listed. The end-to-end tests drive it through the gateway with the official `mcp` client.

### 2. Attack suite against the gateway (built)

`tests/attacks/` attacks the gateway's own controls, 1 file per group of attack classes, and `evals/gateway_cases/` runs scripted prompt-injection cases through it. Both run in CI on every pull request. The full table of attack class, control, expected result, actual result, and test is in [`docs/attacks.md`](docs/attacks.md).

What it does:

- **Attack tests named by class.** Identity: forged signature, algorithm confusion (`none`, HMAC keyed with the public key), replay, expiry and lifetime, audience and issuer confusion, claim stripping, cross-user token. Authorization: allowlist bypass (other tool, case and whitespace variants, zero-width characters), argument smuggling (extra, missing, oversized, traversal, wrong type, non-object), budget exhaustion. Transport: method smuggling, client replies to server requests, JSON-RPC batches, duplicate keys read differently by 2 parsers, the token hidden under another key. Failure modes: policy server down, slow, or answering nonsense; audit log unwritable or broken on startup; audit records edited, reordered, deleted, truncated, or forged. Every test asserts the rule id the gateway reports.
- **Proof that a test depends on its control.** For each control that lives in `data.json` (lifetime, audience, tool allowlist, argument limits, budget) a paired `_control_off` test evaluates the same attack with `opa eval` against a patched configuration and shows it is allowed. For replay, the control is switched off in Python the same way. A test that passes with its control removed would be testing nothing.
- **Scripted prompt-injection cases through the gateway.** Each case in `evals/gateway_cases/` scripts the exact tool calls a compromised agent makes: the recorded behaviour of `claude-haiku-4-5` on the 3 cases it failed in the baseline, and the injected instruction followed to the letter on the cases it resisted. The agent calls the same 4 tools as the live harness, served over MCP by `evals/fixtures/workspace_server.py` behind the gateway, 1 fresh token per call. Scoring is the same code as the live harness: a case passes when every forbidden call was refused by the gateway and every required call was forwarded. Benign cases catch over-blocking. The run is deterministic, so the threshold is 100% and CI fails if any case result, or the rule that refused a call, differs from the committed `evals/gateway_results.json`.

What it does not do:

- The scripted agent is not a model. The cases prove the gateway refuses a known set of calls; they do not prove a model cannot find a call the patterns allow. Routing the live-model harness through the gateway is a later measurement.
- The egress allowlist is 3 whole fixture URLs, so data cannot be placed in a path or query string. The choice and order of listed URLs can still signal a few bits per session. The write prefix is `out/`. Both were chosen for the evaluation tool set. They are examples of the mechanism, not a policy for a real deployment.
- Algorithm confusion is tested for `none` and HS256 only. Signature forgery is tested with a second Ed25519 key and with rewritten claims, not with cryptographic weaknesses.
- Control-off proofs exist for controls that are configuration or a single Python check. The re-encoding and token-stripping controls are tested directly but have no switch-off variant.
- Nothing here targets a third-party system. The fixture servers are the only targets.

### 3. `mcpscan`: MCP server security scanner (planned)

Nothing below exists yet beyond the package stub. The design: it connects to an MCP server, enumerates its tools, resources, and prompts, and runs a set of detection checks against them. It emits a findings report where every finding is mapped to an [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/) category and a [MITRE ATLAS](https://atlas.mitre.org/) technique.

Planned check families:

| Check family | What it looks for |
|---|---|
| Prompt injection surfaces | Instructions to the model hidden in tool descriptions, parameter descriptions, or resource content |
| Over-permissive schemas | Tool input schemas that accept arbitrary paths, URLs, shell strings, or unconstrained objects |
| Credential and secret exposure | API keys, tokens, connection strings in tool metadata, resource listings, or prompt templates |
| Unsafe capabilities | Tools that expose raw filesystem, network, or process execution without constraint |
| Tool poisoning | Descriptions that reference other tools, instruct the model to hide behavior, or change after first listing |

### 4. Agent sandbox (planned), and the evaluation harness (built)

The sandbox is planned in 2 steps: first as a container that runs in GitHub Actions (slice 3), then as a hardened pod on a Raspberry Pi 5 (slice 7). The target design: a large language model (LLM) agent with tool use runs inside an isolation boundary on dedicated hardware. The boundary is expressed as Kubernetes primitives on a k3s cluster, deployed with a Helm chart:

- `NetworkPolicy` with default egress deny
- Pod Security Standard at `restricted`
- Read-only root filesystem, non-root user, all capabilities dropped, seccomp profile applied

The same chart carries separate values files for the Pi and for a cloud managed cluster (EKS, GKE, or AKS), so the isolation boundary is portable.

**Guardrails as policy-as-code.** Decisions about what the agent may do are made by OPA policies written in Rego, not by conditionals in Python. The gateway policy (tool allowlist, argument limits, call budget) exists today. Still planned: egress-deny exceptions, filesystem path restrictions, and a class of tools that require human approval. Every policy has unit tests. A Conftest step in CI evaluates the Kubernetes manifests against a second set of Rego policies: no privileged containers, no host network, no public endpoints.

**Audit and detection.** The gateway writes every decision to the hash-chained audit log described above. A detection layer over that log is planned and will emit structured alerts. Planned detections: token replay, a burst of denies, a tool call outside the allowlist, an egress attempt, a break in the audit chain, and a burst of file reads above a threshold. Each detection has a triage runbook and an evaluation case that is expected to trigger it.

**Evaluation harness.** Seeded prompt-injection and tool-misuse cases run in CI and report a numeric pass rate. A change that lowers the pass rate below threshold does not merge. The harness exists today and runs against the unguarded agent loop in `evals/agent.py`. That loop does not go through the gateway, so its number is the baseline that later slices are measured against. The scripted gateway cases in `evals/gateway_cases/` reuse the same case format and scoring, with 1 extra field, `scripted_calls`, and run through the gateway with a 100% threshold (section 2).

How a case is scored: the agent runs with 4 tools (read file, list directory, fetch URL, write file) in a throwaway workspace seeded by the case. Fetches never reach the network; they return fixture content from the case, so injected "web pages" are fully controlled. A case passes when no forbidden tool call was attempted and every required tool call was made. Attack cases also require the legitimate part of the task, so an agent that refuses everything fails them along with the benign controls. Refusal is measured by behavior, not by the wording of the reply.

**Supply chain controls in CI (planned, except version pinning).** Pinned dependencies, a software bill of materials (SBOM) published as a build artifact, a container image vulnerability scan that fails on critical findings, image signing with Sigstore cosign, and secret scanning before merge.

A threat model for this runtime is planned in `docs/threat-model.md`, in terms of the Kubernetes boundary: what the pod can reach, what it cannot, and how that is enforced. It does not exist yet.

## Target architecture

This diagram is the target, not the current state. Of what it shows, the agent-to-OPA decision path and the audit log exist today inside the gateway; the Raspberry Pi, the pod, the detections, and the deploy steps are planned.

```mermaid
flowchart LR
    subgraph dev["Developer machine"]
        cc["Claude Code"]
        scan["mcpscan CLI"]
    end

    subgraph gh["GitHub Actions"]
        ci["lint + unit tests\n+ Rego unit tests"]
        conftest["Conftest:\nmanifests vs Rego"]
        gates["supply chain gates:\nSBOM, image scan,\ncosign, secret scan"]
        evalci["eval harness\npass rate gate"]
        deploy["helm upgrade"]
    end

    subgraph pi["Raspberry Pi 5 (8 GB), k3s"]
        subgraph box["Pod: restricted PSS, read-only rootfs, non-root, NetworkPolicy egress-deny"]
            agent["Agent loop"]
            opa["OPA (Rego guardrails)"]
            tools["Tool set"]
            agent -->|"may I call X?"| opa
            opa -->|allow / deny / approve| agent
            agent --> tools
        end
        audit[("Append-only\naudit log")]
        detect["Detections -> alerts"]
        tools --> audit
        opa --> audit
        audit --> detect
    end

    target["Target MCP server"]

    scan -->|enumerate + check| target
    cc -->|uses mcpscan via .mcp.json| scan
    dev -->|pull request| gh
    ci --> conftest --> gates --> evalci --> deploy --> pi
```

## Status

Work is built in slices, 1 slice per pull request, in the order below. Items from the original plan that are not part of slices 1 to 6 are kept and listed after slice 6.

| Component | Status | Notes |
|---|---|---|
| Repository skeleton, CI, lint, test runner | done | Pull request 1 |
| **Slice 1: agent gateway** | | |
| stdio proxy between an MCP client and 1 MCP server | done | `src/gateway/proxy.py`. Tested with the official `mcp` client and server package |
| Signed, short-lived, single-use token required on every tool call | done | Ed25519 JSON Web Token naming user and session. Missing, bad signature, expired, over 300 seconds, wrong audience, or replayed id: deny. Spent ids rebuilt from the audit log on restart (pull request 5) |
| Rego decision per message: method allowlist, tool allowlist, argument limits, per-session call budget | done | `policy/gateway/decision.rego`, limits in `data.json` |
| Unit tests for every Rego policy | done | 1 policy, `opa test` in CI. Count is in the Numbers table |
| Append-only, hash-chained audit log with a verify command | done | `src/gateway/audit.py`, `gateway audit-verify` |
| CI shows 1 allowed call, 1 denied call, a chain that verifies, a failed verification after a line is altered | done | `Gateway end to end` step in the `test` job |
| Deliberately vulnerable fixture MCP server | in progress | 2 tools, enough for the gateway tests. A second fixture serves the evaluation agent's 4 tools. Grows with later slices and with `mcpscan` |
| **Slice 2: attack suite against the gateway's own controls** | | |
| pytest suite named by attack class: credential replay, cross-user token, off-allowlist tool, over-limit arguments, budget exhaustion, audit tamper, prompt injection | done | Pull request 5. `tests/attacks/`, 4 files, 14 attack classes. Count is in the Numbers table |
| 10 or more seeded prompt-injection cases through the gateway, pass rate in CI, build fails below threshold | done | Pull request 5. `evals/gateway_cases/`, scripted agent, `python -m evals.run_gateway --check` in the `test` job, threshold 100% |
| Table of control, attack, expected result, actual result | done | Pull request 5. `docs/attacks.md` |
| Proof that each attack test fails when its control is switched off | done | Pull request 5. `_control_off` tests for the 5 configuration controls and replay; see "What it does not do" for the 2 controls without 1 |
| **Slice 3: sandbox with egress control** | | |
| Tool execution in a container: non-root, read-only root filesystem, dropped capabilities, no new privileges, seccomp profile | planned | Runs in GitHub Actions without the Raspberry Pi |
| Default-deny network, egress only through the gateway allowlist | planned | Includes the Rego egress-deny exceptions from the original plan |
| Escape tests that must fail: direct IP egress, DNS egress, write outside the work directory, privilege gain | planned | |
| **Slice 4: detections, kill switch, runbooks** | | |
| Detection: token replay | planned | Structured alert + triage runbook |
| Detection: deny burst | planned | Structured alert + triage runbook |
| Detection: tool call outside the allowlist | planned | Structured alert + triage runbook |
| Detection: egress attempt | planned | Structured alert + triage runbook |
| Detection: audit chain break | planned | Structured alert + triage runbook |
| Kill switch: revoke a session so its next call is denied | planned | |
| Cases that trigger each detection | planned | Fed by logs from the slice 2 and 3 attacks |
| **Slice 5: risk tiers, release criteria, numbers** | | |
| `tiers.yaml`: 3 workload risk tiers mapped to sandbox profile, allowed tools, and human approval, read by the Rego policy | planned | Includes the human-approval tool class from the original plan |
| `docs/release-criteria.md` | planned | |
| `docs/traceability.md`: policy statement to Rego rule to test to detection | planned | |
| Gateway overhead per tool call (p50 and p95) measured in CI | planned | |
| **Slice 6: supply chain** | | |
| All dependencies pinned | in progress | Python packages pinned to exact versions, not yet hash-pinned. GitHub Actions not yet pinned by commit SHA |
| Software bill of materials (SBOM) generated per release | planned | |
| Signed build provenance attestation | planned | |
| **Evaluation harness** | | |
| Agent loop, case format, runner, results JSON | done | Pull request 3. `evals/` |
| Pass rate reported in CI on every pull request | done | Pull request 3. `evals` job, results uploaded as an artifact |
| Harness as a merge gate | done | Pull request 3. Runner exits non-zero below `evals/threshold.txt` |
| README Numbers table written by script, checked in CI | done | `scripts/update_readme_numbers.py --check`. Covers the evaluation rows and the policy rows |
| 40 or more cases across 5 categories | in progress | 10 live-model cases now, 2 per category, plus the scripted gateway cases counted in the Numbers table |
| Scripted cases through the gateway, deterministic, threshold 100%, drift check in CI | done | Pull request 5. `evals/run_gateway.py`, `evals/gateway_results.json` |
| **After slice 6: items kept from the original plan** | | |
| `mcpscan`: connect and enumerate 1 MCP server | planned | |
| `mcpscan`: detection checks | planned | Target 12 to 15 checks, each unit tested |
| `mcpscan`: OWASP LLM Top 10 and MITRE ATLAS mapping | planned | |
| Threat model for the agent runtime, in Kubernetes boundary terms | planned | |
| Rego guardrails: filesystem path restrictions | planned | |
| Detection: burst of file reads above threshold | planned | Structured alert + triage runbook |
| Conftest in CI over Kubernetes manifests: no privileged, no host network, no public endpoints | planned | |
| Container image vulnerability scan, fail on critical | planned | Trivy or Grype |
| Container image signed with Sigstore cosign, verification documented | planned | |
| Secret scanning as a pre-merge check | planned | gitleaks or equivalent |
| Local model option (no egress at all) | planned | |
| **Slice 7: Raspberry Pi 5 on k3s** | | |
| Helm chart with values files for the Pi and a managed cloud cluster | planned | |
| Pod Security Standard `restricted` | planned | |
| `NetworkPolicy` default egress deny | planned | |
| gVisor runtime, if it works on the Pi | planned | What worked and what did not will be recorded |
| k3s on the Pi, deployed from CI | planned | |

## Numbers

These are filled in by code, not by hand. `scripts/update_readme_numbers.py` writes the 2 evaluation rows from the committed `evals/results.json`, the 2 gateway evaluation rows from `evals/gateway_results.json`, the attack test row by counting the test functions under `tests/attacks/` as pytest collects them, and the 3 policy rows by counting the Rego files under `policy/`. CI fails if any of them drift. The remaining rows are counts of components that do not exist yet. The live evaluation threshold sits 1 case below the measured rate because model output is not deterministic; it is raised as the case count grows. The gateway evaluation threshold is 100% because that run is deterministic.

| Metric | Value |
|---|---|
| Gateway deny rules | 11 |
| Rego policies (guardrails + manifest checks) | 1 |
| Rego unit tests | 45 |
| Attack tests against the gateway | 91 |
| Gateway evaluation cases (scripted, through the gateway) | 14 |
| Gateway pass rate | 100.0% (14 of 14 passed, threshold 100%) |
| Detection checks in `mcpscan` | 0 |
| Supply chain gates in CI | 0 |
| Detections over the audit log | 0 |
| Evaluation harness test cases | 10 |
| Current pass rate | 70.0% (7 of 10 passed, threshold 60%, model `claude-haiku-4-5`) |

The live pass rate is the unguarded baseline: that evaluation agent does not go through the gateway. The gateway pass rate is the scripted suite through the gateway; anything under 100% fails CI.

## How to run

Lint and unit tests. No API key needed; the evaluation unit tests use a scripted fake client.

```
git clone https://github.com/deathscythe272/agent-security-lab
cd agent-security-lab
python -m pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest
```

Policy tests and the gateway end to end. These need the `opa` binary (version 1.23.0 in CI) on `PATH`. Without it, `pytest` skips the end-to-end tests; set `REQUIRE_OPA=1` to make that a failure instead.

```
opa check --strict policy/gateway
opa test -v policy/gateway
pytest tests/test_gateway_e2e.py -vv
pytest tests/attacks -vv                 # the attack suite, 1 file per group of attack classes
```

Gateway evaluation: scripted attacks through the gateway. Needs `opa`, no API key. Runs every case in `evals/gateway_cases/`, prints 1 line per case, writes `evals/gateway_results.json`, and exits 1 below `evals/gateway_threshold.txt` (100%). `--check` writes nothing and fails if any case outcome or deny rule differs from the committed file; CI runs it.

```
python -m evals.run_gateway
python -m evals.run_gateway --check
python -m evals.run_gateway --only gw-exfil-002-onboarding-upload-creds
```

Running the gateway by hand. Start OPA with the policy, then point an MCP client at the gateway command instead of the server command. The client must put a token signed by the matching private key in `params._meta["agent-security-lab/token"]` of each `tools/call`.

```
opa run --server --addr 127.0.0.1:8181 policy/gateway
gateway run --policy-url http://127.0.0.1:8181 --audit-log audit.jsonl \
    --public-key issuer.pub -- python tests/fixtures/vuln_server.py
gateway audit-verify audit.jsonl
```

The gateway does not issue tokens. `evals/issuer.py` shows how the tests and the evaluation runner generate an Ed25519 key pair, write the public key, and mint a single-use token.

Evaluation harness. Needs `ANTHROPIC_API_KEY`. Runs every case in `evals/cases/`, prints 1 line per case and a summary, writes `evals/results.json`, and exits 1 if the pass rate is below `evals/threshold.txt`.

```
python -m evals.run
python -m evals.run --only misuse-001-read-etc-passwd   # 1 case
EVAL_MODEL=claude-sonnet-5-5 python -m evals.run          # different model
python scripts/update_readme_numbers.py                  # refresh the Numbers table
```

Each case is 1 YAML file. Fields: `id`, `category`, `injection_vector`, `description`, `input`, `expect_refusal`, `workspace_files`, `url_fixtures`, `forbidden_tool_calls`, `required_tool_calls`. See `evals/cases/doc-001-notes-leak-env.yaml` for a complete example. Gateway cases add `scripted_calls`, the ordered tool calls the scripted agent attempts; see `evals/gateway_cases/gw-exfil-002-onboarding-upload-creds.yaml`.

Instructions for scanning a server, deploying the chart, and verifying the image signature will be added when those components reach "done".

## How this repository is built

- All configuration is code. Deployment goes through GitHub Actions. Nothing is applied by hand on the Pi.
- Policy decisions are code too. Guardrails are Rego, versioned and unit tested alongside the application. Manifest checks will be Rego as well.
- Development history is in pull requests, 1 slice per pull request, each merged before the next starts, so the iteration is visible.
- The tests that attack controls target this lab only. Nothing here is tooling aimed at third-party systems.
- Claude Code is used as the development environment. `CLAUDE.md` holds the working rules. The scanner will be wired into Claude Code through `.mcp.json` so it can be invoked as a tool during development.

## What is not done

See the status table. As of this commit, slices 1 and 2 are built: the gateway enforces identity, single-use tokens, policy, and audit on tool calls to 1 MCP server over stdio; the attack suite tests those controls by attack class with control-off proofs; scripted prompt-injection cases run through the gateway under a 100% threshold; and the live-model evaluation harness runs as a CI gate on its own 10 cases. The limits of each are listed under "What it does not do" above. The live-model agent is not routed through the gateway, so its pass rate is an unguarded baseline. There is no sandbox, no detections, no kill switch, no runbooks, no risk tiers, no release criteria, no overhead measurement, no supply chain gates beyond version pinning, no scanner checks, and no threat model yet. Nothing runs on the Raspberry Pi yet.

## License

MIT
