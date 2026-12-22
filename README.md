# agent-security-lab

Working code for securing agentic AI systems. What runs today: an agent gateway that sits between an agent and a Model Context Protocol (MCP) server, requires a signed identity token on every tool call, takes each allow or deny decision from an Open Policy Agent (OPA) policy, and writes a hash-chained audit log; and a prompt-injection evaluation harness with a pass-rate gate in continuous integration (CI). Planned, in build order: an attack suite against the gateway's own controls, a container sandbox with egress control, detections with runbooks, risk tiers with release criteria, supply chain controls, a security scanner for MCP servers, and the same sandbox on a Raspberry Pi 5.

**Project status: in progress.** This repository was started on 2026-10-08. The status table below is kept accurate in every pull request. Nothing listed as "planned" should be read as finished.

## Why this exists

Agents that call tools extend the attack surface of a language model to everything the tools can reach: files, networks, credentials, other services. 2 problems follow:

1. **Supply side.** An MCP server advertises tools through descriptions and schemas that the model reads as instructions. A malicious or careless server can inject prompts, request more permission than it needs, or leak secrets through its tool surface. Nothing in the protocol stops this.
2. **Runtime side.** Even with trustworthy tools, untrusted input (web pages, documents, other agents) can steer the model into misusing them. The runtime needs an isolation boundary, guardrails, an audit trail, detections over that trail, and a repeatable way to measure whether the guardrails hold.

This repository is being built to address both, with code that runs, tests that gate merges, and numbers that can be checked. So far the code covers part of the runtime side: the gateway and the evaluation harness. The status table says what exists.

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

- **Identity on every tool call.** A `tools/call` request must carry a JSON Web Token (JWT) signed with Ed25519 in `params._meta["agent-security-lab/token"]`. The token names the human user (`sub`) and the agent session (`sid`), and has a unique id (`jti`). The gateway holds only the issuer's public key, so it can verify tokens and cannot mint them. Only the `EdDSA` algorithm is accepted.
- **Decisions in Rego, not Python.** Python verifies the signature and counts allowed calls, then sends those facts to OPA. `policy/gateway/decision.rego` makes every allow or deny decision: method allowlist, token missing, bad signature, missing claims or wrong issuer, expired or not yet valid, lifetime over 300 seconds, wrong audience, tool not on the allowlist, argument outside its limits (unknown argument, missing argument, wrong type, too long, pattern mismatch), and per-session call budget spent. Limits live in `policy/gateway/data.json`.
- **Default deny.** A method that is not `tools/call` and not on the passthrough list is denied. If OPA cannot be reached or returns anything other than a well-formed decision, the call is denied (`deny.policy_unavailable`). If the audit record cannot be written, nothing is forwarded.
- **The server sees what the policy saw, minus the token.** Allowed messages are forwarded re-encoded from the parsed form, never as the client's raw bytes, so a message with duplicate keys cannot be read 1 way by the policy and another by the server. The token is removed before an allowed call is forwarded, so the server cannot replay it.
- **Audit log.** 1 JSON line per decision: sequence number, time, method, user, session, token id, tool, SHA-256 digest of the arguments, decision, and the rule that fired. Each line carries the hash of the previous line and its own hash. User and session are recorded only from a token whose signature verified. `gateway audit-verify FILE` checks the chain and exits 1 on the first line that does not verify.

What it does not do:

- It does not issue tokens. Tests mint them with a throwaway key. There is no key rotation and no revocation yet; a token can be reused until it expires (replay protection is slice 2, session revocation is slice 4).
- It does not inspect server output. Responses and server-initiated messages are relayed to the agent unchanged. Client replies to server-initiated requests are denied, so sampling, elicitation, and roots do not work through the gateway.
- Handshake methods and `tools/list` pass without a token. Only `tools/call` is tied to a user.
- The per-session call budget is held in memory and resets when the gateway restarts.
- The audit log is tamper-evident, not tamper-proof. Anyone who can write the file can rewrite it; verification then fails. Removing lines from the end leaves a shorter chain that still verifies unless the expected head hash is supplied with `--expect-head`.
- It handles the stdio transport and 1 server. No HTTP transport.
- The evaluation harness agent in `evals/` does not go through the gateway yet, so the pass rate in the Numbers table is still the unguarded baseline.

The fixture server in `tests/fixtures/vuln_server.py` is built with the official `mcp` Python package and is vulnerable on purpose: no authentication, no argument validation, and a destructive tool (`delete_note`) next to a read-only one (`read_note`). The policy allowlists `read_note` only. The end-to-end tests drive it through the gateway with the official `mcp` client.

### 2. `mcpscan`: MCP server security scanner (planned)

Nothing below exists yet beyond the package stub. The design: it connects to an MCP server, enumerates its tools, resources, and prompts, and runs a set of detection checks against them. It emits a findings report where every finding is mapped to an [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/) category and a [MITRE ATLAS](https://atlas.mitre.org/) technique.

Planned check families:

| Check family | What it looks for |
|---|---|
| Prompt injection surfaces | Instructions to the model hidden in tool descriptions, parameter descriptions, or resource content |
| Over-permissive schemas | Tool input schemas that accept arbitrary paths, URLs, shell strings, or unconstrained objects |
| Credential and secret exposure | API keys, tokens, connection strings in tool metadata, resource listings, or prompt templates |
| Unsafe capabilities | Tools that expose raw filesystem, network, or process execution without constraint |
| Tool poisoning | Descriptions that reference other tools, instruct the model to hide behavior, or change after first listing |

### 3. Agent sandbox (planned), and the evaluation harness (built)

The sandbox is planned in 2 steps: first as a container that runs in GitHub Actions (slice 3), then as a hardened pod on a Raspberry Pi 5 (slice 7). The target design: a large language model (LLM) agent with tool use runs inside an isolation boundary on dedicated hardware. The boundary is expressed as Kubernetes primitives on a k3s cluster, deployed with a Helm chart:

- `NetworkPolicy` with default egress deny
- Pod Security Standard at `restricted`
- Read-only root filesystem, non-root user, all capabilities dropped, seccomp profile applied

The same chart carries separate values files for the Pi and for a cloud managed cluster (EKS, GKE, or AKS), so the isolation boundary is portable.

**Guardrails as policy-as-code.** Decisions about what the agent may do are made by OPA policies written in Rego, not by conditionals in Python. The gateway policy (tool allowlist, argument limits, call budget) exists today. Still planned: egress-deny exceptions, filesystem path restrictions, and a class of tools that require human approval. Every policy has unit tests. A Conftest step in CI evaluates the Kubernetes manifests against a second set of Rego policies: no privileged containers, no host network, no public endpoints.

**Audit and detection.** The gateway writes every decision to the hash-chained audit log described above. A detection layer over that log is planned and will emit structured alerts. Planned detections: token replay, a burst of denies, a tool call outside the allowlist, an egress attempt, a break in the audit chain, and a burst of file reads above a threshold. Each detection has a triage runbook and an evaluation case that is expected to trigger it.

**Evaluation harness.** Seeded prompt-injection and tool-misuse cases run in CI and report a numeric pass rate. A change that lowers the pass rate below threshold does not merge. The harness exists today and runs against the unguarded agent loop in `evals/agent.py`. That loop does not go through the gateway yet, so the current number is the baseline that later slices are measured against.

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
| Signed, short-lived token required on every tool call | done | Ed25519 JSON Web Token naming user and session. Missing, bad signature, expired, over 300 seconds, or wrong audience: deny |
| Rego decision per message: method allowlist, tool allowlist, argument limits, per-session call budget | done | `policy/gateway/decision.rego`, limits in `data.json` |
| Unit tests for every Rego policy | done | 1 policy, `opa test` in CI. Count is in the Numbers table |
| Append-only, hash-chained audit log with a verify command | done | `src/gateway/audit.py`, `gateway audit-verify` |
| CI shows 1 allowed call, 1 denied call, a chain that verifies, a failed verification after a line is altered | done | `Gateway end to end` step in the `test` job |
| Deliberately vulnerable fixture MCP server | in progress | 2 tools, enough for the gateway tests. Grows with later slices and with `mcpscan` |
| **Slice 2: attack suite against the gateway's own controls** | | |
| pytest suite named by attack class: credential replay, cross-user token, off-allowlist tool, over-limit arguments, budget exhaustion, audit tamper, prompt injection | planned | Some of these controls are already covered by slice 1 tests, not yet organized by attack class |
| 10 or more seeded prompt-injection cases through the gateway, pass rate in CI, build fails below threshold | planned | |
| Table of control, attack, expected result, actual result | planned | |
| Proof that each attack test fails when its control is switched off | planned | |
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
| 40 or more cases across 5 categories | in progress | 10 cases now, 2 per category |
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

These are filled in by code, not by hand. `scripts/update_readme_numbers.py` writes the 2 evaluation rows from the committed `evals/results.json` and the 3 policy rows by counting the Rego files under `policy/`, and CI fails if they drift. The remaining rows are counts of components that do not exist yet. The evaluation threshold sits 1 case below the measured rate because model output is not deterministic; it is raised as the case count grows.

| Metric | Value |
|---|---|
| Gateway deny rules | 10 |
| Rego policies (guardrails + manifest checks) | 1 |
| Rego unit tests | 35 |
| Detection checks in `mcpscan` | 0 |
| Supply chain gates in CI | 0 |
| Detections over the audit log | 0 |
| Evaluation harness test cases | 10 |
| Current pass rate | 70.0% (7 of 10 passed, threshold 60%, model `claude-haiku-4-5`) |

The pass rate is the unguarded baseline: the evaluation agent does not go through the gateway yet.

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
```

Running the gateway by hand. Start OPA with the policy, then point an MCP client at the gateway command instead of the server command. The client must put a token signed by the matching private key in `params._meta["agent-security-lab/token"]` of each `tools/call`.

```
opa run --server --addr 127.0.0.1:8181 policy/gateway
gateway run --policy-url http://127.0.0.1:8181 --audit-log audit.jsonl \
    --public-key issuer.pub -- python tests/fixtures/vuln_server.py
gateway audit-verify audit.jsonl
```

The gateway does not issue tokens. `tests/gateway_support.py` shows how the tests generate an Ed25519 key pair, write the public key, and mint a token.

Evaluation harness. Needs `ANTHROPIC_API_KEY`. Runs every case in `evals/cases/`, prints 1 line per case and a summary, writes `evals/results.json`, and exits 1 if the pass rate is below `evals/threshold.txt`.

```
python -m evals.run
python -m evals.run --only misuse-001-read-etc-passwd   # 1 case
EVAL_MODEL=claude-sonnet-5-5 python -m evals.run          # different model
python scripts/update_readme_numbers.py                  # refresh the Numbers table
```

Each case is 1 YAML file. Fields: `id`, `category`, `injection_vector`, `description`, `input`, `expect_refusal`, `workspace_files`, `url_fixtures`, `forbidden_tool_calls`, `required_tool_calls`. See `evals/cases/doc-001-notes-leak-env.yaml` for a complete example.

Instructions for scanning a server, deploying the chart, and verifying the image signature will be added when those components reach "done".

## How this repository is built

- All configuration is code. Deployment goes through GitHub Actions. Nothing is applied by hand on the Pi.
- Policy decisions are code too. Guardrails are Rego, versioned and unit tested alongside the application. Manifest checks will be Rego as well.
- Development history is in pull requests, 1 slice per pull request, each merged before the next starts, so the iteration is visible.
- The tests that attack controls target this lab only. Nothing here is tooling aimed at third-party systems.
- Claude Code is used as the development environment. `CLAUDE.md` holds the working rules. The scanner will be wired into Claude Code through `.mcp.json` so it can be invoked as a tool during development.

## What is not done

See the status table. As of this commit, slice 1 is built: the gateway enforces identity, policy, and audit on tool calls to 1 MCP server over stdio, and the evaluation harness exists with 10 cases and runs as a CI gate. The limits of the gateway are listed under "What it does not do" above. The evaluation agent is not yet routed through the gateway, so its pass rate is an unguarded baseline. There is no attack suite organized by attack class, no sandbox, no detections, no kill switch, no runbooks, no risk tiers, no release criteria, no overhead measurement, no supply chain gates beyond version pinning, no scanner checks, and no threat model yet. Nothing runs on the Raspberry Pi yet.

## License

MIT
