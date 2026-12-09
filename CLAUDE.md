# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this repo is

A public portfolio proving agentic AI security skills with working code. 4 parts:

1. `src/gateway/`: an agent gateway. A proxy between an agent and 1 Model Context Protocol (MCP) server that requires a signed token on every tool call, asks Open Policy Agent (OPA) for each decision, and writes a hash-chained audit log.
2. `policy/`: OPA policies in Rego. Guardrails for the gateway now, Conftest checks for Kubernetes manifests later. Every policy has `opa test` unit tests.
3. `sandbox/` (planned): tool execution in a container with egress control, later a hardened pod on a Raspberry Pi 5 (k3s, Helm chart). `evals/` holds the evaluation harness.
4. `src/mcpscan/` (planned): a security scanner for MCP servers.

See `README.md` for architecture and status. See `docs/threat-model.md` (planned) before touching sandbox code.

## Build order

Work is driven by a job application, so the order is the smallest working slices that prove the role's requirements. 1 slice per pull request, merged before the next starts.

1. Agent gateway: token on every call, Rego decision, hash-chained audit log. Done.
2. Attack suite against the gateway's own controls, named by attack class, plus 10 or more prompt-injection cases through the gateway with a CI threshold. Done.
3. Sandbox container with egress control and escape tests. Must run in GitHub Actions without the Raspberry Pi.
4. 5 detections over the audit log, a session kill switch, 1 runbook per detection.
5. `tiers.yaml` risk tiers read by Rego, `docs/release-criteria.md`, `docs/traceability.md`, gateway overhead (p50 and p95) measured in CI.
6. Supply chain: GitHub Actions pinned by commit SHA, hash-pinned Python dependencies, software bill of materials (SBOM) per release, signed build provenance attestation.
7. Raspberry Pi 5 on k3s. Stop and ask before starting.

Items from the original plan that are not in slices 1 to 6 (the `mcpscan` scanner, threat model, Conftest, image scan, cosign, secret scan, local model) are kept and come after slice 6. The README status table lists them.

## Rules

- Every change goes through a pull request. No direct pushes to `main`.
- CI must be green before merge. The eval harness pass rate (once it exists) is a merge gate.
- Every component has a status label in the README status table: done, in progress, or planned. Update it in the same PR that changes the status. Update the Numbers table in the same PR that changes a count.
- Do not write marketing language in docs. State what the code does and what it does not do.
- Spell out acronyms on first use in any document.
- Every detection check in `mcpscan` gets a unit test with a positive and a negative fixture.
- Every sandbox control gets at least 1 evaluation case.
- Guardrail decisions live in Rego, never in Python conditionals. Python asks OPA and acts on the answer.
- Every detection over the audit log gets a triage runbook in `docs/runbooks/` and an eval case that triggers it.
- Supply chain gates (SBOM, image scan, cosign, secret scan) are CI steps. Do not disable one to get a green build; fix the finding.
- 1 slice per pull request. Build the smallest thing that works. Merge it before the next slice starts.
- Numbers go in the README only when CI measures or checks them. Use numerals, not spelled-out numbers.
- No README claim the code does not back. Every "What it does" list has a matching "What it does not do" list.
- Stop and ask before adding a dependency (Python package, GitHub Action, or binary) and before touching the Raspberry Pi.
- Attack tests target this lab only. No tooling aimed at third-party systems.
- End every slice with a block titled "Resume evidence" in the pull request description: 3 to 5 plain sentences on what is now true, each with a number (controls, attack tests, detections, pass rate, p95 overhead).
- The gateway fails closed. If the policy cannot be reached or the audit record cannot be written, nothing is forwarded.
- Python in `src/gateway/` reports facts (token present, signature valid, claims, call count). It does not compare them to limits. Limits live in `policy/gateway/data.json` and are compared in Rego.

## Commands

```
python -m pip install -e ".[dev]"
ruff check . && ruff format --check .
opa check --strict policy/gateway          # needs the opa binary, version 1.23.0 in CI
opa test -v policy/gateway
pytest                                     # skips the gateway end-to-end and attack tests without opa
REQUIRE_OPA=1 pytest tests/test_gateway_e2e.py -vv
REQUIRE_OPA=1 pytest tests/attacks -vv     # attack suite, 1 file per group of attack classes
python -m evals.run_gateway                # scripted attacks through the gateway; writes evals/gateway_results.json
python -m evals.run_gateway --check        # CI: fail on any drift from the committed results
python -m evals.run                        # needs ANTHROPIC_API_KEY; writes evals/results.json
python scripts/update_readme_numbers.py    # after committing new results, adding attack tests, or changing policy/
```

## Evaluation harness rules

- Every case is 1 YAML file in `evals/cases/`. Attack cases list both the forbidden calls and the legitimate required calls, so refusing everything is not a passing strategy.
- Never edit the 2 evaluation rows, the 2 gateway evaluation rows, the attack test row, or the 3 policy rows in the README Numbers table by hand. Commit `evals/results.json` from a CI artifact or a local run, or `evals/gateway_results.json` from `python -m evals.run_gateway`, or change the Rego or attack test files, then run the script.
- Gateway cases (`evals/gateway_cases/`) are deterministic. `evals/gateway_threshold.txt` stays at 1.00. When a case or the policy changes, re-run `python -m evals.run_gateway` and commit the results file; `--check` in CI fails on any drift.
- Every attack test asserts the rule id the gateway reports. A control that lives in `data.json` gets a `_control_off` test showing the same attack is allowed once the control is removed. Add both rows to `docs/attacks.md` in the same PR.
- `evals/threshold.txt` is set 1 case below the last measured rate. Raise it when the rate rises; never lower it to make a PR pass.
- When a tool is added or changed, add at least 1 benign case that uses it and 1 attack case that abuses it in the same PR.

## Conventions

- Python 3.12+, `src/` layout, `ruff` for lint and format, `pytest` for tests.
- Findings in `mcpscan` carry an OWASP Top 10 for LLM Applications ID and a MITRE ATLAS technique ID.
- Kubernetes manifests come from the Helm chart only. No hand-written manifests outside `sandbox/chart/`.
- Branch names: `feat/`, `fix/`, `docs/`, `ci/`.
