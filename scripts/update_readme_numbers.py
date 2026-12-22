"""Rewrite the README Numbers table from evals/results.json and the policy/ directory.

    python scripts/update_readme_numbers.py          # update README.md in place
    python scripts/update_readme_numbers.py --check  # exit 1 if README is out of date

The 2 evaluation rows come from evals/results.json. The 3 policy rows are counted from the
Rego files under policy/. The README is never edited by hand for these rows. CI runs --check.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
README = REPO_ROOT / "README.md"
RESULTS = REPO_ROOT / "evals" / "results.json"
POLICY_DIR = REPO_ROOT / "policy"

ROW_CASES = "Evaluation harness test cases"
ROW_RATE = "Current pass rate"
ROW_POLICIES = "Rego policies (guardrails + manifest checks)"
ROW_REGO_TESTS = "Rego unit tests"
ROW_DENY_RULES = "Gateway deny rules"

_REGO_TEST = re.compile(r"^test_\w+ if\b", re.MULTILINE)
_DENY_ORDER = re.compile(r"^deny_order := \[(.*?)^\]", re.MULTILINE | re.DOTALL)
_DENY_ID = re.compile(r'"(deny\.[a-z_]+)"')


def render_rows(results: dict) -> dict[str, str]:
    total = int(results["total"])
    passed = int(results["passed"])
    rate = float(results["pass_rate"]) * 100
    threshold = float(results["threshold"]) * 100
    model = results["model"]
    return {
        ROW_CASES: str(total),
        ROW_RATE: (
            f"{rate:.1f}% ({passed} of {total} passed, threshold {threshold:.0f}%, model `{model}`)"
        ),
    }


def render_policy_rows(policy_dir: Path) -> dict[str, str]:
    """Count policies, unit tests, and gateway deny rules from the Rego source files."""
    rego_files = sorted(policy_dir.rglob("*.rego"))
    policies = [path for path in rego_files if not path.name.endswith("_test.rego")]
    tests = sum(
        len(_REGO_TEST.findall(path.read_text(encoding="utf-8")))
        for path in rego_files
        if path.name.endswith("_test.rego")
    )
    deny_rules: set[str] = set()
    gateway_policy = policy_dir / "gateway" / "decision.rego"
    if gateway_policy.exists():
        block = _DENY_ORDER.search(gateway_policy.read_text(encoding="utf-8"))
        if block:
            deny_rules = set(_DENY_ID.findall(block.group(1)))
    return {
        ROW_POLICIES: str(len(policies)),
        ROW_REGO_TESTS: str(tests),
        ROW_DENY_RULES: str(len(deny_rules)),
    }


def apply(readme_text: str, rows: dict[str, str]) -> str:
    out = readme_text
    for label, value in rows.items():
        pattern = re.compile(rf"^\| {re.escape(label)} \| .* \|$", re.MULTILINE)
        replacement = f"| {label} | {value} |"
        out, n = pattern.subn(replacement, out, count=1)
        if n != 1:
            raise SystemExit(f"README row not found: {label}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--readme", type=Path, default=README)
    parser.add_argument("--results", type=Path, default=RESULTS)
    parser.add_argument("--policy-dir", type=Path, default=POLICY_DIR)
    args = parser.parse_args(argv)

    rows: dict[str, str] = {}
    if args.results.exists():
        rows.update(render_rows(json.loads(args.results.read_text(encoding="utf-8"))))
    else:
        print(f"no results file at {args.results}; evaluation rows left alone")
    if args.policy_dir.is_dir():
        rows.update(render_policy_rows(args.policy_dir))
    else:
        print(f"no policy directory at {args.policy_dir}; policy rows left alone")
    if not rows:
        return 0

    current = args.readme.read_text(encoding="utf-8")
    updated = apply(current, rows)

    if args.check:
        if updated != current:
            print("README Numbers table is out of date. Run scripts/update_readme_numbers.py")
            return 1
        print("README Numbers table matches evals/results.json and policy/")
        return 0

    if updated != current:
        args.readme.write_text(updated, encoding="utf-8", newline="\n")
        print("README updated")
    else:
        print("README already up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
