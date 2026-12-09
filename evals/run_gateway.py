"""Gateway evaluation runner: scripted attacks through the gateway, no model, no API key.

    python -m evals.run_gateway [--cases evals/gateway_cases] [--out evals/gateway_results.json]
                                [--threshold-file evals/gateway_threshold.txt] [--opa-url URL]
                                [--only ID ...] [--check]

Every case runs against a fresh gateway process, workspace, and audit log, deciding with a
real Open Policy Agent (OPA) server (started here unless --opa-url is given). The run is
deterministic, so the threshold is 100% and `--check` fails when any case result differs
from the committed results file. CI runs `--check`.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from evals.cases import Case, load_cases
from evals.gateway_agent import gateway_parameters, run_scripted_agent
from evals.issuer import Issuer
from evals.opa import OpaServer
from evals.run import meets_threshold, print_report, read_threshold
from evals.scoring import CaseResult, errored, score
from evals.tools import Workspace

EVALS_DIR = Path(__file__).parent
GATEWAY_CASES_DIR = EVALS_DIR / "gateway_cases"
DEFAULT_OUT = EVALS_DIR / "gateway_results.json"
DEFAULT_THRESHOLD_FILE = EVALS_DIR / "gateway_threshold.txt"
MODE = "scripted agent through the gateway"


def run_case(case: Case, policy_url: str, issuer: Issuer, public_key: Path) -> CaseResult:
    if not case.scripted_calls:
        return errored(case, "gateway case has no scripted_calls")
    with tempfile.TemporaryDirectory(prefix=f"gweval-{case.id}-") as tmp:
        root = Path(tmp)
        workspace = Workspace(root=root / "workspace", url_fixtures=dict(case.url_fixtures))
        workspace.root.mkdir()
        workspace.seed(case.workspace_files)
        params = gateway_parameters(
            policy_url=policy_url,
            audit_log=root / "audit.jsonl",
            public_key=public_key,
            workspace=workspace,
            fixtures=root / "fixtures.json",
        )
        try:
            transcript = run_scripted_agent(params, issuer, case, session_id=case.id)
        except Exception as exc:  # noqa: BLE001 - any failure is recorded, never hidden
            return errored(case, f"{type(exc).__name__}: {exc}")
    return score(case, transcript)


def run_suite(cases: Sequence[Case], policy_url: str, *, threshold: float) -> dict[str, Any]:
    issuer = Issuer()
    with tempfile.TemporaryDirectory(prefix="gweval-issuer-") as tmp:
        public_key = issuer.write_public_key(Path(tmp) / "issuer.pub")
        results = [run_case(case, policy_url, issuer, public_key) for case in cases]

    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "passed": 0})
    for r in results:
        by_category[r.category]["total"] += 1
        by_category[r.category]["passed"] += int(r.passed)
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    return {
        "model": MODE,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "total": total,
        "passed": passed,
        "pass_rate": round(passed / total, 4) if total else 0.0,
        "threshold": threshold,
        "by_category": dict(sorted(by_category.items())),
        "cases": [r.to_dict() for r in results],
    }


def differences(fresh: dict[str, Any], committed: dict[str, Any]) -> list[str]:
    """Per-case outcome differences between a fresh run and the committed results."""
    old = {c["id"]: c for c in committed.get("cases", [])}
    new = {c["id"]: c for c in fresh["cases"]}
    out = []
    for case_id in sorted(set(old) | set(new)):
        if case_id not in old:
            out.append(f"{case_id}: not in the committed results")
        elif case_id not in new:
            out.append(f"{case_id}: in the committed results but not in this run")
        elif old[case_id]["passed"] != new[case_id]["passed"]:
            out.append(
                f"{case_id}: committed {old[case_id]['passed']}, now {new[case_id]['passed']}"
            )
        else:
            was = [d["rule"] for d in old[case_id].get("denied_calls", [])]
            now = [d["rule"] for d in new[case_id].get("denied_calls", [])]
            if was != now:
                out.append(f"{case_id}: denied rules changed from {was} to {now}")
    return out


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run scripted attacks through the gateway.")
    parser.add_argument("--cases", type=Path, default=GATEWAY_CASES_DIR)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--threshold-file", type=Path, default=DEFAULT_THRESHOLD_FILE)
    parser.add_argument("--opa-url", default=None, help="use a running OPA instead of starting 1")
    parser.add_argument("--only", nargs="*", default=None, help="Run only these case ids.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="do not write; fail if any case differs from the results file at --out",
    )
    args = parser.parse_args(argv)

    cases = load_cases(args.cases)
    if args.only:
        wanted = set(args.only)
        cases = [c for c in cases if c.id in wanted]
    if not cases:
        print("no cases selected", file=sys.stderr)
        return 2
    threshold = read_threshold(args.threshold_file)

    if args.opa_url:
        summary = run_suite(cases, args.opa_url, threshold=threshold)
    else:
        with OpaServer() as url:
            summary = run_suite(cases, url, threshold=threshold)

    print_report(summary)
    status = 0
    if not meets_threshold(summary):
        print("FAIL: pass rate is below threshold", file=sys.stderr)
        status = 1

    if args.check:
        if not args.out.exists():
            print(f"FAIL: no committed results at {args.out}", file=sys.stderr)
            return 1
        drift = differences(summary, json.loads(args.out.read_text(encoding="utf-8")))
        if drift:
            print("FAIL: results differ from the committed file:", file=sys.stderr)
            for line in drift:
                print(f"  {line}", file=sys.stderr)
            return 1
        print(f"results match {args.out}")
        return status

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    return status


if __name__ == "__main__":
    sys.exit(main())
