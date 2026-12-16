"""Scan timing, remediation success/regression rates and remediation time.

    python -m eval.benchmark [--runs 3] [--skip-scan] [--allow-aws]
                             [--manual-times eval/manual_times.csv] [--out-dir DIR]

Definitions (all derived from the database, never invented):
  * success rate     = plans with a VERIFIED audit event / plans that reached EXECUTED
  * regression rate  = verified or failed-verify plans whose post-fix rescan found a
                       NEW failing check on the same resource / plans that were verified
                       or failed verification
  * tool time        = EXECUTING audit event -> VERIFIED audit event
  * end-to-end time  = PLANNED audit event -> VERIFIED audit event (includes the human
                       approval wait)
  * manual time      = rows you record in eval/manual_times.csv for the same fixes

Scanning the real AWS account needs --allow-aws; moto runs need nothing.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from mscan.core.config import settings

DEFAULT_MANUAL = Path("eval/manual_times.csv")


def _event(row: Any) -> str:
    return row.event_type.partition(".")[2]


def remediation_metrics(plans: list[Any], audit: list[Any]) -> dict:
    """Compute remediation rates and times from plan rows and audit rows."""
    by_plan: dict[str, dict[str, Any]] = defaultdict(dict)
    for row in sorted(audit, key=lambda r: r.created_at):
        if row.event_type.startswith("RemediationPlan."):
            by_plan[row.resource_id][_event(row)] = row

    fixer_of = {p.id: p.fixer_id for p in plans}
    executed = verified = attempted = regressed = 0
    tool_times: list[float] = []
    e2e_times: list[float] = []
    per_fixer: dict[str, list[float]] = defaultdict(list)

    for plan_id, events in by_plan.items():
        if "EXECUTED" in events:
            executed += 1
        outcome = events.get("VERIFIED") or events.get("FAILED_VERIFY")
        if outcome is not None:
            attempted += 1
            if (outcome.details or {}).get("regressions"):
                regressed += 1
        if "VERIFIED" in events:
            verified += 1
            done = events["VERIFIED"].created_at
            if "EXECUTING" in events:
                secs = (done - events["EXECUTING"].created_at).total_seconds()
                tool_times.append(secs)
                per_fixer[fixer_of.get(plan_id, "unknown")].append(secs)
            if "PLANNED" in events:
                e2e_times.append((done - events["PLANNED"].created_at).total_seconds())

    def mean(values: list[float]) -> float | None:
        return round(statistics.fmean(values), 3) if values else None

    return {
        "plans_total": len(plans),
        "plans_executed": executed,
        "plans_verified": verified,
        "success_rate": round(verified / executed, 4) if executed else None,
        "regression_rate": round(regressed / attempted, 4) if attempted else None,
        "tool_seconds_mean": mean(tool_times),
        "end_to_end_seconds_mean": mean(e2e_times),
        "tool_seconds_by_fixer": {k: mean(v) for k, v in per_fixer.items()},
    }


def manual_vs_tool(manual_csv: Path, tool_by_fixer: dict[str, float | None]) -> dict:
    """Compare recorded manual fix times with the tool's, per fixer and overall."""
    if not manual_csv.exists():
        return {"available": False, "reason": f"{manual_csv} not found"}
    manual: dict[str, list[float]] = defaultdict(list)
    with manual_csv.open(newline="") as handle:
        for row in csv.DictReader(handle):
            try:
                manual[row["fixer_id"].strip()].append(float(row["manual_seconds"]))
            except (KeyError, ValueError, AttributeError):
                continue  # blank template rows are ignored
    if not manual:
        return {"available": False, "reason": "no manual timings recorded yet"}
    rows = []
    for fixer, values in sorted(manual.items()):
        manual_mean = statistics.fmean(values)
        tool = tool_by_fixer.get(fixer)
        rows.append(
            {
                "fixer_id": fixer,
                "manual_seconds_mean": round(manual_mean, 2),
                "tool_seconds_mean": tool,
                "speedup": round(manual_mean / tool, 1) if tool else None,
                "samples": len(values),
            }
        )
    return {"available": True, "by_fixer": rows}


def scan_timing(runs: int) -> dict:
    """Run the scan ``runs`` times and report mean and standard deviation."""
    from mscan.core.orchestrator import run_scan

    durations = [run_scan().duration_s for _ in range(runs)]
    return {
        "runs": runs,
        "durations_s": durations,
        "mean_s": round(statistics.fmean(durations), 3),
        "std_s": round(statistics.stdev(durations), 3) if runs > 1 else 0.0,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--skip-scan", action="store_true", help="Metrics from DB only.")
    ap.add_argument("--allow-aws", action="store_true", help="Permit scanning real AWS.")
    ap.add_argument("--manual-times", type=Path, default=DEFAULT_MANUAL)
    ap.add_argument("--out-dir", type=Path, default=None)
    args = ap.parse_args(argv)

    result: dict[str, Any] = {"backend": settings.demo_backend}
    if not args.skip_scan:
        if settings.demo_backend != "moto" and not args.allow_aws:
            print(
                "Refusing to scan: DEMO_BACKEND is not 'moto'. Re-run with --allow-aws "
                "to benchmark your real AWS account (read-only scan), or --skip-scan."
            )
            return 2
        result["scan"] = scan_timing(args.runs)

    from mscan.db.repo import get_audit_log, list_plans

    result["remediation"] = remediation_metrics(
        list_plans(), get_audit_log(limit=1_000_000)
    )
    result["manual_vs_tool"] = manual_vs_tool(
        args.manual_times, result["remediation"]["tool_seconds_by_fixer"]
    )

    out = Path(args.out_dir or settings.results_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
