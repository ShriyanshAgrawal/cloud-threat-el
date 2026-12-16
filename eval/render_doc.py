"""Write docs/EVALUATION.md from the result files, so the numbers are never typed by hand.

    python -m eval.render_doc [--results-dir demo/.run/results] [--out docs/EVALUATION.md]

Reads metrics.json (evaluate.py), benchmark.json (benchmark.py) and, if present,
prowler_comparison.json (compare_prowler.py). Missing files produce a "not run" note
rather than invented numbers.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path


def _load(directory: Path, name: str) -> dict | None:
    path = directory / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _num(value: float | None, digits: int = 2) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(lines)


def _counts_rows(buckets: dict[str, dict]) -> list[list[str]]:
    return [
        [
            f"`{name}`",
            str(c["tp"]),
            str(c["fp"]),
            str(c["fn"]),
            str(c["tn"]),
            _pct(c["precision"]),
            _pct(c["recall"]),
            _pct(c["f1"]),
        ]
        for name, c in sorted(buckets.items())
    ]


COUNT_HEADERS = ["", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1"]

METHOD = """\
## Method

### Detection accuracy (`eval/evaluate.py`)

`simulate/seed_misconfigs.py --execute` creates resources named `mscan-demo-*` and
writes `simulate/ground_truth.json`: for each resource and check, the expected status
(FAIL, PASS or NA) and a case type:

- **misconfig**: a deliberate misconfiguration that should be flagged.
- **compliant**: a correctly configured resource that must not be flagged.
- **near_miss**: looks safe but is not (for example a public access block with two of
  four settings on), or sits one day inside a threshold.
- **decoy**: looks risky but is not covered by the check (for example a security group
  open on port 8080, an API-only user with no MFA, a bucket policy naming one account).

Boundary cases that AWS cannot create, such as an access key unused for 44 versus 46
days, are marked `source: synthetic`. They run the real check against a hand-built
credential report (`eval/synthetic.py`).

Scoring per (resource, check) case:

| Expected | Scan says FAIL | Scan says PASS | Scan says NA | ERROR or unscanned |
|---|---|---|---|---|
| FAIL | TP | FN | FN | FN |
| PASS | FP | TN | excluded | excluded |
| NA | FP | TN | TN | excluded |

"Excluded" cases are listed but never counted as true negatives, so a check that errors
cannot raise the score. Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 is their
harmonic mean.

### Remediation and timing (`eval/benchmark.py`)

All values are derived from the `remediation_plans` and `audit_logs` tables.

- Success rate: plans with a VERIFIED event / plans that reached EXECUTED.
- Regression rate: plans whose rescan found a check on the same resource that was not
  failing in the original scan but fails now / plans that were verified or failed
  verification. Failures that already existed are not counted.
- Tool time: EXECUTING event to VERIFIED event. End-to-end time starts at PLANNED and
  includes the wait for human approval.
- Manual time: recorded by a person in `eval/manual_times.csv`.
- Scan time: mean and standard deviation over several scans.

### Prowler comparison (`eval/compare_prowler.py`)

Prowler is run by hand against the same account. The parser accepts OCSF-style and
legacy JSON, logs which it detected, and rejects any other layout. The comparison is by
resource: a resource counts for a tool if that tool reports at least one FAIL on it,
limited to services both tools reported.
"""


def _accuracy(metrics: dict | None) -> str:
    if not metrics:
        return "## Detection accuracy\n\nNot run. Run `python -m eval.evaluate`.\n"
    out = ["## Detection accuracy", ""]
    overall = {k: metrics[k] for k in ("tp", "fp", "fn", "tn", "precision", "recall", "f1")}
    out += [_table(COUNT_HEADERS, _counts_rows({"overall": overall})), ""]
    for title, key in [
        ("By case type", "per_category"),
        ("By source", "per_source"),
        ("By service", "per_service"),
        ("By check", "per_check"),
    ]:
        if metrics.get(key):
            out += [f"### {title}", "", _table(COUNT_HEADERS, _counts_rows(metrics[key])), ""]
    mism = metrics.get("mismatches") or []
    out.append("### Cases where the result differs from the expectation")
    out.append("")
    if mism:
        out.append(
            _table(
                ["Check", "Resource", "Expected", "Got", "Counted as"],
                [
                    [
                        f"`{c['check_id']}`",
                        f"`{c['resource_id']}`",
                        c["expected"],
                        c["got"],
                        c["outcome"],
                    ]
                    for c in mism
                ],
            )
        )
    else:
        out.append("None. Every case matched its expectation.")
    excluded = [c for c in metrics.get("cases", []) if c["outcome"] == "excluded"]
    out += [
        "",
        f"Cases excluded from the counts (ERROR, NA or unscanned): {len(excluded)}.",
        "",
    ]
    return "\n".join(out)


def _remediation(bench: dict | None) -> str:
    if not bench:
        return "## Remediation and timing\n\nNot run. Run `python -m eval.benchmark`.\n"
    r = bench["remediation"]
    rows = [
        ["Plans created", str(r["plans_total"])],
        ["Plans executed", str(r["plans_executed"])],
        ["Plans verified", str(r["plans_verified"])],
        ["Success rate", _pct(r["success_rate"])],
        ["Regression rate", _pct(r["regression_rate"])],
        ["Tool time per fix, mean (s)", _num(r["tool_seconds_mean"])],
        ["End-to-end time per fix, mean (s)", _num(r["end_to_end_seconds_mean"])],
    ]
    scan = bench.get("scan")
    if scan:
        rows.append(
            [
                f"Scan time over {scan['runs']} runs (s)",
                f"{_num(scan['mean_s'])} ± {_num(scan['std_s'], 3)}",
            ]
        )
    out = ["## Remediation and timing", "", _table(["Metric", "Value"], rows), ""]
    manual = bench.get("manual_vs_tool", {})
    if manual.get("available"):
        out += [
            "### Manual versus tool",
            "",
            _table(
                ["Fixer", "Manual (s)", "Tool (s)", "Speedup", "Samples"],
                [
                    [
                        f"`{m['fixer_id']}`",
                        _num(m["manual_seconds_mean"], 1),
                        _num(m["tool_seconds_mean"], 1),
                        "n/a" if m["speedup"] is None else f"{m['speedup']}x",
                        str(m["samples"]),
                    ]
                    for m in manual["by_fixer"]
                ],
            ),
            "",
        ]
    else:
        out += [
            "Manual versus tool: "
            f"{manual.get('reason', 'no data')}. Record timings in "
            "`eval/manual_times.csv` to fill this in.",
            "",
        ]
    return "\n".join(out)


def _prowler(data: dict | None) -> str:
    if not data:
        return (
            "## Prowler comparison\n\nNot run. Save Prowler JSON in "
            "`eval/prowler_output/` and run `python -m eval.compare_prowler`.\n"
        )
    rows = [
        ["Prowler file", f"`{data['prowler_file']}`"],
        ["Detected schema", data.get("prowler_schema", "unknown")],
        ["Services compared", ", ".join(data["compared_services"]) or "none"],
        ["mscan failing resources", str(data["mscan_failing_resources"])],
        ["Prowler failing resources", str(data["prowler_failing_resources"])],
        ["Overlap", str(data["overlap"])],
        ["Jaccard", _num(data["jaccard"])],
        ["Scan time, mscan (s)", _num(data["scan_seconds"]["mscan"], 1)],
        ["Scan time, Prowler (s)", _num(data["scan_seconds"]["prowler"], 1)],
    ]
    out = ["## Prowler comparison", "", _table(["", ""], rows), ""]
    for title, key in [("Only mscan", "only_mscan"), ("Only Prowler", "only_prowler")]:
        items = data[key]
        out.append(f"{title}: " + (", ".join(f"`{i['resource']}`" for i in items) or "none"))
        out.append("")
    return "\n".join(out)


def _limitations(bench: dict | None, metrics: dict | None) -> str:
    backend = (bench or {}).get("backend", "unknown")
    lines = ["## Limitations", ""]
    if backend == "moto":
        lines.append(
            "- **These results come from moto, not AWS.** Scan and fix timings measure a "
            "local emulator and are not representative of real AWS latency. moto also "
            "differs from AWS in behaviour (for example it does not enable Block Public "
            "Access on new buckets)."
        )
    else:
        lines.append(f"- Results were produced on backend `{backend}`.")
    lines += [
        "- **The ground truth is self-authored.** The same people wrote the checks and "
        "the expected results, so agreement shows the checks do what the authors intended, "
        "not that the authors' expectations are right. A perfect score on a small, "
        "hand-built set is not evidence of accuracy on real accounts.",
        "- **Single account, single region.** Nothing here measures behaviour across "
        "accounts, organisations or many regions.",
        "- **Small sample.** The set covers only the seeded S3, EC2 and IAM cases and the "
        "synthetic key-age boundaries. RDS, VPC and CloudTrail checks are not scored.",
        "- Synthetic cases test the check logic on a crafted credential report, not an "
        "AWS-produced one.",
    ]
    if metrics:
        covered = ", ".join(f"`{c}`" for c in sorted(metrics.get("per_check", {})))
        lines.append(f"- Checks with at least one scored case: {covered}.")
    return "\n".join(lines) + "\n"


def render(results_dir: Path) -> str:
    metrics = _load(results_dir, "metrics.json")
    bench = _load(results_dir, "benchmark.json")
    prowler = _load(results_dir, "prowler_comparison.json")
    backend = (bench or {}).get("backend", "unknown")
    header = (
        "# Evaluation\n\n"
        f"Generated {datetime.now(UTC):%Y-%m-%d} by `python -m eval.render_doc` from "
        f"`{results_dir.as_posix()}`. Do not edit the results by hand: rerun the "
        "evaluation and regenerate.\n\n"
        f"**Backend for these results: `{backend}`.**\n\n"
    )
    parts = [
        header,
        _accuracy(metrics),
        _remediation(bench),
        _prowler(prowler),
        _limitations(bench, metrics),
        METHOD,
    ]
    return "\n".join(p.rstrip() + "\n" for p in parts)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results-dir", type=Path, default=Path("demo/.run/results"))
    ap.add_argument("--out", type=Path, default=Path("docs/EVALUATION.md"))
    args = ap.parse_args(argv)
    if not args.results_dir.exists():
        raise SystemExit(f"{args.results_dir} not found. Run the evaluation first.")
    args.out.write_text(render(args.results_dir), encoding="utf-8")
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
