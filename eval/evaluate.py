"""Precision, recall and F1 of a scan against a seeded ground-truth file.

    python -m eval.evaluate --scan-id <id> [--ground-truth FILE] [--out-dir DIR]

Only cases listed in the ground truth are scored, each with an expected status of
FAIL, PASS or NA. A reported FAIL that was expected is a true positive; a FAIL where
none was expected is a false positive; an expected FAIL that was not reported is a
false negative. A PASS (or NA where NA was expected) counts as a true negative. An
expected PASS that came back ERROR, NA or unscanned is excluded from the counts
and shown as a mismatch. Cases marked source=synthetic run the real check against
a crafted credential report (see eval/synthetic.py).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from mscan.core.config import settings
from mscan.db.repo import get_findings

DEFAULT_GROUND_TRUTH = Path("simulate/ground_truth.json")


def _fmt(rate: float | None) -> str:
    return "n/a" if rate is None else f"{rate:.0%}"


def _outcome(expected: str, got: str) -> str | None:
    """Classify one case, or None when the scan gave no usable answer.

    Expected FAIL not reported as FAIL is a miss (FN), including ERROR/unscanned.
    Expected PASS counts as TN only if the scan said PASS. Expected NA counts as TN
    if the scan said NA or PASS (anything but a FAIL); the exact disagreement is
    listed under ``mismatches``.
    """
    if expected == "FAIL":
        return "tp" if got == "FAIL" else "fn"
    if got == "FAIL":
        return "fp"
    if got == "PASS" or (expected == "NA" and got == "NA"):
        return "tn"
    return None

def evaluate(
    scan_id: str,
    ground_truth_path: Path = DEFAULT_GROUND_TRUTH,
    out_dir: Path | None = None,
) -> dict:
    path = Path(ground_truth_path)
    if not path.exists():
        raise FileNotFoundError(
            f"{path} not found. Seed first: python -m simulate.seed_misconfigs --execute"
        )
    truth = json.loads(path.read_text()).get("resources", [])
    actual = {(f.resource_id, f.check_id): f.status for f in get_findings(scan_id)}
    synthetic = None  # computed only if the ground truth has synthetic entries

    zero = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    counts = dict(zero)
    per_check: dict[str, dict[str, int]] = {}
    per_service: dict[str, dict[str, int]] = {}
    per_category: dict[str, dict[str, int]] = {}
    per_source: dict[str, dict[str, int]] = {}
    cases: list[dict] = []
    missing: list[dict] = []

    for item in truth:
        check_id = item["check_id"]
        expected = item["expected_status"]
        source = item.get("source", "seeded")
        key = (item["resource_id"], check_id)
        if source == "synthetic":
            if synthetic is None:
                from eval.synthetic import run as run_synthetic

                synthetic = run_synthetic()
            got = synthetic.get(key, "NOT_SCANNED")
        else:
            got = actual.get(key, "NOT_SCANNED")
        if got == "NOT_SCANNED":
            missing.append({"resource_id": item["resource_id"], "check_id": check_id})

        outcome = _outcome(expected, got)
        cases.append(
            {
                "name": item.get("name", item["resource_id"]),
                "resource_id": item["resource_id"],
                "check_id": check_id,
                "category": item.get("category", "unspecified"),
                "source": source,
                "expected": expected,
                "got": got,
                "outcome": outcome or "excluded",
            }
        )
        if outcome is None:
            # No usable answer (ERROR/NA/not scanned) for an expected PASS or NA:
            # not evidence of a correct negative, so it stays out of the counts.
            continue
        counts[outcome] += 1
        service = check_id.split(".")[0]
        for bucket, name in (
            (per_check, check_id),
            (per_service, service),
            (per_category, item.get("category", "unspecified")),
            (per_source, source),
        ):
            bucket.setdefault(name, dict(zero))[outcome] += 1

    def rates(c: dict[str, int]) -> dict[str, float | None]:
        # A rate with nothing to divide is undefined (None), not zero.
        p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else None
        r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else None
        f1 = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
        return {
            "precision": None if p is None else round(p, 4),
            "recall": None if r is None else round(r, 4),
            "f1": None if f1 is None else round(f1, 4),
        }

    def table(buckets: dict[str, dict[str, int]]) -> dict[str, dict]:
        return {k: {**v, **rates(v)} for k, v in buckets.items()}

    result = {
        "scan_id": scan_id,
        **counts,
        **rates(counts),
        "per_service": table(per_service),
        "per_check": table(per_check),
        "per_category": table(per_category),
        "per_source": table(per_source),
        "cases": cases,
        "mismatches": [
            c for c in cases if c["got"] != c["expected"]
        ],
        "not_scanned": missing,
    }
    target = Path(out_dir or settings.results_dir)
    target.mkdir(parents=True, exist_ok=True)
    (target / "metrics.json").write_text(json.dumps(result, indent=2))
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scan-id", required=True)
    ap.add_argument("--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH)
    ap.add_argument("--out-dir", type=Path, default=None)
    args = ap.parse_args(argv)
    r = evaluate(args.scan_id, args.ground_truth, args.out_dir)
    print(
        f"precision {_fmt(r['precision'])}  recall {_fmt(r['recall'])}  f1 {_fmt(r['f1'])}"
        f"  (TP={r['tp']} FP={r['fp']} FN={r['fn']} TN={r['tn']})"
    )
    for name, c in sorted(r["per_category"].items()):
        print(
            f"  {name:<10} TP={c['tp']} FP={c['fp']} FN={c['fn']} TN={c['tn']}"
            f"  precision {_fmt(c['precision'])}  recall {_fmt(c['recall'])}"
        )
    for case in r["mismatches"]:
        print(
            f"  mismatch: {case['check_id']} on {case['resource_id']}: "
            f"expected {case['expected']}, got {case['got']}"
        )
    if r["not_scanned"]:
        print(f"warning: {len(r['not_scanned'])} expected resource(s) were not scanned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
