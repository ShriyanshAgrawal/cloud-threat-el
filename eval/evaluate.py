"""Precision, recall and F1 of a scan against a seeded ground-truth file.

    python -m eval.evaluate --scan-id <id> [--ground-truth FILE] [--out-dir DIR]

Only resources listed in the ground truth are scored. A FAIL that was expected is a
true positive; a FAIL on a resource expected to PASS is a false positive; an
expected FAIL that was not reported is a false negative.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from mscan.core.config import settings
from mscan.db.repo import get_findings

DEFAULT_GROUND_TRUTH = Path("simulate/ground_truth.json")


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

    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    per_check: dict[str, dict[str, int]] = {}
    per_service: dict[str, dict[str, int]] = {}
    missing: list[dict] = []

    for item in truth:
        check_id = item["check_id"]
        expected = item["expected_status"]
        got = actual.get((item["resource_id"], check_id), "NOT_SCANNED")
        if got == "NOT_SCANNED":
            missing.append({"resource_id": item["resource_id"], "check_id": check_id})
        if expected == "FAIL":
            outcome = "tp" if got == "FAIL" else "fn"
        elif got == "FAIL":
            outcome = "fp"
        elif got == "PASS":
            outcome = "tn"
        else:
            # Expected PASS but the scan gave no answer (ERROR/NA/not scanned):
            # not evidence of a correct negative, so leave it out of the counts.
            continue
        counts[outcome] += 1
        service = check_id.split(".")[0]
        for bucket, key in ((per_check, check_id), (per_service, service)):
            bucket.setdefault(key, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})[outcome] += 1

    def rates(c: dict[str, int]) -> dict[str, float]:
        p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0.0
        r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4)}

    result = {
        "scan_id": scan_id,
        **counts,
        **rates(counts),
        "per_service": {k: {**v, **rates(v)} for k, v in per_service.items()},
        "per_check": {k: {**v, **rates(v)} for k, v in per_check.items()},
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
        f"precision {r['precision']:.0%}  recall {r['recall']:.0%}  f1 {r['f1']:.0%}"
        f"  (TP={r['tp']} FP={r['fp']} FN={r['fn']} TN={r['tn']})"
    )
    if r["not_scanned"]:
        print(f"warning: {len(r['not_scanned'])} expected resource(s) were not scanned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
