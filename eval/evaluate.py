"""
Evaluation — precision, recall, F1 against ground_truth.json.

Usage (from project root, after a scan):
  python eval/evaluate.py --scan-id <id>
"""
from __future__ import annotations
import argparse, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from dotenv import load_dotenv; load_dotenv()


def _load_ground_truth() -> list[dict]:
    p = os.path.join(os.path.dirname(__file__), "..", "simulate", "ground_truth.json")
    if not os.path.exists(p):
        print("[WARN] ground_truth.json not found. Run: python -m simulate.seed_misconfigs --execute")
        return []
    with open(p) as f:
        return json.load(f).get("resources", [])


def evaluate(scan_id: str) -> dict:
    from mscan.db.repo import get_findings
    findings = get_findings(scan_id)
    ground_truth = _load_ground_truth()

    # Build lookup: resource_id+check_id → actual status
    actual: dict[tuple, str] = {}
    for f in findings:
        actual[(f.resource_id, f.check_id)] = f.status

    tp = fp = fn = tn = 0
    per_check: dict[str, dict] = {}

    for gt in ground_truth:
        rid   = gt["resource_id"]
        cid   = gt["check_id"]
        exp   = gt["expected_status"]   # PASS or FAIL
        got   = actual.get((rid, cid), "NOT_SCANNED")
        key   = cid
        per_check.setdefault(key, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})

        if exp == "FAIL" and got == "FAIL":
            tp += 1; per_check[key]["tp"] += 1
        elif exp == "PASS" and got == "FAIL":
            fp += 1; per_check[key]["fp"] += 1
        elif exp == "FAIL" and got != "FAIL":
            fn += 1; per_check[key]["fn"] += 1
        elif exp == "PASS" and got == "PASS":
            tn += 1; per_check[key]["tn"] += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1        = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    result = {
        "scan_id":   scan_id,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "recall":    round(recall, 4),
        "f1":        round(f1, 4),
        "per_check": per_check,
    }

    out = os.path.join(os.path.dirname(__file__), "results", "metrics.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(result, f, indent=2)

    print(f"\n  Precision: {precision:.2%}  Recall: {recall:.2%}  F1: {f1:.2%}")
    print(f"  TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"  Results written to {out}")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan-id", required=True)
    args = ap.parse_args()
    evaluate(args.scan_id)


if __name__ == "__main__":
    main()
