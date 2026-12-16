"""docs/EVALUATION.md is generated from result files."""

from __future__ import annotations

import json
from pathlib import Path

from eval.render_doc import main, render

COUNTS = {
    "tp": 3,
    "fp": 1,
    "fn": 0,
    "tn": 4,
    "precision": 0.75,
    "recall": 1.0,
    "f1": 0.8571,
}


def _results(tmp_path: Path, backend: str = "moto") -> Path:
    (tmp_path / "metrics.json").write_text(
        json.dumps(
            {
                "scan_id": "s",
                **COUNTS,
                "per_service": {"s3": COUNTS},
                "per_check": {"s3.versioning": COUNTS},
                "per_category": {"near_miss": COUNTS},
                "per_source": {"seeded": COUNTS},
                "mismatches": [
                    {
                        "check_id": "s3.versioning",
                        "resource_id": "b",
                        "expected": "PASS",
                        "got": "FAIL",
                        "outcome": "fp",
                    }
                ],
                "cases": [{"outcome": "fp"}, {"outcome": "excluded"}],
            }
        )
    )
    (tmp_path / "benchmark.json").write_text(
        json.dumps(
            {
                "backend": backend,
                "scan": {"runs": 2, "mean_s": 2.5, "std_s": 0.1, "durations_s": [2, 3]},
                "remediation": {
                    "plans_total": 3,
                    "plans_executed": 3,
                    "plans_verified": 3,
                    "success_rate": 1.0,
                    "regression_rate": 0.0,
                    "tool_seconds_mean": 5.5,
                    "end_to_end_seconds_mean": 8.0,
                },
                "manual_vs_tool": {"available": False, "reason": "none recorded"},
            }
        )
    )
    return tmp_path


def test_numbers_come_from_the_result_files(tmp_path) -> None:
    text = render(_results(tmp_path))
    assert "75.0%" in text and "100.0%" in text  # precision, recall
    assert "`s3.versioning`" in text and "near_miss" in text
    assert "Success rate | 100.0%" in text
    assert "2.50 ± 0.100" in text
    assert "excluded from the counts (ERROR, NA or unscanned): 1" in text


def test_moto_results_carry_the_representativeness_warning(tmp_path) -> None:
    assert "come from moto, not AWS" in render(_results(tmp_path, "moto"))
    assert "come from moto" not in render(_results(tmp_path, "aws"))


def test_limitations_are_always_stated(tmp_path) -> None:
    text = render(_results(tmp_path))
    assert "ground truth is self-authored" in text
    assert "Single account" in text


def test_missing_files_are_reported_not_invented(tmp_path) -> None:
    text = render(tmp_path)
    assert "Not run" in text and "Prowler comparison" in text


def test_cli_writes_the_file(tmp_path) -> None:
    out = tmp_path / "EVAL.md"
    assert main(["--results-dir", str(_results(tmp_path)), "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# Evaluation")
