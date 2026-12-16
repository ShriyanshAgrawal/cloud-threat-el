"""Near-miss and decoy cases: seeder ground truth, synthetic boundaries, scoring."""

from __future__ import annotations

import json

import boto3
import pytest
from eval import evaluate as ev
from eval import synthetic
from moto import mock_aws
from simulate import seed_misconfigs as seeder

import mscan.db.repo as repo


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'ev.db'}")
    repo._engine = None
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    yield
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def test_every_seeded_kind_has_a_category() -> None:
    assert {kind for _n, kind, _e in seeder.RESOURCES} <= set(seeder.CATEGORY)


def test_required_near_miss_cases_are_in_the_seeder() -> None:
    kinds = {kind for _n, kind, _e in seeder.RESOURCES}
    assert {
        "bucket_partial_pab",
        "sg_8080",
        "iam_api_user",
        "bucket_scoped_policy",
    } <= kinds
    ports = {e["resource_id"] for e in synthetic.truth_entries()}
    assert {"synthetic-key-44d/key1", "synthetic-key-46d/key1"} <= ports


def test_synthetic_boundary_44_passes_46_fails() -> None:
    got = synthetic.run()
    assert got[("synthetic-key-44d/key1", "iam.unused_credentials")] == "PASS"
    assert got[("synthetic-key-46d/key1", "iam.unused_credentials")] == "FAIL"
    assert got[("synthetic-key-never-46d/key1", "iam.unused_credentials")] == "FAIL"
    assert got[("synthetic-key-never-44d/key1", "iam.unused_credentials")] == "PASS"


def test_synthetic_truth_matches_the_check() -> None:
    got = synthetic.run()
    for entry in synthetic.truth_entries():
        key = (entry["resource_id"], entry["check_id"])
        assert got[key] == entry["expected_status"], entry


def test_outcome_rules() -> None:
    o = ev._outcome
    assert o("FAIL", "FAIL") == "tp"
    assert o("FAIL", "ERROR") == "fn" and o("FAIL", "NOT_SCANNED") == "fn"
    assert o("PASS", "FAIL") == "fp" and o("NA", "FAIL") == "fp"
    assert o("PASS", "PASS") == "tn"
    assert o("NA", "NA") == "tn" and o("NA", "PASS") == "tn"
    # ERROR, NA and unscanned are never credited as a true negative
    assert o("PASS", "ERROR") is None
    assert o("PASS", "NA") is None
    assert o("PASS", "NOT_SCANNED") is None
    assert o("NA", "ERROR") is None


@mock_aws
def test_seed_scan_evaluate_end_to_end(db, tmp_path) -> None:
    from mscan.core.orchestrator import run_scan

    truth_path = tmp_path / "gt.json"
    seeder.seed(truth_path)
    scan = run_scan(services=["s3", "ec2", "iam"], regions=["us-east-1"])
    out = ev.evaluate(scan.scan_id, truth_path, tmp_path / "out")

    assert out["mismatches"] == [], out["mismatches"]
    assert (out["fp"], out["fn"]) == (0, 0)
    assert {"misconfig", "near_miss", "decoy", "compliant"} <= set(out["per_category"])
    assert set(out["per_source"]) == {"seeded", "synthetic"}
    # no positives in this group, so precision and recall are undefined, not 0%
    compliant = out["per_category"]["compliant"]
    assert compliant["precision"] is None and compliant["recall"] is None
    by_check = out["per_check"]
    assert by_check["s3.bucket_policy_no_star"]["tp"] == 1  # star policy caught
    assert (
        by_check["s3.bucket_policy_no_star"]["tn"] == 1
    )  # scoped principal left alone
    assert by_check["iam.user_mfa"]["tn"] == 1  # API-only user is NA
    saved = json.loads((tmp_path / "out" / "metrics.json").read_text())
    assert len(saved["cases"]) == len(out["cases"])


@mock_aws
def test_missing_detection_shows_up_as_fn_not_tn(db, tmp_path) -> None:
    """A truth entry the scanner never reports must not be credited."""
    path = tmp_path / "gt.json"
    path.write_text(
        json.dumps(
            {
                "resources": [
                    {
                        "name": "ghost",
                        "resource_id": "ghost-bucket",
                        "check_id": "s3.versioning",
                        "expected_status": "PASS",
                        "category": "decoy",
                    },
                    {
                        "name": "ghost2",
                        "resource_id": "ghost-bucket-2",
                        "check_id": "s3.versioning",
                        "expected_status": "FAIL",
                        "category": "misconfig",
                    },
                ]
            }
        )
    )
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="other-bucket")
    from mscan.core.orchestrator import run_scan

    scan = run_scan(services=["s3"], regions=["us-east-1"])
    out = ev.evaluate(scan.scan_id, path, tmp_path / "o")
    assert (out["tp"], out["fp"], out["fn"], out["tn"]) == (0, 0, 1, 0)
    assert len(out["not_scanned"]) == 2
    outcomes = {c["name"]: c["outcome"] for c in out["cases"]}
    assert outcomes == {"ghost": "excluded", "ghost2": "fn"}
