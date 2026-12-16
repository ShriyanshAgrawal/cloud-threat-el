"""Offline tests for eval/benchmark.py, eval/compare_prowler.py and plan payloads."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace as NS

import pytest
from eval.benchmark import manual_vs_tool, remediation_metrics
from eval.compare_prowler import compare, load_prowler, normalise_resource

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _audit(plan_id: str, action: str, secs: int, details: dict | None = None):
    return NS(
        event_type=f"RemediationPlan.{action}",
        resource_id=plan_id,
        created_at=T0 + timedelta(seconds=secs),
        details=details or {},
    )


def test_remediation_metrics_rates_and_times():
    plans = [NS(id="a", fixer_id="f1"), NS(id="b", fixer_id="f1")]
    audit = [
        _audit("a", "PLANNED", 0),
        _audit("a", "EXECUTING", 100),
        _audit("a", "EXECUTED", 102),
        _audit("a", "VERIFIED", 104, {"regressions": []}),
        _audit("b", "PLANNED", 0),
        _audit("b", "EXECUTING", 50),
        _audit("b", "EXECUTED", 51),
        _audit("b", "FAILED_VERIFY", 53, {"regressions": [{"check_id": "x"}]}),
    ]
    m = remediation_metrics(plans, audit)
    assert m["plans_executed"] == 2
    assert m["success_rate"] == 0.5
    assert m["regression_rate"] == 0.5
    assert m["tool_seconds_mean"] == 4.0
    assert m["end_to_end_seconds_mean"] == 104.0
    assert m["tool_seconds_by_fixer"] == {"f1": 4.0}


def test_remediation_metrics_empty():
    m = remediation_metrics([], [])
    assert m["success_rate"] is None and m["regression_rate"] is None


def test_manual_vs_tool(tmp_path):
    missing = manual_vs_tool(tmp_path / "none.csv", {})
    assert missing["available"] is False
    csv_path = tmp_path / "m.csv"
    csv_path.write_text("fixer_id,manual_seconds,notes\n")
    assert manual_vs_tool(csv_path, {})["available"] is False
    csv_path.write_text("fixer_id,manual_seconds,notes\nf1,120,\nf1,180,\n")
    out = manual_vs_tool(csv_path, {"f1": 3.0})
    row = out["by_fixer"][0]
    assert row["manual_seconds_mean"] == 150.0 and row["speedup"] == 50.0


def test_normalise_resource():
    assert normalise_resource("arn:aws:s3:::mscan-demo-a") == "mscan-demo-a"
    assert normalise_resource("arn:aws:ec2:us-east-1:1:security-group/sg-1") == "sg-1"
    assert normalise_resource("sg-2") == "sg-2"


def test_load_prowler_legacy_and_ocsf(tmp_path):
    legacy = [
        {
            "CheckID": "s3_bucket_versioning",
            "Status": "FAIL",
            "ServiceName": "S3",
            "ResourceArn": "arn:aws:s3:::mscan-demo-a",
        }
    ]
    ocsf = [
        {
            "status_code": "FAIL",
            "metadata": {"event_code": "s3_bucket_versioning"},
            "resources": [
                {"uid": "arn:aws:s3:::mscan-demo-b", "group": {"name": "s3"}}
            ],
        }
    ]
    p1, p2 = tmp_path / "l.json", tmp_path / "o.json"
    p1.write_text(json.dumps(legacy))
    p2.write_text(json.dumps(ocsf))
    assert load_prowler(p1)[0] == {
        "check_id": "s3_bucket_versioning",
        "service": "s3",
        "resource": "mscan-demo-a",
        "status": "FAIL",
        "region": None,
    }
    assert load_prowler(p2)[0]["resource"] == "mscan-demo-b"


def test_compare_resource_and_check_level():
    ours = [
        {
            "check_id": "s3.versioning",
            "service": "s3",
            "resource": "a",
            "status": "FAIL",
        },
        {
            "check_id": "s3.versioning",
            "service": "s3",
            "resource": "b",
            "status": "FAIL",
        },
        {"check_id": "iam.x", "service": "iam", "resource": "u", "status": "FAIL"},
    ]
    theirs = [
        {"check_id": "p_ver", "service": "s3", "resource": "a", "status": "FAIL"},
        {"check_id": "p_ver", "service": "s3", "resource": "c", "status": "FAIL"},
    ]
    r = compare(ours, theirs, {"s3.versioning": ["p_ver"]})
    assert r["compared_services"] == ["s3"]
    assert r["overlap"] == 1 and r["jaccard"] == round(1 / 3, 4)
    assert r["only_mscan"] == [{"service": "s3", "resource": "b"}]
    assert r["only_prowler"] == [{"service": "s3", "resource": "c"}]
    assert r["check_level"] == {
        "mapped_checks": ["s3.versioning"],
        "overlap": 1,
        "mscan_only": 1,
    }


def test_compare_no_failures_has_no_jaccard():
    assert compare([], [])["jaccard"] is None


@pytest.mark.parametrize(
    ("evidence", "resource_id", "allowed"),
    [
        ({"resource_name": "mscan-demo-sg"}, "sg-0123", True),
        ({"resource_name": "prod-sg"}, "sg-0123", False),
        ({}, "sg-0123", False),
    ],
)
def test_prefix_check_uses_resource_name(monkeypatch, evidence, resource_id, allowed):
    import mscan.remediation.executor as ex
    from mscan.core.config import Settings
    from mscan.core.errors import SafetyError

    monkeypatch.setattr(
        ex,
        "settings",
        Settings(_env_file=None, allowed_resource_prefixes="mscan-demo-"),
    )
    monkeypatch.setattr(ex, "assert_approved", lambda plan: None)
    plan = NS(id="p", risk_tier=2, fixer_id="sg_revoke_open_admin_ports")
    finding = NS(resource_id=resource_id, evidence=evidence, tags={})
    if allowed:
        ex._check_safety(plan, finding)
    else:
        with pytest.raises(SafetyError):
            ex._check_safety(plan, finding)


def test_evaluate_counts_and_strict_unscanned(tmp_path, monkeypatch):
    import eval.evaluate as ev

    rows = [
        NS(resource_id="a", check_id="s3.versioning", status="FAIL"),  # TP
        NS(resource_id="b", check_id="s3.versioning", status="PASS"),  # TN
        NS(resource_id="c", check_id="s3.versioning", status="FAIL"),  # FP
        NS(resource_id="d", check_id="s3.versioning", status="ERROR"),  # skipped
    ]
    monkeypatch.setattr(ev, "get_findings", lambda scan_id: rows)
    truth = [
        {"resource_id": r, "check_id": "s3.versioning", "expected_status": s}
        for r, s in [
            ("a", "FAIL"),
            ("b", "PASS"),
            ("c", "PASS"),
            ("d", "PASS"),
            ("e", "PASS"),  # never scanned: skipped, not a TN
            ("f", "FAIL"),  # never scanned: FN
        ]
    ]
    path = tmp_path / "gt.json"
    path.write_text(json.dumps({"resources": truth}))
    out = ev.evaluate("scan", path, tmp_path / "out")
    assert (out["tp"], out["fp"], out["fn"], out["tn"]) == (1, 1, 1, 1)
    assert len(out["not_scanned"]) == 2
    assert (tmp_path / "out" / "metrics.json").exists()


def _client():
    from flask import Flask

    from mscan.api.app import bp

    app = Flask(__name__)
    app.register_blueprint(bp)
    return app.test_client()


def test_evaluation_endpoint_404_then_shape(tmp_path, monkeypatch):
    from mscan.core.config import settings

    monkeypatch.setattr(settings, "results_dir", str(tmp_path))
    monkeypatch.setattr(settings, "fixture_dir", None)
    client = _client()
    assert client.get("/api/evaluation/latest").status_code == 404
    (tmp_path / "metrics.json").write_text(json.dumps({"tp": 3, "f1": 0.9}))
    body = client.get("/api/evaluation/latest").get_json()
    assert body["tp"] == 3 and body["benchmark"] is None and body["prowler"] is None


def test_fixture_mode_serves_recorded_get_only(tmp_path, monkeypatch):
    from mscan.core.config import settings

    (tmp_path / "api.json").write_text(json.dumps({"/api/scans": {"scans": []}}))
    monkeypatch.setattr(settings, "fixture_dir", str(tmp_path))
    client = _client()
    assert client.get("/api/scans").get_json() == {"scans": []}
    assert client.get("/api/audit").status_code == 404
    # read-only: writes are refused instead of reaching a real backend
    assert client.post("/api/scans", json={}).status_code == 403
    assert client.get("/api/health").get_json()["mode"] == "fixtures"
    assert client.get("/api/reports/x.pdf").status_code == 404
    (tmp_path / "sample_report.html").write_text("<html>sample</html>")
    page = client.get("/api/reports/x.html")
    assert page.status_code == 200 and b"sample" in page.data
