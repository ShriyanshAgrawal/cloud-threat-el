"""The dashboard's workflow, driven through the HTTP API under moto."""

from __future__ import annotations

import boto3
import pytest
from flask import Flask
from moto import mock_aws

import mscan.db.repo as repo
from mscan.api.app import bp


@pytest.fixture
def client(tmp_path, monkeypatch):
    import mscan.remediation.fixers._base as fbase
    import mscan.remediation.snapshot as snap

    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'api.db'}")
    monkeypatch.setattr(repo.settings, "fixture_dir", None)
    repo._engine = None
    monkeypatch.setattr(snap, "SNAPSHOT_DIR", tmp_path / "snapshots")
    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)
    monkeypatch.setattr(
        "mscan.remediation.executor.settings.allowed_resource_prefixes", "mscan-demo-"
    )
    app = Flask(__name__)
    app.register_blueprint(bp)
    yield app.test_client()
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _finding(client, scan_id: str, bucket: str, check_id: str) -> str:
    rows = client.get(f"/api/scans/{scan_id}/findings?status=FAIL").get_json()
    return next(
        f["id"]
        for f in rows["findings"]
        if f["resource_id"] == bucket and f["check_id"] == check_id
    )


@mock_aws
def test_scan_plan_approve_execute_verify_rollback(client) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-api")
    scan = client.post("/api/scans", json={"regions": ["us-east-1"]}).get_json()
    fid = _finding(client, scan["scan_id"], "mscan-demo-api", "s3.versioning")

    plan = client.post("/api/remediation/plan", json={"finding_ids": [fid]}).get_json()
    assert plan["errors"] == []
    pid = plan["plans"][0]["id"]
    listed = next(
        p
        for p in client.get("/api/remediation/plans").get_json()["plans"]
        if p["id"] == pid
    )
    assert listed["diff"]["after"] == {"Status": "Enabled"}
    assert listed["resource_id"] == "mscan-demo-api" and listed["terraform_patch"]

    # refused until a named person approves
    refused = client.post(f"/api/remediation/{pid}/execute", json={})
    assert refused.status_code == 403
    assert s3.get_bucket_versioning(Bucket="mscan-demo-api").get("Status") is None

    assert (
        client.post(
            f"/api/remediation/{pid}/approve", json={"approver": "alice"}
        ).status_code
        == 200
    )
    done = client.post(f"/api/remediation/{pid}/execute", json={}).get_json()
    assert done["state"] == "EXECUTED"
    assert s3.get_bucket_versioning(Bucket="mscan-demo-api")["Status"] == "Enabled"

    assert (
        client.post(f"/api/remediation/{pid}/verify", json={}).get_json()["state"]
        == "VERIFIED"
    )
    assert client.get("/api/audit/verify").get_json()["chain_intact"] is True

    rolled = client.post(f"/api/remediation/{pid}/rollback", json={}).get_json()
    assert rolled["state"] == "ROLLED_BACK"
    assert s3.get_bucket_versioning(Bucket="mscan-demo-api").get("Status") != "Enabled"
    events = [e["event_type"] for e in client.get("/api/audit").get_json()["entries"]]
    assert (
        "RemediationPlan.VERIFIED" in events and "RemediationPlan.ROLLED_BACK" in events
    )


@mock_aws
def test_out_of_prefix_resource_is_refused_over_http(client) -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="prod-data")
    scan = client.post("/api/scans", json={"regions": ["us-east-1"]}).get_json()
    fid = _finding(client, scan["scan_id"], "prod-data", "s3.versioning")
    pid = client.post("/api/remediation/plan", json={"finding_ids": [fid]}).get_json()[
        "plans"
    ][0]["id"]
    client.post(f"/api/remediation/{pid}/approve", json={"approver": "alice"})
    res = client.post(f"/api/remediation/{pid}/execute", json={})
    assert res.status_code == 403 and "allowed prefixes" in res.get_json()["error"]


def test_bad_plan_ids_return_json_errors_not_500s(client) -> None:
    for action in ("rollback", "verify", "reject", "approve"):
        res = client.post(f"/api/remediation/nope/{action}", json={})
        assert res.status_code == 400, action
        assert res.get_json()["status"] == "failed"


def test_health_reports_the_data_source(client) -> None:
    assert client.get("/api/health").get_json()["mode"] in {"aws", "moto"}
