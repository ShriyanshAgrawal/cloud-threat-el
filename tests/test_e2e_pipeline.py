"""End-to-end: scan, plan, refuse unapproved, approve, execute, verify, roll back."""

import os

import boto3
import pytest
from moto import mock_aws

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

BUCKET = "mscan-demo-e2e"


@pytest.fixture
def pipeline(tmp_path, monkeypatch):
    import mscan.db.repo as repo
    import mscan.remediation.executor as ex
    import mscan.remediation.fixers._base as fbase
    import mscan.remediation.snapshot as snap
    from mscan.core.config import Settings

    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'e2e.db'}")
    repo._engine = None
    monkeypatch.setattr(snap, "SNAPSHOT_DIR", tmp_path / "snapshots")
    monkeypatch.setattr(
        ex,
        "settings",
        Settings(
            _env_file=None,
            allowed_resource_prefixes="mscan-demo-",
            protected_resources="",
        ),
    )
    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)
    monkeypatch.setattr("mscan.core.orchestrator.get_scanner_session", lambda: sess)
    monkeypatch.setattr("mscan.remediation.verifier.get_scanner_session", lambda: sess)
    yield
    repo._engine = None


@mock_aws
def test_full_remediation_flow(pipeline):
    from mscan.audit.hashchain import verify_chain
    from mscan.core.errors import ApprovalError
    from mscan.core.orchestrator import run_scan
    from mscan.db.repo import get_findings, get_plan
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.executor import execute_plan, rollback_plan
    from mscan.remediation.planner import create_plan
    from mscan.remediation.verifier import verify_plan

    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket=BUCKET)

    summary = run_scan(services=["s3"], regions=["us-east-1"])
    assert summary.failed > 0

    finding = next(
        f
        for f in get_findings(summary.scan_id, status="FAIL")
        if f.check_id == "s3.public_access_block" and f.resource_id == BUCKET
    )

    plan = create_plan(finding.id, created_by="tester")
    assert plan.state == "PENDING_APPROVAL" and plan.risk_tier == 1

    # Safety: unapproved plan must be refused, and nothing may change in AWS
    with pytest.raises(ApprovalError):
        execute_plan(plan.id, actor="tester")

    approve_plan(plan.id, approver="alice")
    executed = execute_plan(plan.id, actor="tester")
    assert executed.state == "EXECUTED" and executed.snapshot_ref

    assert verify_plan(plan.id).state == "VERIFIED"

    rolled = rollback_plan(plan.id, actor="tester")
    assert rolled.state == "ROLLED_BACK"
    assert get_plan(plan.id).state == "ROLLED_BACK"

    assert verify_chain() is None
