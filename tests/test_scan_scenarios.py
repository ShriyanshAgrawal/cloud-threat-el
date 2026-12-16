"""Whole-scanner behaviour under moto: every service, many regions, denied access."""

from __future__ import annotations

import boto3
import botocore.client
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

import mscan.db.repo as repo
from mscan.core.orchestrator import run_scan


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'sc.db'}")
    repo._engine = None
    yield
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _world() -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-s")
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="trail-logs-s")
    boto3.client("iam", region_name="us-east-1").create_user(UserName="u1")
    boto3.client("cloudtrail", region_name="us-east-1").create_trail(
        Name="mscan-demo-trail", S3BucketName="trail-logs-s"
    )
    boto3.client("rds", region_name="us-east-1").create_db_instance(
        DBInstanceIdentifier="mscan-demo-db",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="admin",
        MasterUserPassword="password123",
        AllocatedStorage=20,
    )


@mock_aws
def test_every_service_reports_with_valid_statuses_and_real_cis_ids(db) -> None:
    _world()
    scan = run_scan(regions=["us-east-1"])
    rows = repo.get_findings(scan.scan_id)
    assert {r.service for r in rows} >= {"s3", "iam", "ec2", "vpc", "rds", "cloudtrail"}
    assert {r.status for r in rows} <= {"PASS", "FAIL", "ERROR", "NA"}
    assert {"PASS", "FAIL"} <= {r.status for r in rows}
    assert scan.errors == 0
    assert scan.total == scan.passed + scan.failed + scan.errors + scan.na
    assert all(r.cis_control != "TBD" for r in rows), "every result has a CIS id or N/A"


@mock_aws
def test_scan_covers_every_requested_region(db) -> None:
    for region in ("us-east-1", "us-west-2"):
        ec2 = boto3.client("ec2", region_name=region)
        ec2.create_security_group(GroupName=f"mscan-demo-{region}", Description="x")
    regions = ["us-east-1", "us-west-2"]
    scan = run_scan(services=["ec2"], regions=regions)
    sg_rows = [
        r
        for r in repo.get_findings(scan.scan_id)
        if r.check_id == "ec2.sg_no_open_ssh" and r.resource_id.startswith("sg-")
    ]
    assert {r.region for r in sg_rows} == set(regions)
    # each region has its own default group plus the one created above
    assert len(sg_rows) >= 4


@mock_aws
def test_denied_api_call_becomes_error_not_pass_or_crash(db, monkeypatch) -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-d")
    original = botocore.client.BaseClient._make_api_call

    def deny(self, operation_name, api_params):
        if operation_name == "GetPublicAccessBlock":
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "no"}}, operation_name
            )
        return original(self, operation_name, api_params)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", deny)
    scan = run_scan(services=["s3"], regions=["us-east-1"])
    rows = [
        r
        for r in repo.get_findings(scan.scan_id)
        if r.check_id == "s3.public_access_block" and r.resource_id == "mscan-demo-d"
    ]
    assert [r.status for r in rows] == ["ERROR"]
    assert scan.errors >= 1
