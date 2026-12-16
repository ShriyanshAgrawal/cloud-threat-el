"""Status of the CloudTrail drift trigger (requirement R13).

Passing tests cover what works. ``xfail(strict=True)`` tests document known gaps
and will start failing (prompting removal of the marker) once a gap is fixed.
"""

import boto3
import pytest
from moto import mock_aws

import mscan.db.repo as repo
from mscan.audit.hashchain import verify_chain
from mscan.drift.trigger import process_events

NOW = "2026-12-04 10:00:00+00:00"


@pytest.fixture
def drift_db(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'drift.db'}")
    repo._engine = None
    yield
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _event(name: str, actor: str, params: dict) -> dict:
    return {
        "event": name,
        "username": actor,
        "event_time": NOW,
        "aws_region": "us-east-1",
        "request_parameters": params,
    }


@mock_aws
def test_s3_policy_change_rescans_only_that_bucket(drift_db) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-drift")
    s3.create_bucket(Bucket="mscan-demo-untouched")

    records = process_events(
        [
            _event(
                "DeletePublicAccessBlock", "mallory", {"bucketName": "mscan-demo-drift"}
            )
        ]
    )

    assert len(records) == 1
    record = records[0]
    assert record["resource_id"] == "mscan-demo-drift"
    assert record["actor"] == "mallory"  # the acting principal is recorded
    assert record["detection_latency_ms"] is not None
    assert [f["check_id"] for f in record["new_findings"]] == ["s3.public_access_block"]
    assert verify_chain() is None


@mock_aws
def test_security_group_open_to_world_is_flagged(drift_db) -> None:
    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(GroupName="mscan-demo-sg", Description="x")[
        "GroupId"
    ]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    records = process_events(
        [_event("AuthorizeSecurityGroupIngress", "mallory", {"groupId": sg})]
    )
    assert [f["check_id"] for f in records[0]["new_findings"]] == ["ec2.sg_no_open_ssh"]


@mock_aws
def test_non_drift_events_are_ignored(drift_db) -> None:
    assert process_events([_event("ListBuckets", "alice", {})]) == []


@mock_aws
@pytest.mark.xfail(
    strict=True,
    reason="GAP: CloudTrail events carry the trail in requestParameters.name; "
    "trigger._extract_resource only reads trailName, so StopLogging is never matched.",
)
def test_stop_logging_is_detected(drift_db) -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="trail-logs")
    ct = boto3.client("cloudtrail", region_name="us-east-1")
    ct.create_trail(Name="mscan-demo-trail", S3BucketName="trail-logs")  # not logging
    records = process_events(
        [_event("StopLogging", "mallory", {"name": "mscan-demo-trail"})]
    )
    assert records


@mock_aws
@pytest.mark.xfail(
    strict=True,
    reason="GAP: replaying the same CloudTrail event writes a new DRIFT_DETECTED audit "
    "entry every time; there is no de-duplication.",
)
def test_replaying_an_event_does_not_duplicate_audit_entries(drift_db) -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-drift")
    event = _event(
        "DeletePublicAccessBlock", "mallory", {"bucketName": "mscan-demo-drift"}
    )
    process_events([event])
    before = len(repo.get_audit_log())
    process_events([event])
    assert len(repo.get_audit_log()) == before
