"""Drift event mapping per service, the CloudTrail poller and the drift API route."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

import mscan.db.repo as repo
from mscan.drift import poller
from mscan.drift.mapping import resolve_resource
from mscan.drift.trigger import process_events


@pytest.fixture
def drift_db(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'p.db'}")
    repo._engine = None
    yield
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _ev(name: str, params: dict, actor: str = "mallory", eid: str | None = None):
    return {
        "event": name,
        "event_id": eid or f"id-{name}",
        "username": actor,
        "event_time": datetime.now(UTC).isoformat(),
        "aws_region": "us-east-1",
        "request_parameters": params,
    }


@pytest.mark.parametrize(
    ("event", "params", "actor", "expected"),
    [
        ("StopLogging", {"name": "t1"}, "x", "t1"),
        ("DeleteTrail", {"name": "arn:aws:cloudtrail:us-east-1:1:trail/t2"}, "x", "t2"),
        ("UpdateTrail", {"name": "t3"}, "x", "t3"),
        ("CreateAccessKey", {"userName": "bob"}, "x", "bob"),
        ("CreateAccessKey", {}, "alice", "alice"),  # API defaults to the caller
        ("AttachUserPolicy", {"userName": "bob", "policyArn": "p"}, "x", "bob"),
        ("PutUserPolicy", {"userName": "bob"}, "x", "bob"),
        ("DeactivateMFADevice", {"userName": "bob"}, "x", "bob"),
        ("CreatePolicyVersion", {"policyArn": "arn:p"}, "x", "arn:p"),
        ("UpdateAccountPasswordPolicy", {}, "x", "account"),
        ("ModifyDBInstance", {"dBInstanceIdentifier": "db1"}, "x", "db1"),
        ("PutBucketPolicy", {"bucketName": "b"}, "x", "b"),
        ("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}, "x", "sg-1"),
    ],
)
def test_resource_mapping(event, params, actor, expected) -> None:
    assert resolve_resource(event, params, actor) == expected


def test_unresolvable_event_has_no_resource() -> None:
    assert resolve_resource("StopLogging", {}, "alice") is None
    assert resolve_resource("AttachUserPolicy", None, "alice") is None


@mock_aws
def test_stop_logging_flags_the_trail_and_deleted_trail_flags_region(drift_db) -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="trail-logs")
    ct = boto3.client("cloudtrail", region_name="us-east-1")
    ct.create_trail(Name="demo-trail", S3BucketName="trail-logs")
    got = process_events([_ev("StopLogging", {"name": "demo-trail"})])
    assert got and got[0]["new_findings"][0]["check_id"] == "cloudtrail.trail_logging"
    assert got[0]["new_findings"][0]["actor"] == "mallory"

    ct.delete_trail(Name="demo-trail")
    got = process_events([_ev("DeleteTrail", {"name": "demo-trail"}, eid="del-1")])
    assert [f["check_id"] for f in got[0]["new_findings"]] == [
        "cloudtrail.multi_region"
    ]


@mock_aws
def test_iam_events(drift_db) -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="bob")
    arn = iam.create_policy(
        PolicyName="AdministratorAccess",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
        ),
    )["Policy"]["Arn"]
    iam.attach_user_policy(UserName="bob", PolicyArn=arn)
    got = process_events([_ev("AttachUserPolicy", {"userName": "bob"})])
    assert [f["check_id"] for f in got[0]["new_findings"]] == ["iam.no_admin_on_user"]

    got = process_events([_ev("UpdateAccountPasswordPolicy", {}, eid="pw")])
    assert got and got[0]["resource_id"] == "account"


@mock_aws
def test_rds_modify_flags_public_instance(drift_db) -> None:
    rds = boto3.client("rds", region_name="us-east-1")
    rds.create_db_instance(
        DBInstanceIdentifier="db1",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="admin",
        MasterUserPassword="password123",
        AllocatedStorage=20,
        PubliclyAccessible=True,
    )
    got = process_events([_ev("ModifyDBInstance", {"dBInstanceIdentifier": "db1"})])
    ids = {f["check_id"] for f in got[0]["new_findings"]}
    assert "rds.no_public_access" in ids


@mock_aws
def test_event_without_resource_is_recorded_not_rescanned(drift_db) -> None:
    assert process_events([_ev("StopLogging", {}, actor="unknown")]) == []
    assert len(repo.list_drift_events(only_with_findings=False)) == 1
    assert repo.get_audit_log() == []


@mock_aws
def test_failure_already_in_latest_scan_is_not_new_drift(drift_db) -> None:
    from mscan.core.orchestrator import run_scan

    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-old")
    run_scan(services=["s3"], regions=["us-east-1"])  # PAB already missing
    got = process_events(
        [_ev("DeletePublicAccessBlock", {"bucketName": "mscan-demo-old"})]
    )
    assert got == []


# --- poller -----------------------------------------------------------------


class FakeCloudTrail:
    def __init__(self, pages: list, fail_first: int = 0, code: str = "Throttling"):
        self.pages = pages
        self.fail_first = fail_first
        self.code = code
        self.calls: list[dict] = []

    def lookup_events(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail_first > 0:
            self.fail_first -= 1
            raise ClientError(
                {"Error": {"Code": self.code, "Message": "slow down"}}, "LookupEvents"
            )
        return self.pages.pop(0)


def _item(name: str, eid: str, params: dict, when: datetime) -> dict:
    return {
        "EventId": eid,
        "EventName": name,
        "EventTime": when,
        "Username": "mallory",
        "CloudTrailEvent": json.dumps(
            {"awsRegion": "us-east-1", "requestParameters": params}
        ),
    }


def test_fetch_reads_write_events_only_and_pages() -> None:
    now = datetime.now(UTC)
    client = FakeCloudTrail(
        [
            {
                "Events": [_item("PutBucketPolicy", "1", {"bucketName": "b"}, now)],
                "NextToken": "n",
            },
            {"Events": [_item("StopLogging", "2", {"name": "t"}, now)]},
        ]
    )
    events = poller.fetch_events(
        client, now - timedelta(hours=1), now, sleep=lambda s: None
    )
    assert [e["event_id"] for e in events] == ["1", "2"]
    first = client.calls[0]["LookupAttributes"][0]
    assert first == {"AttributeKey": "ReadOnly", "AttributeValue": "false"}
    assert client.calls[1]["NextToken"] == "n"


def test_throttling_backs_off_then_succeeds() -> None:
    delays: list[float] = []
    client = FakeCloudTrail([{"Events": []}], fail_first=2)
    poller.fetch_events(
        client, datetime.now(UTC), datetime.now(UTC), sleep=delays.append
    )
    assert delays == [1, 2]


def test_throttling_gives_up_loudly() -> None:
    client = FakeCloudTrail([], fail_first=99)
    with pytest.raises(poller.DriftPollError):
        poller.fetch_events(
            client, datetime.now(UTC), datetime.now(UTC), sleep=lambda s: None
        )


def test_non_throttle_errors_are_not_swallowed() -> None:
    client = FakeCloudTrail([], fail_first=1, code="AccessDeniedException")
    with pytest.raises(ClientError):
        poller.fetch_events(
            client, datetime.now(UTC), datetime.now(UTC), sleep=lambda s: None
        )


@mock_aws
def test_poll_once_persists_cursor_and_skips_replays(drift_db) -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-p")
    when = datetime.now(UTC) - timedelta(seconds=30)
    page = {
        "Events": [
            _item("DeletePublicAccessBlock", "e1", {"bucketName": "mscan-demo-p"}, when)
        ]
    }
    first = poller.poll_once(
        client_factory=lambda r: FakeCloudTrail([dict(page)]),
        regions=["us-east-1"],
        sleep=lambda s: None,
    )
    assert len(first) == 1 and first[0]["detection_latency_ms"] >= 30000
    state = repo.get_drift_state()
    assert state.last_event_id == "e1"

    audit_rows = len(repo.get_audit_log())
    client = FakeCloudTrail([dict(page)])
    second = poller.poll_once(
        client_factory=lambda r: client, regions=["us-east-1"], sleep=lambda s: None
    )
    assert second == [] and len(repo.get_audit_log()) == audit_rows
    # resumes from the cursor (minus the overlap), not from the default lookback
    start = client.calls[0]["StartTime"]
    assert abs((start - (when - poller.OVERLAP)).total_seconds()) < 2


def test_watch_survives_a_failed_cycle(monkeypatch) -> None:
    calls = {"n": 0}

    def fake_poll(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise poller.DriftPollError("throttled")
        return []

    monkeypatch.setattr(poller, "poll_once", fake_poll)
    seen: list = []
    poller.watch(1, on_records=seen.append, sleep=lambda s: None, max_cycles=2)
    assert calls["n"] == 2 and seen == [[]]


@mock_aws
def test_drift_route_reads_database(drift_db) -> None:
    from flask import Flask

    from mscan.api.app import bp

    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-r")
    process_events([_ev("DeletePublicAccessBlock", {"bucketName": "mscan-demo-r"})])
    app = Flask(__name__)
    app.register_blueprint(bp)
    body = app.test_client().get("/api/drift/events").get_json()
    assert body["total"] == 1
    assert body["drift_events"][0]["actor"] == "mallory"
