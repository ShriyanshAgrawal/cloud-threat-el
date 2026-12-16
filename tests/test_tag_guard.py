"""mscan:ignore is read live at plan time and execute time, and fails closed."""

from __future__ import annotations

import json
from types import SimpleNamespace as NS

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

import mscan.db.repo as repo
from mscan.core.errors import SafetyError
from mscan.remediation import tag_guard
from mscan.remediation.tag_guard import assert_not_ignored, live_tags

IGNORE = [{"Key": "mscan:ignore", "Value": "true"}]
OTHER = [{"Key": "team", "Value": "blue"}]


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'tg.db'}")
    repo._engine = None
    yield
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _f(service: str, rid: str, region: str = "us-east-1"):
    return NS(id="f-1", service=service, resource_id=rid, region=region)


def _refused(finding) -> bool:
    try:
        assert_not_ignored(finding, "test")
    except SafetyError:
        return True
    return False


# --- one resource type per service: ignored -> refused, other tags -> allowed ------


@mock_aws
def test_s3_bucket(db) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    for name, tags in [("mscan-demo-a", IGNORE), ("mscan-demo-b", OTHER)]:
        s3.create_bucket(Bucket=name)
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": tags})
    s3.create_bucket(Bucket="mscan-demo-c")  # never tagged: NoSuchTagSet is readable
    assert _refused(_f("s3", "mscan-demo-a", "global"))
    assert not _refused(_f("s3", "mscan-demo-b", "global"))
    assert not _refused(_f("s3", "mscan-demo-c", "global"))
    assert live_tags(_f("s3", "mscan-demo-c")) == {}


@mock_aws
def test_security_group(db) -> None:
    ec2 = boto3.client("ec2", region_name="us-east-1")
    ids = {}
    for name, tags in [("ign", IGNORE), ("ok", OTHER)]:
        gid = ec2.create_security_group(
            GroupName=f"mscan-demo-{name}", Description="x"
        )["GroupId"]
        ec2.create_tags(Resources=[gid], Tags=tags)
        ids[name] = gid
    assert _refused(_f("ec2", ids["ign"]))
    assert not _refused(_f("ec2", ids["ok"]))


@mock_aws
def test_iam_user_and_access_key_resource(db) -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="ignored", Tags=IGNORE)
    iam.create_user(UserName="normal", Tags=OTHER)
    assert _refused(_f("iam", "ignored", "global"))
    assert _refused(_f("iam", "ignored/key1", "global"))  # key checks use <user>/keyN
    assert not _refused(_f("iam", "normal", "global"))


@mock_aws
def test_iam_policy_arn(db) -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    doc = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        }
    )
    arn = iam.create_policy(PolicyName="p", PolicyDocument=doc, Tags=IGNORE)["Policy"][
        "Arn"
    ]
    assert _refused(_f("iam", arn, "global"))


@mock_aws
def test_rds_instance(db) -> None:
    rds = boto3.client("rds", region_name="us-east-1")
    for ident, tags in [("db-ignored", IGNORE), ("db-normal", OTHER)]:
        rds.create_db_instance(
            DBInstanceIdentifier=ident,
            DBInstanceClass="db.t3.micro",
            Engine="mysql",
            MasterUsername="admin",
            MasterUserPassword="password123",
            AllocatedStorage=20,
            Tags=tags,
        )
    assert _refused(_f("rds", "db-ignored"))
    assert not _refused(_f("rds", "db-normal"))


@mock_aws
def test_cloudtrail_trail(db) -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="trail-logs")
    ct = boto3.client("cloudtrail", region_name="us-east-1")
    ct.create_trail(
        Name="ignored-trail",
        S3BucketName="trail-logs",
        TagsList=[{"Key": "mscan:ignore", "Value": "true"}],
    )
    ct.create_trail(Name="normal-trail", S3BucketName="trail-logs")
    assert _refused(_f("cloudtrail", "ignored-trail"))
    assert _refused(_f("cloudtrail", "ignored-trail/trail-logs"))
    assert not _refused(_f("cloudtrail", "normal-trail"))


@mock_aws
def test_value_is_case_insensitive_and_false_is_allowed(db) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-t")
    s3.put_bucket_tagging(
        Bucket="mscan-demo-t",
        Tagging={"TagSet": [{"Key": "mscan:ignore", "Value": "TRUE"}]},
    )
    assert _refused(_f("s3", "mscan-demo-t"))
    s3.put_bucket_tagging(
        Bucket="mscan-demo-t",
        Tagging={"TagSet": [{"Key": "mscan:ignore", "Value": "false"}]},
    )
    assert not _refused(_f("s3", "mscan-demo-t"))


# --- fail closed -------------------------------------------------------------------


@mock_aws
def test_unreadable_tags_refuse(db, monkeypatch) -> None:
    def denied(*args, **kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetBucketTagging")

    monkeypatch.setattr(tag_guard, "get_client", denied)
    with pytest.raises(SafetyError, match="fail closed"):
        assert_not_ignored(_f("s3", "mscan-demo-x"), "test")
    assert [r.event_type for r in repo.get_audit_log()] == ["Finding.REFUSED_IGNORED"]


@mock_aws
def test_missing_resource_and_unknown_service_refuse(db) -> None:
    assert _refused(_f("s3", "bucket-that-does-not-exist"))
    assert _refused(_f("rds", "no-such-db"))
    assert _refused(_f("lambda", "fn"))  # no tag reader: refuse, never assume safe


@mock_aws
def test_account_level_settings_have_no_tags(db) -> None:
    for service, rid in [
        ("iam", "account"),
        ("s3", "account"),
        ("ec2", "ebs-default/us-east-1"),
    ]:
        assert not _refused(_f(service, rid))


# --- plan time and execute time ----------------------------------------------------


@pytest.fixture
def pipeline(db, tmp_path, monkeypatch):
    import mscan.remediation.fixers._base as fbase
    import mscan.remediation.snapshot as snap

    monkeypatch.setattr(snap, "SNAPSHOT_DIR", tmp_path / "snapshots")
    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)
    monkeypatch.setattr("mscan.core.orchestrator.get_scanner_session", lambda: sess)
    monkeypatch.setattr(
        "mscan.remediation.executor.settings.allowed_resource_prefixes", "mscan-demo-"
    )


def _fail_finding(bucket: str):
    from mscan.core.orchestrator import run_scan

    summary = run_scan(services=["s3"], regions=["us-east-1"])
    found = [
        f
        for f in repo.get_findings(summary.scan_id, status="FAIL")
        if f.resource_id == bucket and f.check_id == "s3.versioning"
    ]
    assert found
    return found[0]


@mock_aws
def test_plan_time_refuses_ignored_resource(pipeline) -> None:
    from mscan.remediation.planner import create_plan

    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-plan")
    finding = _fail_finding("mscan-demo-plan")
    s3.put_bucket_tagging(Bucket="mscan-demo-plan", Tagging={"TagSet": IGNORE})
    with pytest.raises(SafetyError, match="mscan:ignore"):
        create_plan(finding.id)
    assert repo.list_plans() == []


@mock_aws
def test_execute_time_refuses_even_with_force(pipeline) -> None:
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.executor import execute_plan
    from mscan.remediation.planner import create_plan

    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-exec")
    plan = create_plan(_fail_finding("mscan-demo-exec").id)
    approve_plan(plan.id, "alice", "ok", True)
    # Tag added AFTER planning and approval: the live check must still catch it.
    s3.put_bucket_tagging(Bucket="mscan-demo-exec", Tagging={"TagSet": IGNORE})
    for force in (False, True):
        with pytest.raises(SafetyError, match="mscan:ignore"):
            execute_plan(plan.id, force=force)
    status = s3.get_bucket_versioning(Bucket="mscan-demo-exec").get("Status")
    assert status is None  # nothing was changed
    assert "Finding.REFUSED_IGNORED" in [r.event_type for r in repo.get_audit_log()]
