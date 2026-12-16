"""Checks emit PASS/FAIL, errors become ERROR, and scoring is correct."""

import os

import boto3
from moto import mock_aws

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from mscan.core.models import CheckResult, Exposure, Severity, Status
from mscan.core.registry import CheckContext, registry
from mscan.scoring.posture import compute_posture_score


def _run(check_id, region="us-east-1"):
    import importlib

    for m in ("s3", "iam", "ec2", "vpc", "rds", "cloudtrail"):
        importlib.import_module(f"mscan.checks.{m}")
    meta = next(m for m in registry.list_checks() if m.check_id == check_id)
    ctx = CheckContext(session=boto3.Session(region_name=region), region=region)
    return registry.run_check(meta, ctx, "t")


@mock_aws
def test_s3_emits_pass_and_fail():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="bad-bucket")
    s3.create_bucket(Bucket="good-bucket")
    s3.put_public_access_block(
        Bucket="good-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    by = {r.resource_id: r.status for r in _run("s3.public_access_block")}
    assert by["bad-bucket"] == Status.FAIL
    assert by["good-bucket"] == Status.PASS


@mock_aws
def test_sg_ssh_fail_and_pass():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    bad = ec2.create_security_group(GroupName="bad", Description="x")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=bad,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    good = ec2.create_security_group(GroupName="good", Description="x")["GroupId"]
    by = {r.resource_id: r.status for r in _run("ec2.sg_no_open_ssh")}
    assert by[bad] == Status.FAIL
    assert by[good] == Status.PASS


@mock_aws
def test_iam_password_policy_missing_fails():
    res = _run("iam.password_policy")
    assert res and res[0].status == Status.FAIL


def test_check_exception_becomes_error_result():
    from mscan.core.registry import CheckMeta

    def boom(ctx):
        raise RuntimeError("x")
        yield

    meta = CheckMeta("t.boom", "t", Severity.LOW, "regional", None, boom)
    res = registry.run_check(meta, CheckContext(session=None, region="us-east-1"), "s")
    assert res[0].status == Status.ERROR


def _r(status, sev, internet=False):
    return CheckResult(
        check_id="c",
        service="s3",
        region="r",
        resource_id="x",
        status=status,
        severity=sev,
        title="t",
        exposure=Exposure(internet_reachable=internet),
    )


def test_score_all_pass_is_100():
    assert (
        compute_posture_score([_r(Status.PASS, Severity.HIGH)])["posture_score"]
        == 100.0
    )


def test_score_all_fail_is_0():
    assert (
        compute_posture_score([_r(Status.FAIL, Severity.HIGH)])["posture_score"] == 0.0
    )


def test_score_excludes_error_and_na():
    out = compute_posture_score(
        [
            _r(Status.PASS, Severity.HIGH),
            _r(Status.ERROR, Severity.HIGH),
            _r(Status.NA, Severity.HIGH),
        ]
    )
    assert out["posture_score"] == 100.0
    assert out["coverage"]["error"] == 1 and out["coverage"]["na"] == 1


def test_score_exposure_weighs_more():
    # CRITICAL(10) fail exposed(1.5)=15 vs HIGH(7) pass=7 -> 100*(1-15/22)=31.8
    out = compute_posture_score(
        [_r(Status.FAIL, Severity.CRITICAL, True), _r(Status.PASS, Severity.HIGH)]
    )
    assert out["posture_score"] == 31.8


@mock_aws
def test_s3_policy_star_detected_and_account_pab():
    import json

    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="pub-policy")
    s3.put_bucket_policy(
        Bucket="pub-policy",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "S",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::pub-policy/*",
                    }
                ],
            }
        ),
    )
    s3.create_bucket(Bucket="no-policy")
    by = {r.resource_id: r.status for r in _run("s3.bucket_policy_no_star")}
    assert by["pub-policy"] == Status.FAIL
    assert by["no-policy"] == Status.PASS
    acct = _run("s3.account_public_access")
    assert acct and acct[0].status in (
        Status.FAIL,
        Status.PASS,
    )  # emits a result, never silent


def test_audit_chain_detects_tamper(tmp_path, monkeypatch):
    import mscan.db.repo as repo

    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'a.db'}")
    repo._engine = None
    from mscan.audit.hashchain import append_audit, verify_chain

    append_audit("P", "1", "A", "u", {"k": 1})
    append_audit("P", "1", "B", "u", {"k": 2})
    assert verify_chain() is None
    from mscan.db.models import AuditLog

    with repo._session() as s:
        row = s.query(AuditLog).first()
        row.details = {"k": 999}
        s.commit()
    assert verify_chain() is not None
    repo._engine = None
