"""Every fixer fixes its resource, is idempotent and rolls back to the snapshot."""

from __future__ import annotations

import json
from types import SimpleNamespace as NS

import boto3
import pytest
from moto import mock_aws

from mscan.remediation.fixers import FIXER_REGISTRY

REGION = "us-east-1"
WORLD = [{"CidrIp": "0.0.0.0/0"}]


def _setup(fixer_id: str) -> str:
    """Create a resource that fails the fixer's check. Returns its resource id."""
    s3 = boto3.client("s3", region_name=REGION)
    if fixer_id.startswith("s3_"):
        s3.create_bucket(Bucket="mscan-demo-fx")
        if fixer_id == "s3_enforce_tls_policy":
            s3.put_bucket_policy(
                Bucket="mscan-demo-fx",
                Policy=json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "KeepMe",
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::mscan-demo-fx/*",
                            }
                        ],
                    }
                ),
            )
        return "mscan-demo-fx"
    if fixer_id.startswith("cloudtrail_"):
        s3.create_bucket(Bucket="trail-logs-fx")
        boto3.client("cloudtrail", region_name=REGION).create_trail(
            Name="mscan-demo-trail", S3BucketName="trail-logs-fx"
        )
        return "mscan-demo-trail"
    if fixer_id.startswith("rds_"):
        boto3.client("rds", region_name=REGION).create_db_instance(
            DBInstanceIdentifier="mscan-demo-db",
            DBInstanceClass="db.t3.micro",
            Engine="mysql",
            MasterUsername="admin",
            MasterUserPassword="password123",
            AllocatedStorage=20,
            PubliclyAccessible=True,
            BackupRetentionPeriod=0,
        )
        return "mscan-demo-db"
    if fixer_id == "sg_revoke_open_admin_ports":
        ec2 = boto3.client("ec2", region_name=REGION)
        gid = ec2.create_security_group(GroupName="mscan-demo-sg", Description="x")[
            "GroupId"
        ]
        ec2.authorize_security_group_ingress(
            GroupId=gid,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": WORLD,
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": WORLD,
                },
            ],
        )
        return gid
    if fixer_id == "iam_password_policy_update":
        return "account"
    if fixer_id == "ebs_enable_default_encryption":
        return f"ebs-default/{REGION}"
    raise AssertionError(f"no setup for {fixer_id}")


@pytest.fixture(autouse=True)
def _remediator_session(monkeypatch):
    import mscan.remediation.fixers._base as fbase

    sess = boto3.Session(region_name=REGION)
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)


def _canon(value):
    """Order-insensitive form, since AWS may list restored rules in another order."""
    if isinstance(value, dict):
        return {k: _canon(v) for k, v in value.items()}
    if isinstance(value, list):
        return sorted(
            (_canon(v) for v in value),
            key=lambda v: json.dumps(v, sort_keys=True, default=str),
        )
    return value


def test_all_eleven_fixers_are_registered() -> None:
    assert len(FIXER_REGISTRY) == 11


@mock_aws
@pytest.mark.parametrize("fixer_id", sorted(FIXER_REGISTRY))
def test_fixer_fixes_is_idempotent_and_rolls_back(fixer_id: str) -> None:
    rid = _setup(fixer_id)
    fixer = FIXER_REGISTRY[fixer_id](NS(resource_id=rid, region=REGION))

    # dry run touches nothing and describes the change
    before, after, blast = fixer.plan_diff()
    assert isinstance(blast, list) and blast
    original = fixer.snapshot_current()
    assert fixer.snapshot_current() == original, "plan_diff must not change anything"
    assert fixer.to_terraform().strip()

    if fixer_id != "s3_enable_default_encryption":  # moto buckets start encrypted
        assert not fixer.verify(), "resource should fail before the fix"

    fixer.apply()
    assert fixer.verify(), "resource should pass after the fix"
    fixed = fixer.snapshot_current()
    fixer.apply()  # idempotent: same end state
    assert fixer.verify()
    assert fixer.snapshot_current() == fixed

    fixer.rollback(original)
    if fixer_id == "s3_enable_versioning" and original == {"Status": None}:
        # S3 cannot un-version a bucket; Suspended is the closest restorable state.
        original = {"Status": "Suspended"}
    assert _canon(fixer.snapshot_current()) == _canon(original), (
        "rollback must restore the snapshot"
    )


@mock_aws
def test_tls_fixer_merges_with_the_existing_policy() -> None:
    rid = _setup("s3_enforce_tls_policy")
    s3 = boto3.client("s3", region_name=REGION)
    fixer = FIXER_REGISTRY["s3_enforce_tls_policy"](NS(resource_id=rid, region=REGION))
    fixer.apply()
    fixer.apply()
    statements = json.loads(s3.get_bucket_policy(Bucket=rid)["Policy"])["Statement"]
    assert [s["Sid"] for s in statements if s["Sid"] == "KeepMe"] == ["KeepMe"]
    tls = [s for s in statements if s.get("Effect") == "Deny"]
    assert len(tls) == 1, "applying twice must not duplicate the TLS statement"


@mock_aws
def test_sg_fixer_only_revokes_admin_ports() -> None:
    rid = _setup("sg_revoke_open_admin_ports")
    ec2 = boto3.client("ec2", region_name=REGION)
    FIXER_REGISTRY["sg_revoke_open_admin_ports"](
        NS(resource_id=rid, region=REGION)
    ).apply()
    perms = ec2.describe_security_groups(GroupIds=[rid])["SecurityGroups"][0][
        "IpPermissions"
    ]
    assert [p["FromPort"] for p in perms] == [443], "port 443 must be left alone"
