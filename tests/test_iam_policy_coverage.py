"""The IAM policy files must allow every API call the code makes.

Calls are recorded under moto and mapped to IAM action names. A call missing from the
policy would fail on a real account, where moto does not enforce IAM.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace as NS

import boto3
import botocore.client
import pytest
from moto import mock_aws

import mscan.db.repo as repo

IAM_DIR = Path("iam")

# API operation -> IAM action where the names differ. Source: AWS Service Authorization
# Reference. Keys are "<boto3 service>:<Operation>".
ACTION_NAMES = {
    "s3:ListBuckets": "s3:ListAllMyBuckets",
    "s3:HeadBucket": "s3:ListBucket",
    "s3:GetBucketEncryption": "s3:GetEncryptionConfiguration",
    "s3:PutBucketEncryption": "s3:PutEncryptionConfiguration",
    "s3:DeleteBucketEncryption": "s3:PutEncryptionConfiguration",
    "s3:GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock",
    "s3:PutPublicAccessBlock": "s3:PutBucketPublicAccessBlock",
    "s3:DeletePublicAccessBlock": "s3:PutBucketPublicAccessBlock",
    "s3control:GetPublicAccessBlock": "s3:GetAccountPublicAccessBlock",
}
NEEDS_NO_PERMISSION = {"sts:GetCallerIdentity"}


def _allowed(path: str) -> set[str]:
    policy = json.loads((IAM_DIR / path).read_text())
    actions: set[str] = set()
    for st in policy["Statement"]:
        if st["Effect"] == "Allow":
            actions |= set(st["Action"])
    return actions


@pytest.fixture
def recorder(monkeypatch):
    calls: set[str] = set()
    original = botocore.client.BaseClient._make_api_call

    def record(self, operation_name, api_params):
        service = self.meta.service_model.service_name
        key = f"{service}:{operation_name}"
        action = ACTION_NAMES.get(key)
        if action is None:
            prefix = "s3" if service == "s3control" else service
            action = f"{prefix}:{operation_name}"
        calls.add(action)
        return original(self, operation_name, api_params)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", record)
    return calls


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'iam.db'}")
    repo._engine = None
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    yield
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _make_world() -> None:
    from simulate import seed_misconfigs as seeder

    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-cov")
    s3.put_bucket_tagging(
        Bucket="mscan-demo-cov", Tagging={"TagSet": [{"Key": "a", "Value": "b"}]}
    )
    s3.create_bucket(Bucket="trail-logs")
    boto3.client("cloudtrail", region_name="us-east-1").create_trail(
        Name="mscan-demo-trail", S3BucketName="trail-logs"
    )
    boto3.client("rds", region_name="us-east-1").create_db_instance(
        DBInstanceIdentifier="mscan-demo-db",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="admin",
        MasterUserPassword="password123",
        AllocatedStorage=20,
        PubliclyAccessible=True,
    )
    boto3.client("iam", region_name="us-east-1").create_user(
        UserName="mscan-demo-cov-user"
    )
    seeder._create("mscan-demo-cov-sg", "sg_ssh")


@mock_aws
def test_scanner_policy_covers_scans_tag_reads_and_polling(
    recorder, db, monkeypatch
) -> None:
    from mscan.core.orchestrator import run_scan
    from mscan.remediation.tag_guard import live_tags

    _make_world()
    recorder.clear()  # drop the calls that built the test account
    run_scan(regions=["us-east-1"])
    from mscan.core.orchestrator import _resolve_regions

    _resolve_regions(None, boto3.Session(region_name="us-east-1"))  # REGIONS=all
    for service, rid in [
        ("s3", "mscan-demo-cov"),
        ("iam", "mscan-demo-cov-user"),
        ("rds", "mscan-demo-db"),
        ("cloudtrail", "mscan-demo-trail"),
        ("ec2", "sg-0"),
    ]:
        try:
            live_tags(NS(service=service, resource_id=rid, region="us-east-1"))
        except Exception:  # noqa: BLE001, S110 - only the calls matter here
            pass
    recorder.add("cloudtrail:LookupEvents")  # the poller; moto has no LookupEvents

    allowed = _allowed("scanner_policy.json") | NEEDS_NO_PERMISSION
    missing = sorted(a for a in recorder if a not in allowed)
    assert not missing, f"scanner_policy.json is missing: {missing}"


def _fixer_cases():
    from mscan.remediation.fixers import FIXER_REGISTRY

    return sorted(FIXER_REGISTRY)


_RESOURCE = {
    "s3_block_public_access": "mscan-demo-cov",
    "s3_enable_versioning": "mscan-demo-cov",
    "s3_enable_default_encryption": "mscan-demo-cov",
    "s3_enforce_tls_policy": "mscan-demo-cov",
    "cloudtrail_start_logging": "mscan-demo-trail",
    "cloudtrail_enable_log_validation": "mscan-demo-trail",
    "iam_password_policy_update": "account",
    "rds_enable_backup_retention": "mscan-demo-db",
    "rds_disable_public_access": "mscan-demo-db",
    "ebs_enable_default_encryption": "ebs-default/us-east-1",
}


@mock_aws
def test_remediator_policy_covers_every_fixer_call(recorder, db, monkeypatch) -> None:
    import mscan.remediation.fixers._base as fbase
    from mscan.remediation.fixers import FIXER_REGISTRY

    _make_world()
    sg_id = boto3.client("ec2", region_name="us-east-1").describe_security_groups(
        Filters=[{"Name": "group-name", "Values": ["mscan-demo-cov-sg"]}]
    )["SecurityGroups"][0]["GroupId"]
    resources = {**_RESOURCE, "sg_revoke_open_admin_ports": sg_id}
    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)
    recorder.clear()  # drop the calls made while building the world

    unexercised: list[str] = []
    for fixer_id, cls in sorted(FIXER_REGISTRY.items()):
        finding = NS(resource_id=resources[fixer_id], region="us-east-1")
        fixer = cls(finding)
        for step in ("plan_diff", "snapshot_current", "apply", "verify"):
            try:
                result = getattr(fixer, step)()
                snap = result if step == "snapshot_current" else None
            except Exception:  # noqa: BLE001
                unexercised.append(f"{fixer_id}.{step}")
                continue
            if snap is not None:
                snapshot = snap
        try:
            fixer.rollback(snapshot)
        except Exception:  # noqa: BLE001
            unexercised.append(f"{fixer_id}.rollback")

    allowed = _allowed("remediator_policy.json")
    missing = sorted(a for a in recorder if a not in allowed)
    assert not missing, f"remediator_policy.json is missing: {missing}"
    # every step must have run under moto, or the coverage claim is hollow
    assert not unexercised, unexercised


def test_permission_boundary_allows_what_the_remediator_policy_allows() -> None:
    boundary = _allowed("permission_boundary.json")
    assert _allowed("remediator_policy.json") <= boundary


def test_policy_files_are_valid_and_have_no_wildcard_actions() -> None:
    for name in (
        "scanner_policy.json",
        "remediator_policy.json",
        "permission_boundary.json",
    ):
        policy = json.loads((IAM_DIR / name).read_text())
        assert policy["Version"] == "2012-10-17"
        for st in policy["Statement"]:
            for action in st.get("Action", []) + st.get("NotAction", []):
                assert "*" not in action, f"{name}: {action}"
