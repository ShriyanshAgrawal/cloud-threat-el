"""The IAM policy files must allow the API calls the code makes, and nothing more.

Calls are recorded under moto and mapped to IAM action names. A call missing from the
policy would fail on a real account, where moto does not enforce IAM.
"""

from __future__ import annotations

import fnmatch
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


def _run_fixer(cls, resource_id: str) -> list[str]:
    """Run every step of one fixer under moto. Returns the steps that raised."""
    fixer = cls(NS(resource_id=resource_id, region="us-east-1"))
    failed: list[str] = []
    snapshot: dict = {}
    for step in ("plan_diff", "snapshot_current", "apply", "verify"):
        try:
            result = getattr(fixer, step)()
        except Exception:  # noqa: BLE001
            failed.append(step)
            continue
        if step == "snapshot_current":
            snapshot = result
    try:
        fixer.rollback(snapshot)
    except Exception:  # noqa: BLE001
        failed.append("rollback")
    return failed


def _calls_per_fixer(recorder, monkeypatch) -> dict[str, set[str]]:
    import mscan.remediation.fixers._base as fbase
    from mscan.remediation.fixers import FIXER_REGISTRY

    _make_world()
    sg_id = boto3.client("ec2", region_name="us-east-1").describe_security_groups(
        Filters=[{"Name": "group-name", "Values": ["mscan-demo-cov-sg"]}]
    )["SecurityGroups"][0]["GroupId"]
    resources = {**_RESOURCE, "sg_revoke_open_admin_ports": sg_id}
    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)

    calls: dict[str, set[str]] = {}
    for fixer_id, cls in sorted(FIXER_REGISTRY.items()):
        recorder.clear()
        failed = _run_fixer(cls, resources[fixer_id])
        # every step must run under moto, or the coverage claim is hollow
        assert not failed, f"{fixer_id}: {failed}"
        calls[fixer_id] = set(recorder)
    return calls


# --- Real-AWS scope: S3 demo buckets, demo security groups, EBS default encryption --

ACCOUNT = "283912199541"
S3_ACTIONS = {
    "s3:PutBucketPublicAccessBlock",
    "s3:PutBucketVersioning",
    "s3:PutEncryptionConfiguration",
    "s3:PutBucketPolicy",
    "s3:DeleteBucketPolicy",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketVersioning",
    "s3:GetEncryptionConfiguration",
    "s3:GetBucketPolicy",
}
SG_WRITE = {"ec2:RevokeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupIngress"}
EBS_ACTIONS = {
    "ec2:GetEbsEncryptionByDefault",
    "ec2:EnableEbsEncryptionByDefault",
    "ec2:DisableEbsEncryptionByDefault",
}
ALL_ACTIONS = S3_ACTIONS | SG_WRITE | EBS_ACTIONS | {"ec2:DescribeSecurityGroups"}
DEMO_BUCKET_ARN = "arn:aws:s3:::mscan-demo-*"
SG_ARN = f"arn:aws:ec2:ap-south-1:{ACCOUNT}:security-group/sg-0123456789abcdef0"
DEMO_TAG = {"aws:ResourceTag/Name": "mscan-demo-sg"}
PROD_TAG = {"aws:ResourceTag/Name": "prod-web"}


def _as_list(value) -> list[str]:
    return [value] if isinstance(value, str) else list(value or [])


def _matches(patterns, value: str) -> bool:
    return any(fnmatch.fnmatchcase(value, p) for p in _as_list(patterns))


def _condition_holds(condition: dict, ctx: dict) -> bool:
    """StringLike / StringNotLike only; anything else is unsupported (fail the test)."""
    for operator, pairs in condition.items():
        for key, patterns in pairs.items():
            present = key in ctx
            if operator == "StringLike":
                if not (present and _matches(patterns, ctx[key])):
                    return False
            elif operator == "StringNotLike":
                # negated operators match when the key is absent
                if present and _matches(patterns, ctx[key]):
                    return False
            else:
                raise AssertionError(f"evaluator does not support {operator}")
    return True


def _statement_applies(st: dict, action: str, resource: str, ctx: dict) -> bool:
    if "Action" in st and not _matches(st["Action"], action):
        return False
    if "NotAction" in st and _matches(st["NotAction"], action):
        return False
    if "Resource" in st and not _matches(st["Resource"], resource):
        return False
    if "NotResource" in st and _matches(st["NotResource"], resource):
        return False
    return _condition_holds(st.get("Condition", {}), ctx)


def _decision(policy: dict, action: str, resource: str, ctx: dict | None = None) -> str:
    """'deny' (explicit), 'allow' or 'implicit-deny', per IAM evaluation rules."""
    ctx = ctx or {}
    applies = [
        s for s in policy["Statement"] if _statement_applies(s, action, resource, ctx)
    ]
    if any(s["Effect"] == "Deny" for s in applies):
        return "deny"
    return "allow" if any(s["Effect"] == "Allow" for s in applies) else "implicit-deny"


def _effective_allow(action: str, resource: str, ctx: dict | None = None) -> bool:
    """Allowed only if the role policy AND the permission boundary both allow it."""
    policy = json.loads((IAM_DIR / "remediator_policy.json").read_text())
    boundary = json.loads((IAM_DIR / "permission_boundary.json").read_text())
    return (
        _decision(policy, action, resource, ctx) == "allow"
        and _decision(boundary, action, resource, ctx) == "allow"
    )


PROBE = (
    ("*", {}),
    ("arn:aws:s3:::mscan-demo-cov", {}),
    (f"arn:aws:rds:us-east-1:{ACCOUNT}:db:mscan-demo-db", {}),
    (f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/mscan-demo-trail", {}),
    (SG_ARN, DEMO_TAG),
)

S3_FIXERS = {
    "s3_block_public_access",
    "s3_enable_versioning",
    "s3_enable_default_encryption",
    "s3_enforce_tls_policy",
}
AWS_FIXERS = S3_FIXERS | {"sg_revoke_open_admin_ports", "ebs_enable_default_encryption"}


def _where(fixer_id: str) -> tuple[str, dict]:
    """The resource ARN and tags each enabled fixer acts on."""
    if fixer_id in S3_FIXERS:
        return "arn:aws:s3:::mscan-demo-cov", {}
    if fixer_id == "sg_revoke_open_admin_ports":
        return SG_ARN, DEMO_TAG
    return "*", {}  # EBS default encryption is an account setting


@mock_aws
def test_enabled_fixers_are_allowed_and_every_other_fixer_is_denied(
    recorder, db, monkeypatch
) -> None:
    from mscan.core.config import Settings
    from mscan.remediation.fixers import FIXER_REGISTRY

    assert set(Settings(_env_file=None).enabled_fixers) == AWS_FIXERS
    assert AWS_FIXERS < set(FIXER_REGISTRY)
    calls = _calls_per_fixer(recorder, monkeypatch)
    for fixer_id, actions in calls.items():
        assert actions, f"{fixer_id} made no AWS calls; test proves nothing"
        if fixer_id in AWS_FIXERS:
            resource, ctx = _where(fixer_id)
            blocked = sorted(
                a for a in actions if not _effective_allow(a, resource, ctx)
            )
            assert not blocked, f"{fixer_id} needs {blocked}"
        else:
            leaked = sorted(
                a for a in actions if any(_effective_allow(a, r, c) for r, c in PROBE)
            )
            assert not leaked, f"{fixer_id} would still be allowed: {leaked}"


def test_remediator_policy_is_exactly_the_approved_scope() -> None:
    assert _allowed("remediator_policy.json") == ALL_ACTIONS
    assert _allowed("permission_boundary.json") == ALL_ACTIONS
    policy = json.loads((IAM_DIR / "remediator_policy.json").read_text())
    for st in policy["Statement"]:
        actions = set(_as_list(st["Action"]))
        if actions & S3_ACTIONS:
            assert _as_list(st["Resource"]) == [DEMO_BUCKET_ARN]
        if actions & SG_WRITE:
            assert st["Condition"] == {
                "StringLike": {"aws:ResourceTag/Name": "mscan-demo-*"}
            }


@pytest.mark.parametrize(
    "action",
    [
        "cloudtrail:StartLogging",
        "cloudtrail:StopLogging",
        "cloudtrail:UpdateTrail",
        "rds:ModifyDBInstance",
        "iam:UpdateAccountPasswordPolicy",
        "iam:DeleteAccountPasswordPolicy",
        "iam:CreateUser",
        "sts:AssumeRole",
        "s3:DeleteBucket",
        "s3:PutObject",
        "s3:PutBucketAcl",
        "ec2:DeleteSecurityGroup",
        "ec2:CreateSecurityGroup",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:ModifyInstanceAttribute",
        "ec2:RunInstances",
        "ec2:TerminateInstances",
        "ec2:CreateTags",
    ],
)
def test_unlisted_actions_are_explicitly_denied(action) -> None:
    for resource, ctx in PROBE:
        assert not _effective_allow(action, resource, ctx)
    boundary = json.loads((IAM_DIR / "permission_boundary.json").read_text())
    assert _decision(boundary, action, "*") == "deny", "boundary must deny explicitly"


@pytest.mark.parametrize("action", sorted(S3_ACTIONS))
def test_s3_actions_only_on_demo_buckets(action) -> None:
    assert _effective_allow(action, "arn:aws:s3:::mscan-demo-bucket-1")
    for other in ("arn:aws:s3:::prod-data", "arn:aws:s3:::my-mscan-demo-x", "*"):
        assert not _effective_allow(action, other), other
    boundary = json.loads((IAM_DIR / "permission_boundary.json").read_text())
    assert _decision(boundary, action, "arn:aws:s3:::prod-data") == "deny"


@pytest.mark.parametrize("action", sorted(SG_WRITE))
def test_security_group_changes_only_on_demo_tagged_groups(action) -> None:
    assert _effective_allow(action, SG_ARN, DEMO_TAG)
    assert not _effective_allow(action, SG_ARN, PROD_TAG)
    assert not _effective_allow(action, SG_ARN, {})  # untagged
    other_account = "arn:aws:ec2:ap-south-1:111122223333:security-group/sg-1"
    assert not _effective_allow(action, other_account, DEMO_TAG)
    boundary = json.loads((IAM_DIR / "permission_boundary.json").read_text())
    assert _decision(boundary, action, SG_ARN, PROD_TAG) == "deny"
    assert _decision(boundary, action, SG_ARN, {}) == "deny"


def test_describe_security_groups_and_ebs_settings_are_allowed() -> None:
    for action in {"ec2:DescribeSecurityGroups"} | EBS_ACTIONS:
        assert _effective_allow(action, "*")


def test_trust_policy_allows_only_the_scanner_user_with_mfa() -> None:
    trust = json.loads((IAM_DIR / "remediator_trust_policy.json").read_text())
    [st] = trust["Statement"]
    assert st["Effect"] == "Allow" and st["Action"] == "sts:AssumeRole"
    assert st["Principal"] == {"AWS": f"arn:aws:iam::{ACCOUNT}:user/mscan-scanner"}
    assert st["Condition"] == {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


def test_scanner_may_only_assume_the_remediator_role_with_mfa() -> None:
    doc = json.loads((IAM_DIR / "scanner_assume_remediator_policy.json").read_text())
    [st] = doc["Statement"]
    assert st["Effect"] == "Allow"
    assert _as_list(st["Action"]) == ["sts:AssumeRole"]
    assert _as_list(st["Resource"]) == [f"arn:aws:iam::{ACCOUNT}:role/mscan-remediator"]
    assert st["Condition"] == {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


def test_no_placeholders_left_in_policy_files() -> None:
    for path in IAM_DIR.glob("*.json"):
        assert "<" not in path.read_text(), f"{path.name} still has a placeholder"


def test_permission_boundary_allows_what_the_remediator_policy_allows() -> None:
    boundary = _allowed("permission_boundary.json")
    assert _allowed("remediator_policy.json") <= boundary


def test_policy_files_are_valid_and_have_no_wildcard_actions() -> None:
    for name in (
        "scanner_policy.json",
        "remediator_policy.json",
        "permission_boundary.json",
        "remediator_trust_policy.json",
        "scanner_assume_remediator_policy.json",
    ):
        policy = json.loads((IAM_DIR / name).read_text())
        assert policy["Version"] == "2012-10-17"
        for st in policy["Statement"]:
            for action in _as_list(st.get("Action")) + _as_list(st.get("NotAction")):
                assert "*" not in action, f"{name}: {action}"
