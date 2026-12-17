"""Real-AWS remediation is limited to AWS_ENABLED_FIXERS; moto allows all 11 fixers."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import boto3
import botocore.client
import pytest
from botocore.stub import Stubber
from flask import Flask
from moto import mock_aws

import mscan.core.session as sess
import mscan.db.repo as repo
from mscan.core.config import Settings
from mscan.core.errors import FixerNotEnabledError
from mscan.remediation.fixers import FIXER_REGISTRY
from mscan.remediation.planner import NOT_ENABLED_REASON, ensure_fixer_enabled

ROLE = "arn:aws:iam::283912199541:role/mscan-remediator"
REMEDIATOR_KEY = "ASIAREMEDIATOR000001"
S3_FIXERS = {
    "s3_block_public_access",
    "s3_enable_versioning",
    "s3_enable_default_encryption",
    "s3_enforce_tls_policy",
}
AWS_FIXERS = S3_FIXERS | {"sg_revoke_open_admin_ports", "ebs_enable_default_encryption"}


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setattr(sess.settings, "demo_backend", "aws")
    monkeypatch.setattr(sess.settings, "remediator_role_arn", ROLE)
    monkeypatch.setattr(
        sess.settings, "mfa_serial_number", "arn:aws:iam::283912199541:mfa/phone"
    )
    monkeypatch.setattr(sess.settings, "regions", "us-east-1")
    monkeypatch.setattr(sess.settings, "aws_profile", None)
    monkeypatch.setattr(sess, "_scanner_identity", {})
    sess.end_remediator_session()
    yield
    sess.end_remediator_session()


@pytest.fixture
def s3_only(monkeypatch):
    """Scope narrowed to S3, so a security-group fixer is out of scope."""
    monkeypatch.setattr(
        sess.settings, "aws_enabled_fixers", ",".join(sorted(S3_FIXERS))
    )


@pytest.fixture
def signed(monkeypatch):
    calls: list[tuple[str, str]] = []
    original = botocore.client.BaseClient._make_api_call

    def record(self, operation_name, api_params):
        creds = self._request_signer._credentials
        key = creds.get_frozen_credentials().access_key if creds else ""
        calls.append((operation_name, key))
        return original(self, operation_name, api_params)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", record)
    return calls


def _start_remediator(monkeypatch) -> None:
    sts = boto3.client("sts", region_name="us-east-1")
    stub = Stubber(sts)
    stub.add_response(
        "assume_role",
        {
            "Credentials": {
                "AccessKeyId": REMEDIATOR_KEY,
                "SecretAccessKey": "remediator-secret",
                "SessionToken": "remediator-token",
                "Expiration": datetime.now(UTC) + timedelta(hours=1),
            },
            "AssumedRoleUser": {
                "AssumedRoleId": "AROAEXAMPLE0000000001:mscan-remediator",
                "Arn": "arn:aws:sts::283912199541:assumed-role/mscan-remediator/x",
            },
        },
    )
    monkeypatch.setattr(sess, "_sts_client", lambda source: sts)
    with stub:
        sess.start_remediator_session("123456")


def _world() -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-sc")
    ec2 = boto3.client("ec2", region_name="us-east-1")
    gid = ec2.create_security_group(GroupName="mscan-demo-sc", Description="x")[
        "GroupId"
    ]
    ec2.authorize_security_group_ingress(
        GroupId=gid,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )


def _finding(scan_id: str, check_id: str, name: str):
    return next(
        f
        for f in repo.get_findings(scan_id, status="FAIL")
        if f.check_id == check_id
        and ((f.evidence or {}).get("resource_name") or f.resource_id) == name
    )


def _scan():
    from mscan.core.orchestrator import run_scan

    return run_scan(services=["ec2", "s3"], regions=["us-east-1"])


def _events() -> list[tuple[str, dict]]:
    return [(r.event_type, r.details) for r in repo.get_audit_log()]


# --- configuration -----------------------------------------------------------------


def test_default_aws_scope_is_s3_security_groups_and_ebs() -> None:
    assert set(Settings(_env_file=None).enabled_fixers) == AWS_FIXERS
    assert AWS_FIXERS < set(FIXER_REGISTRY) and len(FIXER_REGISTRY) == 11


def test_aws_enabled_fixers_is_configurable(monkeypatch) -> None:
    monkeypatch.setenv("AWS_ENABLED_FIXERS", "s3_enable_versioning, ")
    assert Settings(_env_file=None).enabled_fixers == ("s3_enable_versioning",)


def test_moto_mode_allows_all_eleven_fixers(monkeypatch) -> None:
    monkeypatch.setattr(sess.settings, "demo_backend", "moto")
    for fixer_id in FIXER_REGISTRY:
        ensure_fixer_enabled(fixer_id, "Finding", "f", "PLAN_BLOCKED", "t")
    assert repo.get_audit_log() == []


def test_aws_mode_rejects_every_non_s3_fixer(aws) -> None:
    for fixer_id in sorted(set(FIXER_REGISTRY) - AWS_FIXERS):
        with pytest.raises(FixerNotEnabledError, match="not enabled"):
            ensure_fixer_enabled(fixer_id, "Finding", "f", "PLAN_BLOCKED", "t")
    for fixer_id in AWS_FIXERS:
        ensure_fixer_enabled(fixer_id, "Finding", "f", "PLAN_BLOCKED", "t")


# --- planning ----------------------------------------------------------------------


@mock_aws
def test_out_of_scope_planning_is_blocked_before_any_aws_call(
    aws, s3_only, signed, monkeypatch
) -> None:
    from mscan.remediation.planner import create_plan

    _world()
    scan = _scan()
    finding = _finding(scan.scan_id, "ec2.sg_no_open_ssh", "mscan-demo-sc")
    _start_remediator(monkeypatch)
    signed.clear()

    with pytest.raises(FixerNotEnabledError):
        create_plan(finding.id, created_by="alice")

    assert signed == [], "no AWS call at all, in particular no DescribeSecurityGroups"
    assert repo.list_plans() == []
    blocked = [d for e, d in _events() if e == "Finding.PLAN_BLOCKED"]
    assert blocked == [
        {"fixer_id": "sg_revoke_open_admin_ports", "reason": NOT_ENABLED_REASON}
    ]


@mock_aws
def test_aws_s3_planning_still_uses_the_remediator_session(
    aws, signed, monkeypatch
) -> None:
    from mscan.remediation.planner import create_plan

    _world()
    scan = _scan()
    finding = _finding(scan.scan_id, "s3.versioning", "mscan-demo-sc")
    _start_remediator(monkeypatch)
    signed.clear()

    plan = create_plan(finding.id)
    assert plan.state == "PENDING_APPROVAL"
    assert ("GetBucketVersioning", REMEDIATOR_KEY) in signed


@mock_aws
def test_scanning_keeps_using_the_scanner_identity(aws, signed, monkeypatch) -> None:
    _world()
    _start_remediator(monkeypatch)
    signed.clear()
    _scan()
    sg_keys = {key for op, key in signed if op == "DescribeSecurityGroups"}
    assert sg_keys and REMEDIATOR_KEY not in sg_keys


@mock_aws
def test_moto_security_group_planning_still_works(monkeypatch) -> None:
    import mscan.remediation.fixers._base as fbase
    import mscan.remediation.tag_guard as tag_guard
    from mscan.remediation.planner import create_plan

    _world()
    local = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr("mscan.core.orchestrator.get_scanner_session", lambda: local)
    scan = _scan()
    finding = _finding(scan.scan_id, "ec2.sg_no_open_ssh", "mscan-demo-sc")

    monkeypatch.setattr(sess.settings, "demo_backend", "moto")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: local)
    # tags are read through the moto *server* in moto mode; not running here
    monkeypatch.setattr(tag_guard, "live_tags", lambda finding: {})
    plan = create_plan(finding.id)
    assert plan.fixer_id == "sg_revoke_open_admin_ports"
    assert plan.diff["before"]["open_admin_rules"]


# --- API and executor --------------------------------------------------------------


@mock_aws
def test_api_returns_a_clear_unsupported_fixer_error(aws, s3_only, monkeypatch) -> None:
    from mscan.api.app import bp

    monkeypatch.setattr(sess.settings, "fixture_dir", None)
    _world()
    scan = _scan()
    finding = _finding(scan.scan_id, "ec2.sg_no_open_ssh", "mscan-demo-sc")
    _start_remediator(monkeypatch)
    app = Flask(__name__)
    app.register_blueprint(bp)

    body = (
        app.test_client()
        .post("/api/remediation/plan", json={"finding_ids": [finding.id]})
        .get_json()
    )
    assert body["plans"] == []
    [error] = body["errors"]
    assert error["code"] == "fixer_not_enabled"
    assert NOT_ENABLED_REASON in error["error"]


@mock_aws
def test_executor_refuses_an_out_of_scope_plan_on_aws(
    aws, s3_only, signed, monkeypatch
) -> None:
    """Defence in depth: a security-group plan made in moto mode cannot run on AWS."""
    import mscan.remediation.fixers._base as fbase
    import mscan.remediation.tag_guard as tag_guard
    from mscan.api.app import bp
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.planner import create_plan

    monkeypatch.setattr(sess.settings, "fixture_dir", None)
    _world()
    scan = _scan()
    finding = _finding(scan.scan_id, "ec2.sg_no_open_ssh", "mscan-demo-sc")
    local = boto3.Session(region_name="us-east-1")
    with monkeypatch.context() as m:
        m.setattr(sess.settings, "demo_backend", "moto")
        m.setattr(fbase, "get_remediator_session", lambda: local)
        m.setattr(tag_guard, "live_tags", lambda finding: {})
        plan = create_plan(finding.id)
        approve_plan(plan.id, "alice", "ok", impact_acknowledged=True)
    _start_remediator(monkeypatch)
    signed.clear()

    app = Flask(__name__)
    app.register_blueprint(bp)
    res = app.test_client().post(f"/api/remediation/{plan.id}/execute", json={})
    assert res.status_code == 403
    assert res.get_json()["status"] == "fixer_not_enabled"
    assert signed == []
    assert repo.get_plan(plan.id).state == "APPROVED"
    assert "RemediationPlan.BLOCKED_NOT_ENABLED" in [e for e, _ in _events()]


# --- IAM check regression ------------------------------------------------------------


@mock_aws
def test_star_star_check_reads_arn_from_list_policies() -> None:
    from mscan.core.orchestrator import _load_checks
    from mscan.core.registry import CheckContext, registry

    _load_checks()
    iam = boto3.client("iam", region_name="us-east-1")

    def policy(name: str, action: str) -> str:
        doc = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
        }
        return iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(doc))[
            "Policy"
        ]["Arn"]

    admin, scoped = policy("admin-all", "*"), policy("read-s3", "s3:GetObject")
    meta = next(
        m for m in registry.list_checks() if m.check_id == "iam.no_star_star_policy"
    )
    ctx = CheckContext(
        session=boto3.Session(region_name="us-east-1"), region="us-east-1"
    )
    results = {
        r.resource_id: r.status.value for r in registry.run_check(meta, ctx, "s")
    }
    assert results == {admin: "FAIL", scoped: "PASS"}  # no ERROR, no 'unknown'


# --- security groups and EBS are now in the AWS scope --------------------------------


@mock_aws
def test_aws_security_group_planning_uses_the_remediator_session(
    aws, signed, monkeypatch
) -> None:
    from mscan.remediation.planner import create_plan

    _world()
    scan = _scan()
    finding = _finding(scan.scan_id, "ec2.sg_no_open_ssh", "mscan-demo-sc")
    _start_remediator(monkeypatch)
    signed.clear()
    plan = create_plan(finding.id)
    assert plan.fixer_id == "sg_revoke_open_admin_ports"
    assert plan.diff["before"]["open_admin_rules"]
    assert ("DescribeSecurityGroups", REMEDIATOR_KEY) in signed


@mock_aws
def test_aws_security_group_outside_the_demo_prefix_is_refused(
    aws, signed, monkeypatch
) -> None:
    """The prefix rule still applies: a non-demo group is never changed."""
    import mscan.remediation.executor as ex
    from mscan.core.errors import SafetyError
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.planner import create_plan

    ec2 = boto3.client("ec2", region_name="us-east-1")
    gid = ec2.create_security_group(GroupName="prod-web", Description="x")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=gid,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    monkeypatch.setattr(ex.settings, "allowed_resource_prefixes", "mscan-demo-")
    scan = _scan()
    finding = _finding(scan.scan_id, "ec2.sg_no_open_ssh", "prod-web")
    _start_remediator(monkeypatch)
    plan = create_plan(finding.id)
    approve_plan(plan.id, "alice", "ok", impact_acknowledged=True)
    with pytest.raises(SafetyError, match="allowed prefixes"):
        ex.execute_plan(plan.id)
    rules = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
    assert rules["IpPermissions"], "the open rule must still be there"


@mock_aws
def test_aws_ebs_planning_is_in_scope(aws, monkeypatch) -> None:
    from mscan.core.orchestrator import run_scan
    from mscan.remediation.planner import create_plan

    scan = run_scan(services=["ec2"], regions=["us-east-1"])
    finding = next(
        f
        for f in repo.get_findings(scan.scan_id, status="FAIL")
        if f.check_id == "ec2.ebs_default_encryption"
    )
    _start_remediator(monkeypatch)
    plan = create_plan(finding.id)
    assert plan.fixer_id == "ebs_enable_default_encryption" and plan.risk_tier == 2
