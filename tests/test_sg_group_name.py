"""Security-group findings store the real GroupName; remediation checks it live.

Regression for sg-05288e5b0d3bff5ce: GroupName "mscan", Name tag
"mscan-demo-open-sg-ssh". The console's "Name" column shows the tag, so the group
looked like a demo group, but its GroupName (what the prefix rule checks) is "mscan".
"""

from __future__ import annotations

import boto3
import botocore.client
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

import mscan.core.session as sess
import mscan.db.repo as repo
from mscan.core.errors import SafetyError

SSH_OPEN = [
    {
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
]


@pytest.fixture
def aws(tmp_path, monkeypatch):
    """AWS mode against moto, remediator session supplied directly (no MFA here)."""
    import mscan.remediation.executor as ex
    import mscan.remediation.fixers._base as fbase
    import mscan.remediation.snapshot as snap

    monkeypatch.setattr(sess.settings, "demo_backend", "aws")
    monkeypatch.setattr(sess.settings, "aws_profile", None)
    monkeypatch.setattr(sess.settings, "regions", "us-east-1")
    monkeypatch.setattr(sess, "_scanner_identity", {})
    monkeypatch.setattr(ex.settings, "allowed_resource_prefixes", "mscan-demo-")
    monkeypatch.setattr(snap, "SNAPSHOT_DIR", tmp_path / "snapshots")
    local = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: local)


def _group(name: str, name_tag: str | None = None) -> str:
    ec2 = boto3.client("ec2", region_name="us-east-1")
    kwargs = {"GroupName": name, "Description": "x"}
    if name_tag:
        kwargs["TagSpecifications"] = [
            {
                "ResourceType": "security-group",
                "Tags": [{"Key": "Name", "Value": name_tag}],
            }
        ]
    gid = ec2.create_security_group(**kwargs)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=SSH_OPEN)
    return gid


def _ssh_finding(gid: str):
    from mscan.core.orchestrator import run_scan

    scan = run_scan(services=["ec2"], regions=["us-east-1"])
    return next(
        f
        for f in repo.get_findings(scan.scan_id)
        if f.check_id == "ec2.sg_no_open_ssh" and f.resource_id == gid
    )


def _approved_plan(finding_id: str) -> str:
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.planner import create_plan

    plan = create_plan(finding_id)
    approve_plan(plan.id, "alice", "ok", impact_acknowledged=True)
    return plan.id


def _rules(gid: str) -> list:
    ec2 = boto3.client("ec2", region_name="us-east-1")
    return ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0][
        "IpPermissions"
    ]


@mock_aws
def test_evidence_stores_the_group_name_not_the_name_tag(aws) -> None:
    gid = _group("mscan", name_tag="mscan-demo-open-sg-ssh")
    finding = _ssh_finding(gid)
    assert finding.resource_id == gid
    assert finding.evidence["group_id"] == gid
    assert finding.evidence["resource_name"] == "mscan"  # the real GroupName


@mock_aws
def test_tag_that_looks_like_a_demo_name_does_not_pass_the_prefix_rule(aws) -> None:
    from mscan.remediation.executor import execute_plan

    gid = _group("mscan", name_tag="mscan-demo-open-sg-ssh")
    plan_id = _approved_plan(_ssh_finding(gid).id)
    with pytest.raises(SafetyError, match="allowed prefixes"):
        execute_plan(plan_id)
    assert _rules(gid), "the open rule must be untouched"
    assert repo.get_plan(plan_id).state == "APPROVED"


@mock_aws
def test_real_demo_group_is_validated_live_and_fixed(aws) -> None:
    from mscan.remediation.executor import execute_plan

    gid = _group("mscan-demo-open-sg-ssh", name_tag="mscan-demo-open-sg-ssh")
    finding = _ssh_finding(gid)
    assert finding.evidence["resource_name"] == "mscan-demo-open-sg-ssh"
    plan = execute_plan(_approved_plan(finding.id))
    assert plan.state == "EXECUTED"
    assert _rules(gid) == []


@mock_aws
def test_forged_stored_name_is_rejected_by_the_live_check(aws) -> None:
    """A finding whose stored name says mscan-demo-* cannot vouch for a prod group."""
    from mscan.db.models import CheckResultRow
    from mscan.remediation.executor import execute_plan

    gid = _group("prod-web")
    finding = _ssh_finding(gid)
    with repo._session() as s:
        row = s.get(CheckResultRow, finding.id)
        row.evidence = {**row.evidence, "resource_name": "mscan-demo-forged"}
        s.commit()
    plan_id = _approved_plan(finding.id)
    with pytest.raises(SafetyError, match="named 'prod-web' in AWS"):
        execute_plan(plan_id)
    assert _rules(gid)


@mock_aws
def test_live_name_lookup_failure_refuses(aws, monkeypatch) -> None:
    from mscan.remediation.executor import execute_plan

    gid = _group("mscan-demo-sg-x")
    plan_id = _approved_plan(_ssh_finding(gid).id)
    original = botocore.client.BaseClient._make_api_call

    def deny(self, operation_name, api_params):
        if operation_name == "DescribeSecurityGroups":
            raise ClientError(
                {"Error": {"Code": "UnauthorizedOperation"}}, operation_name
            )
        return original(self, operation_name, api_params)

    with monkeypatch.context() as m:
        m.setattr(botocore.client.BaseClient, "_make_api_call", deny)
        with pytest.raises(SafetyError, match="Cannot read the name"):
            execute_plan(plan_id)
    assert repo.get_plan(plan_id).state == "APPROVED"
    assert _rules(gid), "nothing was changed"
