"""The SG fixer emits a real Terraform snippet, not just a comment."""

from __future__ import annotations

from types import SimpleNamespace as NS

import boto3
import pytest
from moto import mock_aws

from mscan.remediation.fixers.ec2_fixers import SGRevokeOpenAdminPorts

WORLD = [{"CidrIp": "0.0.0.0/0"}]


@pytest.fixture(autouse=True)
def _session(monkeypatch):
    import mscan.remediation.fixers._base as fbase

    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)


def _fixer(ports: list[tuple[int, int]]) -> tuple[SGRevokeOpenAdminPorts, str]:
    ec2 = boto3.client("ec2", region_name="us-east-1")
    gid = ec2.create_security_group(GroupName="mscan-demo-tf", Description="x")[
        "GroupId"
    ]
    ec2.authorize_security_group_ingress(
        GroupId=gid,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": a, "ToPort": b, "IpRanges": WORLD}
            for a, b in ports
        ],
    )
    finding = NS(resource_id=gid, region="us-east-1")
    return SGRevokeOpenAdminPorts(finding), gid


@mock_aws
def test_snippet_has_restricted_rule_for_the_open_port_only() -> None:
    fixer, gid = _fixer([(22, 22)])
    fixer.plan_diff()
    hcl = fixer.to_terraform()
    assert 'resource "aws_vpc_security_group_ingress_rule"' in hcl
    assert f'security_group_id = "{gid}"' in hcl
    assert "from_port         = 22" in hcl and "3389" not in hcl
    assert "cidr_ipv4         = var.admin_cidr" in hcl
    assert 'variable "admin_cidr"' in hcl
    # the note to remove the open rule, naming what to look for
    assert "delete it from your Terraform" in hcl and "0.0.0.0/0" in hcl


@mock_aws
def test_wide_range_rule_yields_one_restricted_rule_per_admin_port() -> None:
    fixer, _ = _fixer([(0, 65535)])
    fixer.plan_diff()
    hcl = fixer.to_terraform()
    assert "from_port         = 22" in hcl and "from_port         = 3389" in hcl
    assert hcl.count('aws_vpc_security_group_ingress_rule" "') == 2


@mock_aws
def test_without_a_plan_it_covers_both_admin_ports() -> None:
    fixer, _ = _fixer([(22, 22)])
    hcl = fixer.to_terraform()  # plan_diff not run: no AWS call, both ports named
    assert "from_port         = 22" in hcl and "from_port         = 3389" in hcl


@mock_aws
def test_code_blocks_are_balanced() -> None:
    fixer, _ = _fixer([(3389, 3389)])
    fixer.plan_diff()
    code = "\n".join(
        line for line in fixer.to_terraform().splitlines() if not line.startswith("#")
    )
    assert code.count("{") == code.count("}")
    assert "from_port         = 3389" in code
