"""Scanning always runs as the read-only scanner, never as the MFA-backed remediator."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3
import botocore.client
import pytest
from botocore.stub import Stubber
from moto import mock_aws

import mscan.core.session as sess
import mscan.db.repo as repo
import mscan.remediation.fixers._base as fbase
from mscan.core.errors import MfaRequiredError, ScannerIdentityError

ROLE = "arn:aws:iam::283912199541:role/mscan-remediator"
REMEDIATOR_KEY = "ASIAREMEDIATOR000001"


@pytest.fixture
def aws(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'id.db'}")
    repo._engine = None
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
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


@pytest.fixture
def signed(monkeypatch):
    """(operation, access key id) for every AWS call made."""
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
    """An active MFA-backed remediator session, with STS stubbed."""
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
    assert sess.remediator_status()["active"]


def _world() -> str:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-id")
    return boto3.client("ec2", region_name="us-east-1").create_security_group(
        GroupName="mscan-demo-id", Description="x"
    )["GroupId"]


@mock_aws
def test_ec2_and_s3_scans_use_scanner_credentials_with_remediator_active(
    aws, signed, monkeypatch
) -> None:
    from mscan.core.orchestrator import run_scan

    _world()
    _start_remediator(monkeypatch)
    scanner_key = (
        sess.get_scanner_session().get_credentials().get_frozen_credentials().access_key
    )
    signed.clear()
    scan = run_scan(services=["ec2", "s3"], regions=["us-east-1"])

    assert scan.errors == 0
    ops = {op for op, _ in signed}
    assert {"DescribeSecurityGroups", "ListBuckets", "GetPublicAccessBlock"} <= ops
    assert {key for _, key in signed} == {scanner_key}
    assert REMEDIATOR_KEY not in {key for _, key in signed}


@mock_aws
def test_scanning_and_rescans_never_need_mfa_or_the_remediator(
    aws, signed, monkeypatch
) -> None:
    from types import SimpleNamespace as NS

    from mscan.core.orchestrator import run_scan
    from mscan.drift.trigger import process_events
    from mscan.remediation.tag_guard import live_tags

    def forbidden(*args, **kwargs):
        raise AssertionError("scanner path touched the remediator session")

    for target in (sess, fbase):
        monkeypatch.setattr(target, "get_remediator_session", forbidden)
    monkeypatch.setattr(sess, "start_remediator_session", forbidden)

    gid = _world()
    scan = run_scan(services=["ec2", "s3"], regions=["us-east-1"])
    assert scan.total > 0 and scan.errors == 0
    live_tags(NS(id="f", service="ec2", resource_id=gid, region="us-east-1"))
    process_events(
        [
            {
                "event": "AuthorizeSecurityGroupIngress",
                "event_id": "e1",
                "username": "mallory",
                "event_time": datetime.now(UTC).isoformat(),
                "aws_region": "us-east-1",
                "request_parameters": {"groupId": gid},
            }
        ]
    )
    assert sess.remediator_status()["active"] is False


@mock_aws
def test_scan_refuses_to_run_as_the_remediator_role(aws, signed, monkeypatch) -> None:
    """E.g. remediator credentials exported in the terminal and AWS_PROFILE empty."""
    from mscan.core.orchestrator import run_scan

    _world()
    monkeypatch.setattr(
        sess,
        "_caller_arn",
        lambda s: "arn:aws:sts::283912199541:assumed-role/mscan-remediator/cli",
    )
    signed.clear()
    with pytest.raises(ScannerIdentityError, match="remediator role"):
        run_scan(services=["ec2"], regions=["us-east-1"])
    assert "DescribeSecurityGroups" not in {op for op, _ in signed}


def test_profile_that_assumes_the_remediator_role_is_refused(
    aws, tmp_path, monkeypatch
) -> None:
    config = tmp_path / "config"
    config.write_text(
        "[profile mscan-scanner]\n"
        f"role_arn = {ROLE}\n"
        "source_profile = base\n"
        "mfa_serial = arn:aws:iam::283912199541:mfa/phone\n"
        "[profile base]\nregion = us-east-1\n"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setattr(sess.settings, "aws_profile", "mscan-scanner")

    def no_resolution(*args, **kwargs):
        raise AssertionError("credentials must not be resolved (no MFA prompt)")

    monkeypatch.setattr(sess, "_caller_arn", no_resolution)
    with pytest.raises(ScannerIdentityError, match="mscan-scanner"):
        sess.get_scanner_session()


@mock_aws
def test_identity_is_confirmed_once_per_credentials(aws, monkeypatch) -> None:
    seen: list[int] = []
    original = sess._caller_arn

    def counting(session):
        seen.append(1)
        return original(session)

    monkeypatch.setattr(sess, "_caller_arn", counting)
    sess.get_scanner_session()
    sess.get_scanner_session()
    assert len(seen) == 1


def test_moto_mode_skips_the_identity_check(monkeypatch) -> None:
    monkeypatch.setattr(sess.settings, "demo_backend", "moto")
    monkeypatch.setattr(
        sess, "_caller_arn", lambda s: pytest.fail("no identity call in moto mode")
    )
    assert sess.get_scanner_session() is not None


@mock_aws
def test_planning_and_execution_still_require_mfa(aws, tmp_path, monkeypatch) -> None:
    import mscan.remediation.snapshot as snap
    from mscan.core.orchestrator import run_scan
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.executor import execute_plan
    from mscan.remediation.planner import create_plan

    monkeypatch.setattr(snap, "SNAPSHOT_DIR", tmp_path / "snapshots")
    _world()
    scan = run_scan(services=["s3"], regions=["us-east-1"])  # no MFA needed here
    finding = next(
        f
        for f in repo.get_findings(scan.scan_id, status="FAIL")
        if f.resource_id == "mscan-demo-id" and f.check_id == "s3.versioning"
    )
    with pytest.raises(MfaRequiredError):
        create_plan(finding.id)

    _start_remediator(monkeypatch)
    monkeypatch.setattr(sess._remediator.session, "client", boto3.client)  # -> moto
    plan = create_plan(finding.id)
    approve_plan(plan.id, "alice", "ok", True)
    sess.end_remediator_session()
    with pytest.raises(MfaRequiredError):
        execute_plan(plan.id)
    assert repo.get_plan(plan.id).state == "APPROVED"
