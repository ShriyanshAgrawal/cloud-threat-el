"""The four S3 fixers fail closed: no empty snapshots, no fix or rollback without a
complete before-state, expired credentials dropped, blocked operations audited."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace as NS

import boto3
import botocore.client
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from moto import mock_aws

import mscan.db.repo as repo
import mscan.remediation.fixers._base as fbase
from mscan.core.errors import MfaRequiredError, RemediationError
from mscan.remediation.fixers._base import AwsReadError
from mscan.remediation.fixers.s3_fixers import (
    S3BlockPublicAccess,
    S3EnableDefaultEncryption,
    S3EnableVersioning,
    S3EnforceTLSPolicy,
)

BUCKET = "mscan-demo-fc"
KEEP = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "KeepMe",
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{BUCKET}/*",
        }
    ],
}
# fixer class -> the S3 read operation its snapshot depends on
READ_OP = {
    S3BlockPublicAccess: "GetPublicAccessBlock",
    S3EnableVersioning: "GetBucketVersioning",
    S3EnableDefaultEncryption: "GetBucketEncryption",
    S3EnforceTLSPolicy: "GetBucketPolicy",
}
FIXERS = list(READ_OP)


@pytest.fixture
def faults(monkeypatch):
    """{operation name: exception} injected into every boto3 call while set."""
    injected: dict[str, Exception] = {}
    original = botocore.client.BaseClient._make_api_call

    def call(self, operation_name, api_params):
        if operation_name in injected:
            raise injected[operation_name]
        return original(self, operation_name, api_params)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", call)
    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)
    return injected


def _err(code: str, op: str = "Op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "injected"}}, op)


def _fixer(cls):
    return cls(NS(resource_id=BUCKET, region="us-east-1"))


def _bucket(policy: bool = False):
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket=BUCKET)
    if policy:
        s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps(KEEP))
    return s3


# --- reads: absent vs failed ------------------------------------------------------


@mock_aws
def test_genuinely_absent_configuration_is_recorded_as_none(faults) -> None:
    _bucket()
    assert _fixer(S3BlockPublicAccess).snapshot_current() == {
        "PublicAccessBlockConfiguration": None
    }
    assert _fixer(S3EnableVersioning).snapshot_current() == {"Status": None}
    assert _fixer(S3EnforceTLSPolicy).snapshot_current() == {"Policy": None}
    faults["GetBucketEncryption"] = _err(
        "ServerSideEncryptionConfigurationNotFoundError"
    )
    enc = _fixer(S3EnableDefaultEncryption).snapshot_current()
    assert enc == {"ServerSideEncryptionConfiguration": None}
    for cls in FIXERS:  # an explicit "not configured" is a complete snapshot
        snap = (
            _fixer(cls).snapshot_current()
            if cls is not S3EnableDefaultEncryption
            else enc
        )
        assert _fixer(cls).snapshot_problem(snap) is None


@mock_aws
@pytest.mark.parametrize("cls", FIXERS, ids=lambda c: c.__name__)
@pytest.mark.parametrize(
    "error",
    [
        _err("AccessDenied"),
        _err("InternalError"),
        _err("SlowDown"),
        EndpointConnectionError(endpoint_url="https://s3.amazonaws.com"),
    ],
    ids=["AccessDenied", "InternalError", "Throttled", "Network"],
)
def test_failed_reads_raise_instead_of_returning_empty(faults, cls, error) -> None:
    _bucket()
    faults[READ_OP[cls]] = error
    fixer = _fixer(cls)
    for step in ("snapshot_current", "plan_diff", "verify"):
        with pytest.raises(AwsReadError):
            getattr(fixer, step)()


@mock_aws
@pytest.mark.parametrize("cls", FIXERS, ids=lambda c: c.__name__)
def test_expired_token_invalidates_the_remediator_session(
    faults, monkeypatch, cls
) -> None:
    _bucket()
    ended: list[bool] = []
    monkeypatch.setattr(fbase, "end_remediator_session", lambda: ended.append(True))
    faults[READ_OP[cls]] = _err("ExpiredToken")
    with pytest.raises(MfaRequiredError):
        _fixer(cls).snapshot_current()
    assert ended == [True]


@mock_aws
def test_tls_fixer_never_overwrites_a_policy_it_could_not_read(faults) -> None:
    s3 = _bucket(policy=True)
    faults["GetBucketPolicy"] = _err("AccessDenied")
    with pytest.raises(AwsReadError):
        _fixer(S3EnforceTLSPolicy).apply()
    faults.clear()
    assert json.loads(s3.get_bucket_policy(Bucket=BUCKET)["Policy"]) == KEEP


# --- snapshot validation ------------------------------------------------------------


@pytest.mark.parametrize(
    ("cls", "bad"),
    [
        (S3BlockPublicAccess, {}),
        (
            S3BlockPublicAccess,
            {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}},
        ),
        (S3EnableVersioning, {}),
        (S3EnableVersioning, {"Status": "Disabled"}),  # not a value S3 accepts
        (S3EnableDefaultEncryption, {}),
        (S3EnableDefaultEncryption, {"ServerSideEncryptionConfiguration": {}}),
        (S3EnforceTLSPolicy, {}),
        (S3EnforceTLSPolicy, {"Policy": "{not json"}),
        (S3EnforceTLSPolicy, {"Policy": "{}"}),
        (S3EnforceTLSPolicy, None),
    ],
)
def test_incomplete_snapshots_are_rejected(cls, bad) -> None:
    fixer = _fixer(cls)
    assert fixer.snapshot_problem(bad)
    with pytest.raises(RemediationError, match="incomplete snapshot"):
        fixer.rollback(bad)


# --- executor: no fix without a validated before-state, no bad rollback -------------


@pytest.fixture
def pipeline(faults, tmp_path, monkeypatch):
    import mscan.remediation.snapshot as snap

    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'fc.db'}")
    repo._engine = None
    monkeypatch.setattr(snap, "SNAPSHOT_DIR", tmp_path / "snapshots")
    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr("mscan.core.orchestrator.get_scanner_session", lambda: sess)
    monkeypatch.setattr(
        "mscan.remediation.executor.settings.allowed_resource_prefixes", "mscan-demo-"
    )
    yield faults, tmp_path / "snapshots"
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _approved_versioning_plan() -> str:
    from mscan.core.orchestrator import run_scan
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.planner import create_plan

    scan = run_scan(services=["s3"], regions=["us-east-1"])
    finding = next(
        f
        for f in repo.get_findings(scan.scan_id, status="FAIL")
        if f.resource_id == BUCKET and f.check_id == "s3.versioning"
    )
    plan = create_plan(finding.id)
    approve_plan(plan.id, "alice", "ok", True)
    return plan.id


def _events() -> list[str]:
    return [r.event_type for r in repo.get_audit_log()]


@mock_aws
def test_access_denied_snapshot_blocks_execution(pipeline) -> None:
    from mscan.remediation.executor import execute_plan

    faults, snap_dir = pipeline
    s3 = _bucket()
    plan_id = _approved_versioning_plan()
    faults["GetBucketVersioning"] = _err("AccessDenied")
    with pytest.raises(RemediationError, match="nothing was changed"):
        execute_plan(plan_id)
    faults.clear()
    plan = repo.get_plan(plan_id)
    assert plan.state == "APPROVED" and plan.snapshot_ref is None
    assert not snap_dir.exists() or not any(snap_dir.iterdir())
    assert s3.get_bucket_versioning(Bucket=BUCKET).get("Status") is None
    assert "RemediationPlan.BLOCKED_SNAPSHOT_FAILED" in _events()


@mock_aws
def test_expired_token_snapshot_blocks_execution(pipeline, monkeypatch) -> None:
    from mscan.remediation.executor import execute_plan

    faults, _ = pipeline
    _bucket()
    plan_id = _approved_versioning_plan()
    ended: list[bool] = []
    monkeypatch.setattr(fbase, "end_remediator_session", lambda: ended.append(True))
    faults["GetBucketVersioning"] = _err("ExpiredToken")
    with pytest.raises(MfaRequiredError):
        execute_plan(plan_id)
    assert ended and repo.get_plan(plan_id).state == "APPROVED"
    assert "RemediationPlan.BLOCKED_SNAPSHOT_FAILED" in _events()


@mock_aws
def test_incomplete_snapshot_blocks_execution(pipeline, monkeypatch) -> None:
    from mscan.remediation.executor import execute_plan

    _bucket()
    plan_id = _approved_versioning_plan()
    monkeypatch.setattr(S3EnableVersioning, "snapshot_current", lambda self: {})
    with pytest.raises(RemediationError, match="incomplete"):
        execute_plan(plan_id)
    assert repo.get_plan(plan_id).state == "APPROVED"
    assert "RemediationPlan.BLOCKED_INCOMPLETE_SNAPSHOT" in _events()


@mock_aws
def test_planning_is_blocked_when_the_before_state_cannot_be_read(pipeline) -> None:
    from mscan.core.orchestrator import run_scan
    from mscan.remediation.planner import create_plan

    faults, _ = pipeline
    _bucket()
    scan = run_scan(services=["s3"], regions=["us-east-1"])
    finding = next(
        f
        for f in repo.get_findings(scan.scan_id, status="FAIL")
        if f.resource_id == BUCKET and f.check_id == "s3.versioning"
    )
    faults["GetBucketVersioning"] = _err("AccessDenied")
    with pytest.raises(AwsReadError):
        create_plan(finding.id)
    assert repo.list_plans() == []
    assert "Finding.PLAN_BLOCKED" in _events()


def _executed_plan() -> tuple[str, Path]:
    from mscan.remediation.executor import execute_plan

    plan_id = _approved_versioning_plan()
    plan = execute_plan(plan_id)
    return plan_id, Path(plan.snapshot_ref)


@mock_aws
@pytest.mark.parametrize("damage", ["missing", "empty", "garbage"])
def test_rollback_is_refused_from_a_bad_snapshot(pipeline, damage) -> None:
    from mscan.remediation.executor import rollback_plan

    s3 = _bucket()
    plan_id, snap_file = _executed_plan()
    if damage == "missing":
        snap_file.unlink()
    elif damage == "empty":
        snap_file.write_text("{}")
    else:
        snap_file.write_text("not json")
    with pytest.raises(RemediationError, match="Rollback refused"):
        rollback_plan(plan_id)
    assert repo.get_plan(plan_id).state == "EXECUTED"
    assert s3.get_bucket_versioning(Bucket=BUCKET)["Status"] == "Enabled"
    assert "RemediationPlan.ROLLBACK_BLOCKED" in _events()


@mock_aws
def test_expired_token_during_rollback(pipeline, monkeypatch) -> None:
    from mscan.remediation.executor import rollback_plan

    faults, _ = pipeline
    s3 = _bucket()
    plan_id, _snap = _executed_plan()
    ended: list[bool] = []
    monkeypatch.setattr(
        "mscan.remediation.executor.end_remediator_session", lambda: ended.append(True)
    )
    faults["PutBucketVersioning"] = _err("ExpiredToken")
    with pytest.raises(MfaRequiredError):
        rollback_plan(plan_id)
    faults.clear()
    assert ended and repo.get_plan(plan_id).state == "EXECUTED"
    assert s3.get_bucket_versioning(Bucket=BUCKET)["Status"] == "Enabled"
    assert "RemediationPlan.ROLLBACK_FAILED" in _events()


@mock_aws
def test_good_snapshot_still_rolls_back(pipeline) -> None:
    from mscan.remediation.executor import rollback_plan

    s3 = _bucket()
    plan_id, _snap = _executed_plan()
    assert rollback_plan(plan_id).state == "ROLLED_BACK"
    assert s3.get_bucket_versioning(Bucket=BUCKET)["Status"] == "Suspended"
