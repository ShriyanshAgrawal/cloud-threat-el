"""
Remediation safety tests.

Verifies the five safety conditions are enforced:
  1. ApprovalError when no approval exists
  2. SafetyError when resource outside allowed prefix
  3. SafetyError when resource in PROTECTED_RESOURCES
  4. Tier-3 plans are refused (SafetyError)
  5. apply() idempotency
  6. rollback() restores snapshot
"""

import os
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")


@pytest.fixture(autouse=True)
def audit_db(tmp_path, monkeypatch):
    """Audit entries written by these tests go to a temp database, never mscan.db."""
    import mscan.db.repo as repo

    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'safety.db'}")
    repo._engine = None
    yield tmp_path / "safety.db"
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def test_audit_writes_go_to_the_temporary_database(audit_db) -> None:
    import mscan.db.repo as repo
    from mscan.audit.hashchain import append_audit

    append_audit("RemediationPlan", "plan-abc", "REFUSED_TIER3", "executor", {})
    assert repo.settings.db_url.endswith("safety.db")
    assert audit_db.exists()
    assert [r.resource_id for r in repo.get_audit_log()] == ["plan-abc"]


def test_the_real_mscan_db_cannot_be_opened_by_tests(monkeypatch) -> None:
    import mscan.db.repo as repo

    monkeypatch.setattr(repo.settings, "db_url", "sqlite:///mscan.db")
    repo._engine = None
    with pytest.raises(RuntimeError, match="real database"):
        repo.get_audit_log()
    repo._engine = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_finding(
    resource_id="mscan-demo-bucket",
    fixer_id="s3_block_public_access",
    region="us-east-1",
    check_id="s3.public_access_block",
):
    f = MagicMock()
    f.id = "finding-123"
    f.resource_id = resource_id
    f.fixer_id = fixer_id
    f.check_id = check_id
    f.service = "s3"
    f.region = region
    f.status = "FAIL"
    f.tags = {}
    f.evidence = {}
    return f


def _make_plan(
    state="APPROVED",
    risk_tier=1,
    resource_id="mscan-demo-bucket",
    approved_at=None,
    fixer_id="s3_block_public_access",
):
    p = MagicMock()
    p.id = "plan-abc"
    p.finding_id = "finding-123"
    p.fixer_id = fixer_id
    p.risk_tier = risk_tier
    p.state = state
    p.snapshot_ref = None
    p.approved_at = approved_at or datetime.now(UTC)
    return p


# ---------------------------------------------------------------------------
# 1. ApprovalError when not approved
# ---------------------------------------------------------------------------


def test_assert_approved_raises_when_state_is_planned():
    from mscan.core.errors import ApprovalError
    from mscan.remediation.approvals import assert_approved

    plan = _make_plan(state="PLANNED")
    with pytest.raises(ApprovalError, match="PLANNED"):
        assert_approved(plan)


def test_assert_approved_raises_when_expired():
    from mscan.core.errors import ApprovalError
    from mscan.remediation.approvals import assert_approved

    plan = _make_plan(
        state="APPROVED", approved_at=datetime.now(UTC) - timedelta(minutes=35)
    )
    with pytest.raises(ApprovalError, match="expired"):
        assert_approved(plan)


def test_assert_approved_passes_for_fresh_approval():
    from mscan.remediation.approvals import assert_approved

    plan = _make_plan(
        state="APPROVED", approved_at=datetime.now(UTC) - timedelta(minutes=5)
    )
    assert_approved(plan)  # must not raise


# ---------------------------------------------------------------------------
# 2. SafetyError outside prefix
# ---------------------------------------------------------------------------


def test_execute_refuses_resource_outside_prefix(tmp_path, monkeypatch):
    from mscan.core.errors import SafetyError
    from mscan.remediation.executor import _check_safety

    monkeypatch.setenv("ALLOWED_RESOURCE_PREFIXES", "mscan-demo-")
    # Reset settings singleton
    import mscan.remediation.executor as ex
    from mscan.core.config import Settings

    monkeypatch.setattr(
        ex,
        "settings",
        Settings(_env_file=None, allowed_resource_prefixes="mscan-demo-"),
    )
    plan = _make_plan(state="APPROVED")
    finding = _make_finding(resource_id="production-bucket")
    with pytest.raises(SafetyError, match="allowed prefixes"):
        _check_safety(plan, finding, force=False)


def test_execute_allows_with_force_override(monkeypatch):
    import mscan.remediation.executor as ex
    from mscan.core.config import Settings
    from mscan.remediation.executor import _check_safety

    monkeypatch.setattr(
        ex,
        "settings",
        Settings(
            _env_file=None,
            allowed_resource_prefixes="mscan-demo-",
            protected_resources="",
        ),
    )
    plan = _make_plan(state="APPROVED")
    finding = _make_finding(resource_id="production-bucket")
    _check_safety(plan, finding, force=True)  # must not raise


# ---------------------------------------------------------------------------
# 3. SafetyError for protected resource
# ---------------------------------------------------------------------------


def test_execute_refuses_protected_resource(monkeypatch):
    import mscan.remediation.executor as ex
    from mscan.core.config import Settings
    from mscan.core.errors import SafetyError
    from mscan.remediation.executor import _check_safety

    monkeypatch.setattr(
        ex,
        "settings",
        Settings(
            _env_file=None,
            allowed_resource_prefixes="mscan-demo-",
            protected_resources="mscan-demo-bucket",
        ),
    )
    plan = _make_plan(state="APPROVED")
    finding = _make_finding(resource_id="mscan-demo-bucket")
    with pytest.raises(SafetyError, match="PROTECTED"):
        _check_safety(plan, finding, force=False)


# ---------------------------------------------------------------------------
# 4. Tier-3 refused
# ---------------------------------------------------------------------------


def test_execute_refuses_tier3(monkeypatch):
    import mscan.remediation.executor as ex
    from mscan.core.config import Settings
    from mscan.core.errors import SafetyError
    from mscan.remediation.executor import _check_safety

    monkeypatch.setattr(
        ex,
        "settings",
        Settings(
            _env_file=None,
            allowed_resource_prefixes="mscan-demo-",
            protected_resources="",
        ),
    )
    plan = _make_plan(state="APPROVED", risk_tier=3)
    finding = _make_finding(resource_id="mscan-demo-bucket")
    with pytest.raises(SafetyError, match="advisory"):
        _check_safety(plan, finding, force=False)


# ---------------------------------------------------------------------------
# 5. S3BlockPublicAccess idempotency
# ---------------------------------------------------------------------------


@mock_aws
def test_s3_block_public_access_idempotent():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-bucket")

    finding = _make_finding(resource_id="mscan-demo-bucket")
    with patch(
        "mscan.remediation.fixers._base.get_remediator_session",
        return_value=boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            aws_session_token="testing",
            region_name="us-east-1",
        ),
    ):
        from mscan.remediation.fixers.s3_fixers import S3BlockPublicAccess

        fixer = S3BlockPublicAccess(finding)
        fixer.apply()
        fixer.apply()  # second call must not raise
        assert fixer.verify()


# ---------------------------------------------------------------------------
# 6. S3BlockPublicAccess rollback restores snapshot
# ---------------------------------------------------------------------------


@mock_aws
def test_s3_block_public_access_rollback():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-rollback")
    # Put a partial config
    partial = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
    s3.put_public_access_block(
        Bucket="mscan-demo-rollback", PublicAccessBlockConfiguration=partial
    )

    finding = _make_finding(resource_id="mscan-demo-rollback")
    with patch(
        "mscan.remediation.fixers._base.get_remediator_session",
        return_value=boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            aws_session_token="testing",
            region_name="us-east-1",
        ),
    ):
        from mscan.remediation.fixers.s3_fixers import S3BlockPublicAccess

        fixer = S3BlockPublicAccess(finding)
        snapshot = fixer.snapshot_current()
        fixer.apply()
        assert fixer.verify()
        fixer.rollback(snapshot)
        restored = s3.get_public_access_block(Bucket="mscan-demo-rollback")[
            "PublicAccessBlockConfiguration"
        ]
        assert restored == partial
