"""MFA-protected AssumeRole for the remediator, with STS stubbed (no real AWS)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.stub import Stubber
from flask import Flask
from moto import mock_aws

import mscan.core.session as sess
import mscan.db.repo as repo
from mscan.core.errors import MfaRequiredError, RemediatorCredentialError

ROLE = "arn:aws:iam::123456789012:role/mscan-remediator"
SERIAL = "arn:aws:iam::123456789012:mfa/scanner-phone"
CODE = "123456"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYsecretvalue"


@pytest.fixture
def aws_mode(tmp_path, monkeypatch):
    """Real-AWS settings with an isolated DB and a stubbed STS client."""
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'mfa.db'}")
    repo._engine = None
    monkeypatch.setattr(sess.settings, "demo_backend", "aws")
    monkeypatch.setattr(sess.settings, "remediator_role_arn", ROLE)
    monkeypatch.setattr(sess.settings, "mfa_serial_number", SERIAL)
    monkeypatch.setattr(sess.settings, "regions", "us-east-1")
    monkeypatch.setattr(sess.settings, "aws_profile", None)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIASCANNER")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "scanner-secret")
    sess.end_remediator_session()
    sts = boto3.client("sts", region_name="us-east-1")
    stub = Stubber(sts)
    monkeypatch.setattr(sess, "_sts_client", lambda source: sts)
    with stub:
        yield stub
    sess.end_remediator_session()
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _ok(stub: Stubber, minutes: int = 60) -> None:
    stub.add_response(
        "assume_role",
        {
            "Credentials": {
                "AccessKeyId": "ASIAREMEDIATOR000001",
                "SecretAccessKey": SECRET,
                "SessionToken": "session-token-value",
                "Expiration": datetime.now(UTC) + timedelta(minutes=minutes),
            },
            "AssumedRoleUser": {
                "AssumedRoleId": "AROAEXAMPLE:mscan-remediator",
                "Arn": f"{ROLE}/mscan-remediator",
            },
        },
        {
            "RoleArn": ROLE,
            "RoleSessionName": "mscan-remediator",
            "DurationSeconds": 3600,
            "SerialNumber": SERIAL,
            "TokenCode": CODE,
        },
    )


def _audit_text() -> str:
    return json.dumps(
        [(r.event_type, r.details) for r in repo.get_audit_log()], default=str
    )


# --- assume role ---------------------------------------------------------------


def test_successful_mfa_assume_role_uses_temporary_credentials(aws_mode) -> None:
    _ok(aws_mode)
    expires = sess.start_remediator_session(CODE, actor="alice")
    aws_mode.assert_no_pending_responses()  # called once, with SerialNumber+TokenCode

    creds = sess.get_remediator_session().get_credentials().get_frozen_credentials()
    assert creds.access_key == "ASIAREMEDIATOR000001"
    assert creds.token == "session-token-value"
    assert expires > datetime.now(UTC)
    status = sess.remediator_status()
    assert status["required"] and status["active"]

    text = _audit_text()
    assert "RemediatorSession.ASSUMED" in text
    for secret in (CODE, SECRET, "session-token-value", "ASIAREMEDIATOR000001"):
        assert secret not in text, "no secrets in the audit trail"
    assert secret not in json.dumps(status)


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "12ab56", " 12 345"])
def test_malformed_code_is_rejected_without_calling_sts(aws_mode, bad) -> None:
    with pytest.raises(RemediatorCredentialError, match="6 digits"):
        sess.start_remediator_session(bad)
    aws_mode.assert_no_pending_responses()  # Stubber would fail on an unexpected call


def test_invalid_mfa_code_is_reported_and_no_session_is_created(aws_mode) -> None:
    aws_mode.add_client_error(
        "assume_role",
        service_error_code="AccessDenied",
        service_message="MultiFactorAuthentication failed with invalid MFA one time "
        "pass code.",
        http_status_code=403,
    )
    with pytest.raises(RemediatorCredentialError, match="MFA validation failed"):
        sess.start_remediator_session("654321")
    with pytest.raises(MfaRequiredError):
        sess.get_remediator_session()
    text = _audit_text()
    assert "ASSUME_FAILED" in text and "654321" not in text


def test_access_denied_when_scanner_cannot_assume_the_role(aws_mode) -> None:
    aws_mode.add_client_error(
        "assume_role",
        service_error_code="AccessDenied",
        service_message="User: arn:aws:iam::123456789012:user/mscan-scanner is not "
        "authorized to perform: sts:AssumeRole on resource: " + ROLE,
        http_status_code=403,
    )
    with pytest.raises(RemediatorCredentialError, match="may not assume"):
        sess.start_remediator_session(CODE)
    assert not sess.remediator_status()["active"]


@pytest.mark.parametrize(
    ("field", "message"),
    [("mfa_serial_number", "MFA_SERIAL_NUMBER"), ("remediator_role_arn", "ROLE_ARN")],
)
def test_missing_configuration_is_a_clear_error(aws_mode, monkeypatch, field, message):
    monkeypatch.setattr(sess.settings, field, None)
    with pytest.raises(RemediatorCredentialError, match=message):
        sess.start_remediator_session(CODE)
    with pytest.raises(RemediatorCredentialError, match=message):
        sess.get_remediator_session()
    aws_mode.assert_no_pending_responses()


def test_expired_credentials_require_a_new_code(aws_mode) -> None:
    _ok(aws_mode, minutes=60)
    sess.start_remediator_session(CODE)
    # Simulate the clock passing the expiry.
    current = sess._remediator
    sess._remediator = sess._RemediatorCredentials(
        current.session, datetime.now(UTC) - timedelta(seconds=1)
    )
    with pytest.raises(MfaRequiredError, match="expired"):
        sess.get_remediator_session()
    assert sess.remediator_status()["active"] is False

    _ok(aws_mode, minutes=60)  # a new code renews the session
    sess.start_remediator_session(CODE)
    assert sess.get_remediator_session() is not None


def test_credentials_close_to_expiry_are_not_used(aws_mode) -> None:
    _ok(aws_mode, minutes=3)  # less than the 5-minute safety margin
    sess.start_remediator_session(CODE)
    with pytest.raises(MfaRequiredError):
        sess.get_remediator_session()


def test_no_session_means_no_fallback_to_scanner(aws_mode) -> None:
    with pytest.raises(MfaRequiredError):
        sess.get_remediator_session()


def test_moto_mode_needs_no_mfa(monkeypatch) -> None:
    monkeypatch.setattr(sess.settings, "demo_backend", "moto")
    assert sess.remediator_status()["required"] is False
    assert sess.start_remediator_session("") is None
    assert sess.get_remediator_session() is not None


# --- execution is blocked without credentials ----------------------------------


def _approved_plan(monkeypatch) -> tuple[str, object]:
    """Create and approve a plan with a working session, then remove the session."""
    import mscan.remediation.fixers._base as fbase
    from mscan.core.orchestrator import run_scan
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.planner import create_plan

    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mscan-demo-mfa")
    local = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr("mscan.core.orchestrator.get_scanner_session", lambda: local)
    with monkeypatch.context() as m:
        m.setattr(fbase, "get_remediator_session", lambda: local)
        scan = run_scan(services=["s3"], regions=["us-east-1"])
        finding = next(
            f
            for f in repo.get_findings(scan.scan_id, status="FAIL")
            if f.resource_id == "mscan-demo-mfa" and f.check_id == "s3.versioning"
        )
        plan = create_plan(finding.id)
    approve_plan(plan.id, "alice", "ok", True)
    return plan.id, s3


@mock_aws
def test_failed_role_assumption_prevents_execution(aws_mode, tmp_path, monkeypatch):
    import mscan.remediation.snapshot as snap
    from mscan.remediation.executor import execute_plan

    monkeypatch.setattr(snap, "SNAPSHOT_DIR", tmp_path / "snapshots")
    monkeypatch.setattr(
        "mscan.remediation.executor.settings.allowed_resource_prefixes", "mscan-demo-"
    )
    plan_id, s3 = _approved_plan(monkeypatch)
    aws_mode.add_client_error(
        "assume_role", service_error_code="AccessDenied", http_status_code=403
    )
    with pytest.raises(RemediatorCredentialError):
        sess.start_remediator_session(CODE)

    for force in (False, True):  # the override flag does not bypass credentials
        with pytest.raises(MfaRequiredError):
            execute_plan(plan_id, force=force)
    assert repo.get_plan(plan_id).state == "APPROVED"
    assert repo.get_plan(plan_id).snapshot_ref is None
    assert s3.get_bucket_versioning(Bucket="mscan-demo-mfa").get("Status") is None
    assert not (tmp_path / "snapshots").exists()
    assert "RemediationPlan.BLOCKED_NO_CREDENTIALS" in _audit_text()


@mock_aws
def test_rollback_needs_remediator_credentials_too(aws_mode, tmp_path, monkeypatch):
    import mscan.remediation.fixers._base as fbase
    import mscan.remediation.snapshot as snap
    from mscan.remediation.executor import execute_plan, rollback_plan

    monkeypatch.setattr(snap, "SNAPSHOT_DIR", tmp_path / "snapshots")
    monkeypatch.setattr(
        "mscan.remediation.executor.settings.allowed_resource_prefixes", "mscan-demo-"
    )
    plan_id, s3 = _approved_plan(monkeypatch)
    _ok(aws_mode)
    sess.start_remediator_session(CODE)
    # moto accepts any keys; route the remediator session's calls to moto.
    monkeypatch.setattr(sess._remediator.session, "client", boto3.client)
    execute_plan(plan_id)
    assert s3.get_bucket_versioning(Bucket="mscan-demo-mfa")["Status"] == "Enabled"

    sess.end_remediator_session()  # credentials expire
    with pytest.raises(MfaRequiredError):
        rollback_plan(plan_id)
    assert repo.get_plan(plan_id).state == "EXECUTED"
    assert s3.get_bucket_versioning(Bucket="mscan-demo-mfa")["Status"] == "Enabled"
    assert fbase.get_remediator_session is sess.get_remediator_session


@mock_aws
def test_scanning_works_without_mfa(aws_mode) -> None:
    from mscan.core.orchestrator import run_scan

    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-r")
    scan = run_scan(services=["s3", "iam"], regions=["us-east-1"])
    assert scan.total > 0 and scan.errors == 0
    aws_mode.assert_no_pending_responses()  # STS AssumeRole was never called
    assert sess.remediator_status()["active"] is False


# --- API -----------------------------------------------------------------------


def test_api_session_flow_and_mfa_required_status(aws_mode, monkeypatch) -> None:
    from mscan.api.app import bp

    monkeypatch.setattr(sess.settings, "fixture_dir", None)
    app = Flask(__name__)
    app.register_blueprint(bp)
    client = app.test_client()

    status = client.get("/api/remediator/session").get_json()
    assert status["required"] and not status["active"]
    assert status["role_configured"] and status["mfa_configured"]

    bad = client.post("/api/remediator/session", json={"token_code": "12"})
    assert bad.status_code == 401 and "6 digits" in bad.get_json()["error"]

    _ok(aws_mode)
    good = client.post("/api/remediator/session", json={"token_code": CODE})
    body = good.get_json()
    assert good.status_code == 200 and body["active"] is True
    assert CODE not in good.get_data(as_text=True)
    assert SECRET not in good.get_data(as_text=True)

    ended = client.delete("/api/remediator/session").get_json()
    assert ended["active"] is False
