"""AWS session and client construction."""

import os
import re
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.client import BaseClient
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from mscan.core.config import settings
from mscan.core.errors import (
    MfaRequiredError,
    RemediatorCredentialError,
    ScannerIdentityError,
)

RETRY_CONFIG = Config(retries={"mode": "standard", "max_attempts": 5})


def _default_region(session: boto3.Session | None = None) -> str:
    """Resolve a client region from settings, the session, or AWS defaults."""
    configured_regions = settings.region_list
    if configured_regions:
        return configured_regions[0]
    return (
        os.environ.get("AWS_DEFAULT_REGION")
        or (session.region_name if session is not None else None)
        or "us-east-1"
    )


def _remediator_role_name() -> str:
    arn = (settings.remediator_role_arn or "").strip()
    return arn.rsplit("/", 1)[-1] if arn else "mscan-remediator"


def _new_base_session() -> boto3.Session:
    """Create the configured source identity without exposing credentials."""
    if settings.demo_backend == "moto":
        return boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            aws_session_token="testing",
            region_name=_default_region(),
        )
    session = boto3.Session(profile_name=settings.aws_profile)
    # Checked from the config file, before credentials are resolved, so botocore
    # never assumes the remediator role (or prompts for MFA) on the scanner's behalf.
    profile = session.profile_name
    role_arn = (
        session._session.full_config.get("profiles", {})
        .get(profile, {})
        .get("role_arn", "")
    )
    if role_arn and role_arn.rsplit("/", 1)[-1] == _remediator_role_name():
        raise ScannerIdentityError(
            f"AWS profile '{profile}' assumes the remediator role ({role_arn}). "
            "AWS_PROFILE must be the read-only scanner user with its own access keys "
            "(for example mscan-scanner without role_arn/mfa_serial)."
        )
    return session


# Access key id -> caller ARN, so the identity is confirmed once per credential set.
_scanner_identity: dict[str, str] = {}


def _caller_arn(session: boto3.Session) -> str:
    """GetCallerIdentity needs no IAM permission and changes nothing."""
    return get_client(session, "sts").get_caller_identity()["Arn"]


def _assert_scanner_identity(session: boto3.Session) -> None:
    """Refuse to scan with the remediator role's credentials, whatever their source."""
    creds = session.get_credentials()
    if creds is None:
        raise ScannerIdentityError(
            "No AWS credentials for the scanner. Set AWS_PROFILE=mscan-scanner in .env."
        )
    key = creds.get_frozen_credentials().access_key
    arn = _scanner_identity.get(key)
    if arn is None:
        try:
            arn = _caller_arn(session)
        except (ClientError, BotoCoreError) as exc:
            raise ScannerIdentityError(
                f"Could not confirm the scanner identity ({type(exc).__name__}). "
                "Check AWS_PROFILE."
            ) from None
        _scanner_identity[key] = arn
    if f":assumed-role/{_remediator_role_name()}/" in arn:
        _scanner_identity.pop(key, None)
        raise ScannerIdentityError(
            f"Scanning refused: the scanner credentials belong to the remediator role "
            f"({arn}). Likely cause: AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY/"
            "AWS_SESSION_TOKEN are set in this terminal (for example from "
            "'aws sts assume-role') and AWS_PROFILE is not set. Set "
            "AWS_PROFILE=mscan-scanner in .env, or open a new terminal."
        )


def get_client(
    session: boto3.Session,
    service_name: str,
    region: str | None = None,
) -> BaseClient:
    """Create a boto3 client with standard retries and the configured region."""
    client_session = session
    if settings.demo_backend == "moto":
        client_session = boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            aws_session_token="testing",
            region_name=_default_region(session),
        )
    options: dict[str, Any] = {
        "config": RETRY_CONFIG,
        "region_name": region or _default_region(session),
    }
    if settings.demo_backend == "moto":
        options["endpoint_url"] = settings.moto_endpoint_url
    client = client_session.client(service_name, **options)
    if settings.demo_backend == "moto" and service_name == "s3control":
        client.meta.events.register("before-sign.s3-control.*", _strip_account_host)
    return client


def _strip_account_host(request: Any, **_: Any) -> None:
    """Moto-only: s3control puts the account id in the host name, which cannot
    resolve against a loopback server. The id stays in the x-amz-account-id header."""
    account = request.headers.get("x-amz-account-id")
    if account:
        request.url = request.url.replace(f"//{account}.", "//", 1)


def get_scanner_session() -> boto3.Session:
    """Return the read-only scanner identity's boto3 session. Never needs MFA.

    On AWS the identity is verified, so a scan can never run as the remediator.
    """
    session = _new_base_session()
    if settings.demo_backend != "moto":
        _assert_scanner_identity(session)
    return session


# ---------------------------------------------------------------------------
# Remediator credentials (MFA-protected AssumeRole)
#
# Lifecycle: no session -> start_remediator_session(code) calls STS AssumeRole with
# the MFA device serial and the 6-digit code -> temporary credentials are cached in
# memory only -> get_remediator_session() returns them until less than
# MIN_REMAINING is left -> then it raises MfaRequiredError and a new code is needed.
# There is never a fallback to the scanner identity. Scanning does not use this.
# ---------------------------------------------------------------------------

MIN_REMAINING = timedelta(minutes=5)  # never start a fix on nearly-expired creds
ROLE_SESSION_NAME = "mscan-remediator"
_MFA_CODE = re.compile(r"\d{6}")


@dataclass(frozen=True)
class _RemediatorCredentials:
    session: boto3.Session
    expires_at: datetime


_remediator_lock = threading.Lock()
_remediator: _RemediatorCredentials | None = None


def _remediator_config() -> tuple[str, str]:
    """Return (role ARN, MFA serial) or raise a clear configuration error."""
    role_arn = (settings.remediator_role_arn or "").strip()
    serial = (settings.mfa_serial_number or "").strip()
    if not role_arn:
        raise RemediatorCredentialError(
            "REMEDIATOR_ROLE_ARN is not set. Remediation on AWS needs the ARN of the "
            "remediator role in .env."
        )
    if not serial:
        raise RemediatorCredentialError(
            "MFA_SERIAL_NUMBER is not set. Put the MFA device ARN of the AWS_PROFILE "
            "user in .env (see README, 'MFA for remediation')."
        )
    return role_arn, serial


def _sts_client(source_session: boto3.Session) -> BaseClient:
    return get_client(source_session, "sts")


def _audit(action: str, actor: str, details: dict[str, Any]) -> None:
    from mscan.audit.hashchain import append_audit

    role = (settings.remediator_role_arn or "").strip() or "unset"
    append_audit("RemediatorSession", role, action, actor, details)


def start_remediator_session(
    token_code: str, actor: str = "operator"
) -> datetime | None:
    """Assume the remediator role with MFA. Returns when the credentials expire.

    Returns None in moto mode, where no role or MFA is involved. Raises
    RemediatorCredentialError with a readable reason on any failure. The MFA code and
    the temporary credentials are never logged or written to the audit trail.
    """
    global _remediator
    if settings.demo_backend == "moto":
        return None
    role_arn, serial = _remediator_config()
    token = (token_code or "").strip()
    if not _MFA_CODE.fullmatch(token):
        raise RemediatorCredentialError("The MFA code must be exactly 6 digits.")

    source_session = _new_base_session()
    try:
        response = _sts_client(source_session).assume_role(
            RoleArn=role_arn,
            RoleSessionName=ROLE_SESSION_NAME,
            DurationSeconds=settings.remediator_session_seconds,
            SerialNumber=serial,
            TokenCode=token,
        )
    except ClientError as exc:
        error = exc.response.get("Error", {})
        code = error.get("Code", "Unknown")
        message = str(error.get("Message", ""))
        if "MultiFactorAuthentication" in message or "MFA" in message:
            reason = (
                "MFA validation failed: the code is wrong or already used, or "
                "MFA_SERIAL_NUMBER does not match the AWS_PROFILE user's device."
            )
        elif code == "AccessDenied":
            reason = (
                "AccessDenied: the AWS_PROFILE identity may not assume "
                "REMEDIATOR_ROLE_ARN. Check the role's trust policy and the "
                "scanner user's sts:AssumeRole permission."
            )
        else:
            reason = f"Assuming the remediator role failed ({code})."
        with _remediator_lock:
            _remediator = None
        _audit("ASSUME_FAILED", actor, {"error_code": code, "reason": reason})
        raise RemediatorCredentialError(reason) from None
    except BotoCoreError as exc:
        reason = f"Could not call STS: {type(exc).__name__}. Check AWS_PROFILE."
        with _remediator_lock:
            _remediator = None
        _audit("ASSUME_FAILED", actor, {"error_code": type(exc).__name__})
        raise RemediatorCredentialError(reason) from None

    creds = response["Credentials"]
    expires_at = creds["Expiration"]
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    session = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=_default_region(source_session),
    )
    with _remediator_lock:
        _remediator = _RemediatorCredentials(session, expires_at)
    _audit(
        "ASSUMED",
        actor,
        {
            "expires_at": expires_at.isoformat(),
            "duration_seconds": settings.remediator_session_seconds,
        },
    )
    return expires_at


def end_remediator_session() -> None:
    """Forget the temporary credentials (expired, revoked, or operator logout)."""
    global _remediator
    with _remediator_lock:
        _remediator = None


def remediator_status() -> dict[str, Any]:
    """Whether a remediator session is needed and active. Contains no secrets."""
    if settings.demo_backend == "moto":
        return {"required": False, "active": True, "expires_at": None}
    with _remediator_lock:
        current = _remediator
    active = (
        current is not None and current.expires_at - datetime.now(UTC) >= MIN_REMAINING
    )
    return {
        "required": True,
        "active": active,
        "expires_at": current.expires_at.isoformat() if current else None,
        "role_configured": bool((settings.remediator_role_arn or "").strip()),
        "mfa_configured": bool((settings.mfa_serial_number or "").strip()),
    }


def get_remediator_session() -> boto3.Session:
    """Return the remediator session. Never falls back to the scanner identity.

    Raises MfaRequiredError when no session was started or it is (nearly) expired.
    """
    global _remediator
    if settings.demo_backend == "moto":
        return _new_base_session()
    _remediator_config()
    with _remediator_lock:
        current = _remediator
        if current is None:
            raise MfaRequiredError(
                "No remediator session. Enter an MFA code to assume the role."
            )
        if current.expires_at - datetime.now(UTC) < MIN_REMAINING:
            _remediator = None
            raise MfaRequiredError(
                "The remediator credentials have expired (or expire within 5 minutes). "
                "Enter a new MFA code."
            )
        return current.session
