"""AWS session and client construction."""

import os
from typing import Any

import boto3
from botocore.client import BaseClient
from botocore.config import Config

from mscan.core.config import settings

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


def _new_base_session() -> boto3.Session:
    """Create the configured source identity without exposing credentials."""
    if settings.demo_backend == "moto":
        return boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            aws_session_token="testing",
            region_name=_default_region(),
        )
    return boto3.Session(profile_name=settings.aws_profile)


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
    """Return the read-only scanner identity's boto3 session."""
    return _new_base_session()


def get_remediator_session() -> boto3.Session:
    """Assume the configured remediation role for one hour."""
    if settings.demo_backend == "moto":
        return _new_base_session()
    role_arn = (settings.remediator_role_arn or "").strip()
    if not role_arn:
        raise ValueError("REMEDIATOR_ROLE_ARN is required for AWS remediation sessions")

    source_session = _new_base_session()
    sts_client = get_client(source_session, "sts")
    response = sts_client.assume_role(
        RoleArn=role_arn,
        RoleSessionName="mscan-remediator",
        DurationSeconds=3600,
    )
    credentials = response["Credentials"]
    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        region_name=_default_region(source_session),
    )
