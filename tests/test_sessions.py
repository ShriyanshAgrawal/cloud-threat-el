"""Tests for safe AWS session configuration."""

import boto3

from mscan.core.config import settings
from mscan.core.session import MOTO_ENDPOINT_URL, get_client, get_remediator_session


def test_moto_session_and_client_are_local_and_use_dummy_credentials(
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "demo_backend", "moto")
    monkeypatch.setattr(settings, "regions", "us-east-1")

    session = get_remediator_session()
    credentials = session.get_credentials()
    assert credentials is not None
    assert credentials.get_frozen_credentials().access_key == "testing"

    client = get_client(boto3.Session(), "s3")
    assert client.meta.endpoint_url == MOTO_ENDPOINT_URL
    assert client.meta.region_name == "us-east-1"
    assert client.meta.config.retries["mode"] == "standard"
