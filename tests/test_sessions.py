"""Tests for safe AWS session configuration."""

import boto3
import pytest
from pydantic import ValidationError

from mscan.core.config import Settings, settings
from mscan.core.session import get_client, get_remediator_session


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
    assert client.meta.endpoint_url == settings.moto_endpoint_url
    assert client.meta.region_name == "us-east-1"
    assert client.meta.config.retries["mode"] == "standard"


def test_moto_endpoint_defaults_to_5001_not_the_flask_port() -> None:
    assert Settings(_env_file=None).moto_endpoint_url == "http://127.0.0.1:5001"


def test_moto_endpoint_is_configurable_via_env(monkeypatch) -> None:
    monkeypatch.setenv("MOTO_ENDPOINT_URL", "http://localhost:6001/")
    assert Settings(_env_file=None).moto_endpoint_url == "http://localhost:6001"


def test_moto_endpoint_must_be_loopback() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, moto_endpoint_url="https://s3.amazonaws.com")
