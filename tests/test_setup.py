"""Focused tests for the initial project scaffold."""

from pathlib import Path

import pytest
from sqlalchemy import inspect
from typer.testing import CliRunner

from mscan.cli import app
from mscan.core.config import Settings, settings
from mscan.db.repo import create_database_engine, create_tables


def test_settings_parse_lists_and_all_regions() -> None:
    settings = Settings(
        _env_file=None,
        regions="us-east-1, eu-west-1",
        allowed_resource_prefixes="demo-, test-",
        protected_resources="arn:aws:s3:::protected, bucket-name",
    )
    assert settings.region_list == ("us-east-1", "eu-west-1")
    assert settings.allowed_prefixes == ("demo-", "test-")
    assert settings.protected_resource_list == ("arn:aws:s3:::protected", "bucket-name")
    assert Settings(_env_file=None, regions="all").region_list is None


def test_create_tables_creates_scanner_schema(tmp_path: Path) -> None:
    database_url = f"sqlite:///{tmp_path / 'scanner.db'}"
    create_tables(database_url)
    engine = create_database_engine(database_url)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()

    assert {
        "scans",
        "check_results",
        "remediation_plans",
        "approvals",
        "audit_logs",
        "score_history",
    } <= tables


def test_unwired_command_is_reported_by_help(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "db_url", f"sqlite:///{tmp_path / 'cli.db'}")
    result = CliRunner().invoke(app, ["--help"])

    assert result.exit_code == 0
    for cmd in (
        "scan",
        "plan",
        "approve",
        "execute",
        "verify",
        "rollback",
        "audit-verify",
    ):
        assert cmd in result.output
