"""Report downloads work through the real Flask app with the default relative
REPORT_DIR ("reports"). Regression: send_file() resolved the relative path against
the app's root folder (backend/), not the working directory, and returned 500."""

from __future__ import annotations

import boto3
import pytest
from moto import mock_aws

import mscan.db.repo as repo


@pytest.fixture
def client(tmp_path, monkeypatch):
    from backend.app import app

    import mscan.core.orchestrator as orch
    import mscan.reports.builder as builder

    monkeypatch.chdir(tmp_path)  # like the real backend: cwd != app root
    monkeypatch.setattr(builder, "REPORT_DIR", builder.Path("reports"))  # relative
    monkeypatch.setattr(repo.settings, "fixture_dir", None)
    local = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(orch, "get_scanner_session", lambda: local)
    return app.test_client()


@mock_aws
@pytest.mark.parametrize(
    ("fmt", "mime", "magic"),
    [
        ("html", "text/html", b"<!DOCTYPE html>"),
        ("pdf", "application/pdf", b"%PDF"),
    ],
)
def test_report_download_with_relative_report_dir(client, tmp_path, fmt, mime, magic):
    from mscan.core.orchestrator import run_scan

    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="mscan-demo-r")
    scan = run_scan(services=["s3"], regions=["us-east-1"])
    res = client.get(f"/api/reports/{scan.scan_id}.{fmt}")
    assert res.status_code == 200, res.get_data(as_text=True)[:300]
    assert res.mimetype == mime
    assert res.data.startswith(magic)
    assert (tmp_path / "reports" / f"scan_{scan.scan_id}.{fmt}").exists()


@pytest.mark.parametrize("fmt", ["html", "pdf"])
def test_unknown_scan_returns_a_json_404(client, fmt) -> None:
    res = client.get(f"/api/reports/no-such-scan.{fmt}")
    assert res.status_code == 404
    assert res.get_json()["status"] == "failed"
