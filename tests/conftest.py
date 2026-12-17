"""
Shared pytest fixtures.

IMPORTANT: These tests use moto to mock AWS calls.
No real AWS account is ever contacted. No .env is read in tests.
"""

import os
from pathlib import Path

import pytest

# Prevent any real AWS calls by ensuring test credentials are set
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_REGION", "us-east-1")


@pytest.fixture
def aws_credentials():
    """Mocked AWS Credentials for moto."""
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_SESSION_TOKEN"] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"


REAL_DB = Path(__file__).resolve().parents[1] / "mscan.db"


@pytest.fixture(autouse=True)
def _isolated_database(tmp_path, monkeypatch):
    """Every test gets its own SQLite file, so nothing reaches the real mscan.db.

    Tests that point at their own temp database afterwards still work.
    """
    import mscan.db.repo as repo

    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'test.db'}")
    repo._engine = None
    yield
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


@pytest.fixture(autouse=True, scope="session")
def _real_database_is_never_opened():
    """Refuse any engine on the project's real mscan.db for the whole test run.

    Deterministic even while a local backend is using that file.
    """
    import mscan.db.repo as repo

    original = repo.create_database_engine

    def guarded(db_url: str | None = None):
        url = db_url or repo.settings.db_url
        target = url.removeprefix("sqlite:///")
        if url.startswith("sqlite:///") and Path(target).resolve() == REAL_DB:
            raise RuntimeError(f"tests must not use the real database ({url})")
        return original(db_url)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(repo, "create_database_engine", guarded)
        yield
