"""Audit hashes use canonical UTC ISO timestamps that survive a DB round trip."""

import re
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import select

import mscan.db.repo as repo
from mscan.audit.hashchain import (
    GENESIS_HASH,
    append_audit,
    canonical_ts,
    compute_hash,
    verify_chain,
)
from mscan.db.models import AuditLog

CANONICAL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
IST = timezone(timedelta(hours=5, minutes=30))
PST = timezone(timedelta(hours=-8))


@pytest.fixture
def audit_db(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.settings, "db_url", f"sqlite:///{tmp_path / 'audit.db'}")
    repo._engine = None
    yield
    if repo._engine is not None:
        repo._engine.dispose()
    repo._engine = None


def _reopen_database() -> None:
    """Drop the engine so the next read really comes back from the file."""
    repo._engine.dispose()
    repo._engine = None


def _rows() -> list[AuditLog]:
    with repo._session() as s:
        return list(s.scalars(select(AuditLog)))


def test_canonical_ts_is_utc_iso_with_microseconds_and_z() -> None:
    assert canonical_ts(datetime(2026, 12, 4, 10, 0, 0, 123)) == (
        "2026-12-04T10:00:00.000123Z"
    )
    assert CANONICAL.match(canonical_ts(datetime.now(UTC)))


def test_canonical_ts_pads_zero_microseconds() -> None:
    # isoformat() would drop ".000000"; the canonical form must not.
    assert canonical_ts(datetime(2026, 1, 2, 3, 4, 5)) == "2026-01-02T03:04:05.000000Z"


def test_same_instant_in_any_timezone_is_the_same_string() -> None:
    naive_utc = datetime(2026, 12, 4, 10, 0, 0, 5)
    aware_utc = naive_utc.replace(tzinfo=UTC)
    ist = aware_utc.astimezone(IST)
    pst = aware_utc.astimezone(PST)
    assert canonical_ts(naive_utc) == canonical_ts(aware_utc)
    assert canonical_ts(ist) == canonical_ts(aware_utc) == canonical_ts(pst)


def test_round_trip_through_sqlite_keeps_the_chain_valid(audit_db) -> None:
    base = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    stamps = [
        base,  # zero microseconds
        base.astimezone(IST) + timedelta(seconds=1, microseconds=7),
        (base + timedelta(seconds=2, microseconds=999999)).astimezone(PST),
        (base + timedelta(seconds=3)).replace(tzinfo=None),  # naive == UTC
    ]
    for i, at in enumerate(stamps):
        append_audit("Plan", f"p{i}", "STEP", "tester", {"i": i}, at=at)

    _reopen_database()  # read everything back from the file with a new engine
    assert verify_chain() is None

    # Independently recompute each hash from what came back out of the database.
    rows = sorted(_rows(), key=lambda r: r.created_at)
    prev = GENESIS_HASH
    for row in rows:
        entity, _, action = row.event_type.partition(".")
        expected = compute_hash(
            prev,
            {
                "entity": entity,
                "entity_id": row.resource_id,
                "action": action,
                "actor": row.actor,
                "payload": row.details,
                "timestamp": canonical_ts(row.created_at),
            },
        )
        assert expected == row.entry_hash
        assert CANONICAL.match(canonical_ts(row.created_at))
        prev = row.entry_hash


def test_identical_timestamps_do_not_break_verification(audit_db) -> None:
    same = datetime(2026, 12, 4, 10, 0, 0, 1, tzinfo=UTC)
    for i in range(5):
        append_audit("Plan", "p", f"STEP{i}", "tester", {"i": i}, at=same)
    _reopen_database()
    assert verify_chain() is None


def test_changing_a_stored_timestamp_is_detected(audit_db) -> None:
    base = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    for i in range(3):
        append_audit(
            "Plan", "p", f"STEP{i}", "tester", {}, at=base + timedelta(seconds=i)
        )
    assert verify_chain() is None

    with repo._session() as s:
        row = s.scalars(
            select(AuditLog).where(AuditLog.event_type == "Plan.STEP1")
        ).one()
        row.created_at = row.created_at + timedelta(microseconds=1)
        s.commit()
    _reopen_database()
    assert verify_chain() is not None


def test_deleting_a_middle_entry_is_detected(audit_db) -> None:
    base = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
    for i in range(3):
        append_audit(
            "Plan", "p", f"STEP{i}", "tester", {}, at=base + timedelta(seconds=i)
        )
    with repo._session() as s:
        s.delete(
            s.scalars(select(AuditLog).where(AuditLog.event_type == "Plan.STEP1")).one()
        )
        s.commit()
    _reopen_database()
    assert verify_chain() is not None
