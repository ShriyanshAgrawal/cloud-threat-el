"""Tamper-evident audit log using a SHA-256 hash chain.

Each entry's hash covers the previous entry's hash plus a canonical JSON
payload (including a canonical UTC timestamp), so editing, deleting,
reordering or forking entries is detectable.

Verification follows the ``previous_hash`` links rather than sorting by time:
Windows clocks can return identical timestamps for entries written close
together, which would make a time-ordered walk ambiguous.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select

from mscan.db.models import AuditLog
from mscan.db.repo import _session

GENESIS_HASH = "0" * 64


def canonical_ts(value: datetime) -> str:
    """Return a datetime as a canonical UTC ISO-8601 string.

    Naive datetimes are treated as UTC (SQLite drops tzinfo on read); aware
    datetimes are converted to UTC. Microseconds are always present, so the
    same instant always hashes identically.
    """
    return _naive_utc(value).isoformat(timespec="microseconds") + "Z"


def _naive_utc(value: datetime) -> datetime:
    """Naive datetimes are already UTC; aware ones are converted to UTC.

    Never call ``astimezone`` on a naive value: Python would read it as local time.
    """
    if value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_hash(prev_hash: str, payload: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(payload)).encode()).hexdigest()


def _entry_payload(
    entity: str,
    entity_id: str,
    action: str,
    actor: str,
    payload: dict,
    when: datetime,
) -> dict:
    return {
        "entity": entity,
        "entity_id": entity_id,
        "action": action,
        "actor": actor,
        "payload": payload,
        "timestamp": canonical_ts(when),
    }


def append_audit(
    entity: str,
    entity_id: str,
    action: str,
    actor: str,
    payload: dict,
    at: datetime | None = None,
) -> AuditLog:
    """Append an entry to the chain. ``at`` exists so tests can fix the time."""
    when = _naive_utc(at or datetime.now(UTC))
    with _session() as s:
        rows = list(s.scalars(select(AuditLog)))
        referenced = {r.previous_hash for r in rows}
        tails = [r for r in rows if r.entry_hash not in referenced]
        tail = max(tails, key=lambda r: r.created_at) if tails else None
        prev_hash = tail.entry_hash if tail else GENESIS_HASH

        entry_hash = compute_hash(
            prev_hash, _entry_payload(entity, entity_id, action, actor, payload, when)
        )
        row = AuditLog(
            id=str(uuid4()),
            event_type=f"{entity}.{action}",
            actor=actor,
            resource_id=entity_id,
            details=payload,
            previous_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=when,
        )
        s.add(row)
        s.commit()
        s.refresh(row)
        return row


def verify_chain() -> str | None:
    """Return the id of the first broken entry, or None if the chain is intact."""
    with _session() as s:
        rows = list(s.scalars(select(AuditLog)))
    if not rows:
        return None

    by_prev: dict[str, list[AuditLog]] = {}
    for row in rows:
        by_prev.setdefault(row.previous_hash, []).append(row)

    prev = GENESIS_HASH
    visited: set[str] = set()
    while prev in by_prev:
        successors = sorted(by_prev[prev], key=lambda r: r.created_at)
        if len(successors) > 1:  # fork: two entries claim the same parent
            return successors[1].id
        row = successors[0]
        entity, _, action = row.event_type.partition(".")
        expected = compute_hash(
            prev,
            _entry_payload(
                entity,
                row.resource_id or "",
                action,
                row.actor,
                row.details,
                row.created_at,
            ),
        )
        if expected != row.entry_hash:
            return row.id
        visited.add(row.id)
        prev = row.entry_hash

    orphans = sorted(
        (r for r in rows if r.id not in visited), key=lambda r: r.created_at
    )
    return orphans[0].id if orphans else None
