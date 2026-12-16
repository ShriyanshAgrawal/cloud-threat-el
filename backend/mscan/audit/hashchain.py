"""Tamper-evident audit log using SHA-256 hash chain."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

from sqlalchemy import select

from mscan.db.models import AuditLog
from mscan.db.repo import _session


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_hash(prev_hash: str, payload: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(payload)).encode()).hexdigest()


def append_audit(
    entity: str, entity_id: str, action: str, actor: str, payload: dict
) -> AuditLog:
    from uuid import uuid4

    with _session() as s:
        last = s.scalars(
            select(AuditLog).order_by(AuditLog.created_at.desc()).limit(1)
        ).first()
        prev_hash = last.entry_hash if last else "0" * 64
        # Naive UTC: SQLite drops tzinfo on read, so hash exactly what will be stored.
        now = datetime.now(UTC).replace(tzinfo=None)
        entry_payload = {
            "entity": entity,
            "entity_id": entity_id,
            "action": action,
            "actor": actor,
            "payload": payload,
            "timestamp": now.isoformat(),
        }
        entry_hash = compute_hash(prev_hash, entry_payload)
        row = AuditLog(
            id=str(uuid4()),
            event_type=f"{entity}.{action}",
            actor=actor,
            resource_id=entity_id,
            details=payload,
            previous_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=now,
        )
        s.add(row)
        s.commit()
        s.refresh(row)
        return row


def verify_chain() -> str | None:
    """Return the ID of the first broken entry, or None if intact."""
    with _session() as s:
        rows = list(s.scalars(select(AuditLog).order_by(AuditLog.created_at)))
    prev = "0" * 64
    for row in rows:
        payload = {
            "entity": row.event_type.split(".")[0],
            "entity_id": row.resource_id or "",
            "action": ".".join(row.event_type.split(".")[1:]),
            "actor": row.actor,
            "payload": row.details,
            "timestamp": row.created_at.replace(tzinfo=None).isoformat()
            if row.created_at
            else "",
        }
        expected = compute_hash(prev, payload)
        if expected != row.entry_hash:
            return row.id
        prev = row.entry_hash
    return None
