"""Snapshot the current resource config before any fix is applied."""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SNAPSHOT_DIR = Path("snapshots")


def save_snapshot(plan_id: str, before: dict[str, Any]) -> str:
    """Persist snapshot to disk and return the file path."""
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = SNAPSHOT_DIR / f"{plan_id}_{ts}.json"
    path.write_text(json.dumps(before, indent=2, default=str))
    return str(path)


def load_snapshot(snapshot_ref: str) -> dict[str, Any]:
    path = Path(snapshot_ref)
    if not path.exists():
        raise FileNotFoundError(f"Snapshot not found: {snapshot_ref}")
    return json.loads(path.read_text())
