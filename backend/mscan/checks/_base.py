"""Shared helpers for check modules."""

from __future__ import annotations

import json
import os


def cis(check_id: str) -> tuple[str, str]:
    """Return (cis_control, cis_section) for a check_id."""
    global _MAP
    if _MAP is None:
        p = os.path.join(os.path.dirname(__file__), "cis_map.json")
        with open(p) as f:
            _MAP = json.load(f).get("checks", {})
    e = _MAP.get(check_id, {})
    return e.get("cis", "TBD"), e.get("section", "TBD")


_MAP: dict | None = None
