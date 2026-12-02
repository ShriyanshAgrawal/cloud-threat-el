"""
Campaign Grouping Module
-------------------------
Groups incidents from the database into "campaigns" — clusters of
related activity that share a source IP or IAM username and occurred
within a 6-hour sliding window.

A campaign is a heuristic construct for investigative purposes.
It does not prove that all grouped incidents were performed by the
same actor — it surfaces them together so an analyst can judge.

Each campaign includes:
  - campaign_id          : deterministic SHA-256 key
  - source_ip / username : the shared pivot value
  - pivot_type           : 'source_ip' or 'username'
  - start_time / end_time
  - duration_hours
  - incidents            : ordered list (oldest first = attack chain)
  - technique_ids        : unique techniques observed across the campaign
  - top_attribution      : highest-scoring group from attributor.attribute()
  - all_attributions     : full ranked list (top 5)
  - likely_next_techs    : top-group techniques not yet observed
  - disclaimer           : attribution disclaimer
"""
import hashlib
from datetime import datetime, timedelta, timezone

from backend.database.db import get_all_incidents
from backend.attribution.attributor import attribute

WINDOW_HOURS = 6


def _parse_dt(val) -> datetime | None:
    """Parse a created_at value from the DB into a timezone-aware datetime."""
    if val is None:
        return None
    if isinstance(val, datetime):
        dt = val
    else:
        try:
            # ISO string from db.py serialisation
            dt = datetime.fromisoformat(str(val).replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _campaign_key(pivot_type: str, pivot_value: str, window_start: str) -> str:
    raw = f"{pivot_type}|{pivot_value}|{window_start}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def build_campaigns() -> list:
    """
    Load all incidents and group them into campaigns.

    Algorithm
    ---------
    For each pivot type (source_ip, username):
      1. Collect incidents that have a non-empty pivot value.
      2. Sort by created_at ascending.
      3. Walk the sorted list with a greedy 6-hour sliding window:
         open a new campaign on the first incident, extend it while
         incidents fall within 6 hours of the campaign's first incident,
         close and emit when a gap exceeds 6 hours.
      4. Only emit campaigns that contain ≥ 2 incidents (single-event
         incidents are not meaningful campaign clusters).
    """
    incidents = get_all_incidents()

    # Attach parsed datetime for sorting/windowing
    for inc in incidents:
        inc["_dt"] = _parse_dt(inc.get("created_at"))

    campaigns: list[dict] = []

    for pivot_type in ("source_ip", "username"):
        # Group incidents by their pivot value
        buckets: dict[str, list] = {}
        for inc in incidents:
            val = (inc.get(pivot_type) or "").strip()
            if not val:
                continue
            buckets.setdefault(val, []).append(inc)

        for pivot_value, group in buckets.items():
            # Sort oldest-first to build the attack chain
            group.sort(key=lambda x: x["_dt"] or datetime.min.replace(tzinfo=timezone.utc))

            # Sliding 6-hour window
            window: list = []
            for inc in group:
                dt = inc["_dt"]
                if not window:
                    window.append(inc)
                    continue

                window_start_dt = window[0]["_dt"]
                if (
                    window_start_dt is not None
                    and dt is not None
                    and dt - window_start_dt <= timedelta(hours=WINDOW_HOURS)
                ):
                    window.append(inc)
                else:
                    # Flush the current window as a campaign if large enough
                    if len(window) >= 2:
                        campaigns.append(
                            _build_campaign(pivot_type, pivot_value, window)
                        )
                    window = [inc]

            # Flush remainder
            if len(window) >= 2:
                campaigns.append(
                    _build_campaign(pivot_type, pivot_value, window)
                )

    # Sort most recent first
    campaigns.sort(
        key=lambda c: c.get("start_time") or "",
        reverse=True,
    )

    # Deduplicate: if the same set of incident IDs appears under both
    # source_ip and username pivots, keep only the first occurrence.
    seen_sets: list[frozenset] = []
    unique: list[dict] = []
    for c in campaigns:
        ids = frozenset(i["id"] for i in c["incidents"])
        if ids not in seen_sets:
            seen_sets.append(ids)
            unique.append(c)

    return unique


def get_campaign(campaign_id: str) -> dict | None:
    """Return a single campaign by its campaign_id, or None."""
    for c in build_campaigns():
        if c["campaign_id"] == campaign_id:
            return c
    return None


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _build_campaign(pivot_type: str, pivot_value: str, incidents: list) -> dict:
    start_dt = incidents[0]["_dt"]
    end_dt   = incidents[-1]["_dt"]

    start_str = start_dt.isoformat() if start_dt else None
    end_str   = end_dt.isoformat()   if end_dt   else None

    duration_hours = (
        round((end_dt - start_dt).total_seconds() / 3600, 2)
        if start_dt and end_dt and end_dt != start_dt
        else 0.0
    )

    # Collect unique non-null technique IDs from all incidents
    technique_ids = sorted({
        inc["mitre_technique_id"]
        for inc in incidents
        if inc.get("mitre_technique_id")
    })

    # Attribution
    attribution = attribute(technique_ids)
    ranked      = attribution["ranked_groups"]
    top5        = ranked[:5]

    top_group   = top5[0] if top5 else None
    likely_next = top_group["missing_techniques"][:8] if top_group else []

    # Build the attack chain (incidents in chronological order,
    # cleaned of internal fields)
    chain = []
    for inc in incidents:
        chain.append({
            "id":                   inc["id"],
            "title":                inc.get("title"),
            "event_name":           inc.get("event_name"),
            "username":             inc.get("username"),
            "source_ip":            inc.get("source_ip"),
            "severity":             inc.get("severity"),
            "risk_score":           inc.get("risk_score"),
            "mitre_technique_id":   inc.get("mitre_technique_id"),
            "mitre_technique_name": inc.get("mitre_technique_name"),
            "status":               inc.get("status"),
            "created_at":           inc.get("created_at"),
        })

    campaign_id = _campaign_key(pivot_type, pivot_value, start_str or "")

    return {
        "campaign_id":      campaign_id,
        "pivot_type":       pivot_type,
        "pivot_value":      pivot_value,
        "start_time":       start_str,
        "end_time":         end_str,
        "duration_hours":   duration_hours,
        "incident_count":   len(incidents),
        "technique_ids":    technique_ids,
        "incidents":        chain,                  # attack chain, oldest first
        "top_attribution":  top_group,
        "all_attributions": top5,
        "likely_next_techniques": likely_next,
        "disclaimer":       attribution["disclaimer"],
    }
