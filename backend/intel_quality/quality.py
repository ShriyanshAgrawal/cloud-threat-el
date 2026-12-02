"""
Intel Quality Engine
--------------------
Scores every stored IOC on three independently weighted dimensions:

  1. Source reliability (40%)
     The analyst-adjusted reliability score from source_reputation.
     Default 0.5 for new sources.

  2. Freshness (30%)
     Exponential half-life decay: score halves every 30 days since
     last_seen.  An indicator seen today scores 1.0; one seen 30 days
     ago scores 0.5; 60 days ago → 0.25; etc.

  3. Match history (30%)
     Whether this indicator has ever matched a CloudTrail event.
     Binary: 1.0 if matched at least once, 0.0 otherwise.

Overall quality score = (reliability × 0.40) + (freshness × 0.30) + (match × 0.30)
Clipped to [0.0, 1.0].

Labels
------
  GOOD  ≥ 0.70
  FAIR  0.40–0.69
  BAD   < 0.40
"""
import math
from datetime import datetime, timezone

from backend.database.db import (
    engine,
    get_all_iocs,
    get_all_source_reputations,
    sync_source_ioc_counts,
)
from sqlalchemy import text

HALF_LIFE_DAYS  = 30
GOOD_THRESHOLD  = 0.70
BAD_THRESHOLD   = 0.40


# ---------------------------------------------------------------------------
# Core scoring
# ---------------------------------------------------------------------------

def _freshness(last_seen_val) -> float:
    """
    Exponential decay since last_seen.
    Returns 1.0 for today, 0.5 at 30 days, 0.25 at 60 days, etc.
    Returns 0.5 (neutral) when last_seen is unavailable.
    """
    if last_seen_val is None:
        return 0.5

    if isinstance(last_seen_val, str):
        try:
            last_seen_val = datetime.fromisoformat(
                last_seen_val.replace("Z", "+00:00")
            )
        except ValueError:
            return 0.5

    if isinstance(last_seen_val, datetime):
        if last_seen_val.tzinfo is None:
            last_seen_val = last_seen_val.replace(tzinfo=timezone.utc)
        days_old = (datetime.now(timezone.utc) - last_seen_val).total_seconds() / 86400
        return math.pow(0.5, days_old / HALF_LIFE_DAYS)

    return 0.5


def _label(score: float) -> str:
    if score >= GOOD_THRESHOLD:
        return "GOOD"
    if score >= BAD_THRESHOLD:
        return "FAIR"
    return "BAD"


def score_indicator(
    ioc: dict,
    reliability_map: dict,
    matched_indicators: set,
) -> dict:
    """
    Score a single IOC dict (as returned by get_all_iocs()).

    Parameters
    ----------
    reliability_map     : {source_string: reliability_float}
    matched_indicators  : set of indicator values that have ever
                          appeared in an IOC-correlation alert

    Returns the ioc dict augmented with quality fields.
    """
    source      = (ioc.get("source") or "").strip()
    reliability = reliability_map.get(source, 0.5)
    freshness   = _freshness(ioc.get("last_seen"))
    matched     = 1.0 if ioc.get("indicator") in matched_indicators else 0.0

    quality_score = round(
        reliability * 0.40 + freshness * 0.30 + matched * 0.30,
        4,
    )
    quality_score = min(1.0, max(0.0, quality_score))

    return {
        **ioc,
        "reliability":    round(reliability, 4),
        "freshness":      round(freshness, 4),
        "ever_matched":   bool(matched),
        "quality_score":  quality_score,
        "quality_label":  _label(quality_score),
    }


# ---------------------------------------------------------------------------
# Aggregate report
# ---------------------------------------------------------------------------

def get_intel_quality_report() -> dict:
    """
    Build the full intel-quality report.

    Returns
    -------
    dict with:
      per_source      : list of source-level aggregates
      ioc_quality     : list of scored IOCs (all)
      label_counts    : {"GOOD": n, "FAIR": n, "BAD": n}
      summary         : totals for the dashboard header cards
    """
    # Ensure source_reputation has up-to-date IOC counts
    sync_source_ioc_counts()

    # Build reliability lookup
    reputations    = get_all_source_reputations()
    reliability_map = {r["source"]: float(r["reliability"]) for r in reputations}

    # Collect every indicator value that has ever matched an incident
    matched_indicators: set = set()
    with engine.connect() as conn:
        rows = conn.execute(
            text("""
                SELECT DISTINCT matched_indicator
                FROM incidents
                WHERE matched_indicator IS NOT NULL
                  AND matched_indicator != ''
            """)
        ).fetchall()
        matched_indicators = {r[0] for r in rows}

    # Score every IOC
    iocs   = get_all_iocs()
    scored = [score_indicator(ioc, reliability_map, matched_indicators) for ioc in iocs]

    # Label counts
    label_counts = {"GOOD": 0, "FAIR": 0, "BAD": 0}
    for s in scored:
        label_counts[s["quality_label"]] += 1

    # Per-source aggregates (merge reputation stats with scored IOC data)
    source_map: dict[str, dict] = {}
    for rep in reputations:
        src = rep["source"]
        source_map[src] = {
            "source":          src,
            "total_iocs":      rep["total_iocs"],
            "hits":            rep["hits"],
            "false_positives": rep["false_positives"],
            "reliability":     round(float(rep["reliability"]), 4),
            "hit_rate":        0.0,
            "good_count":      0,
            "fair_count":      0,
            "bad_count":       0,
        }

    # Accumulate IOC-level counts into the source buckets
    for s in scored:
        src = (s.get("source") or "").strip()
        if src not in source_map:
            # Source has IOCs but no reputation row yet (shouldn't happen
            # after sync, but handle gracefully)
            source_map[src] = {
                "source":          src,
                "total_iocs":      0,
                "hits":            0,
                "false_positives": 0,
                "reliability":     reliability_map.get(src, 0.5),
                "hit_rate":        0.0,
                "good_count":      0,
                "fair_count":      0,
                "bad_count":       0,
            }
        label = s["quality_label"]
        source_map[src][f"{label.lower()}_count"] += 1

    # Compute hit rate per source
    for src_data in source_map.values():
        total = src_data["total_iocs"]
        src_data["hit_rate"] = (
            round(src_data["hits"] / total, 4) if total > 0 else 0.0
        )

    per_source = sorted(
        source_map.values(),
        key=lambda x: (-x["reliability"], x["source"]),
    )

    return {
        "per_source":  per_source,
        "ioc_quality": scored,
        "label_counts": label_counts,
        "summary": {
            "total_iocs":    len(scored),
            "total_sources": len(per_source),
            "good":          label_counts["GOOD"],
            "fair":          label_counts["FAIR"],
            "bad":           label_counts["BAD"],
            "ever_matched":  sum(1 for s in scored if s["ever_matched"]),
        },
    }
