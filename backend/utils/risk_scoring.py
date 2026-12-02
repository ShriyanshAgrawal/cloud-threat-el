"""
Risk Scoring Module
-------------------
Rule-based risk scoring for detected security incidents.

Score range: 0–100.

Formula (three equal-weighted buckets):
  severity_component  = severity_score × 0.40
  ioc_component       = adjusted_confidence × 0.30
  context_component   = event-impact bonus × 0.30

The adjusted_confidence for the IOC bucket now incorporates source
reliability from the source_reputation table:

  adjusted_confidence = raw_confidence × source_reliability

where source_reliability is 0.0–1.0 (default 0.5 until analyst
feedback raises or lowers it).  This means a HIGH-severity IOC from
a source with many false-positive confirmations contributes less to
the risk score than the same IOC from a well-validated source.

The scoring is deterministic and fully explainable.
"""

SEVERITY_SCORES = {
    "CRITICAL": 100,
    "HIGH":     75,
    "MEDIUM":   45,
    "LOW":      20,
    "INFO":     5,
}

# Events that significantly raise risk due to irreversible or high-impact nature
HIGH_IMPACT_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "PutBucketPolicy",
    "DeleteBucketPolicy",
    "AttachUserPolicy",
    "PutUserPolicy",
    "CreateAccessKey",
    "AuthorizeSecurityGroupIngress",
}


def calculate_risk_score(
    severity: str = "MEDIUM",
    ioc_confidence: int = 50,
    has_ioc_match: bool = False,
    event_name: str = "",
    ioc_source: str = "",
) -> float:
    """
    Calculate a 0–100 risk score for a detected incident.

    Parameters
    ----------
    severity       : CRITICAL / HIGH / MEDIUM / LOW / INFO
    ioc_confidence : 0–100 confidence value from the IOC source
    has_ioc_match  : True when the event IP matched a threat indicator
    event_name     : CloudTrail event name (used for context bonus)
    ioc_source     : IOC source string; used to look up source reliability.
                     Empty string → uses the neutral default of 0.5.

    Returns
    -------
    float — rounded to one decimal place
    """
    # Clamp raw confidence to 0–100
    raw_confidence = max(0, min(100, int(ioc_confidence or 0)))

    # Look up source reliability and blend it into the confidence value.
    # Import here (not at module level) to avoid a circular-import chain
    # between db.py → risk_scoring.py at startup.
    reliability = _get_reliability(ioc_source)
    adjusted_confidence = raw_confidence * reliability

    # 40% — severity base
    base = SEVERITY_SCORES.get(severity.upper(), 20)
    severity_component = base * 0.40

    # 30% — IOC component
    if has_ioc_match:
        ioc_component = adjusted_confidence * 0.30
    else:
        # Without a match, source reliability has minimal influence.
        ioc_component = adjusted_confidence * 0.10

    # 30% — Context / event-impact component
    if event_name in HIGH_IMPACT_EVENTS:
        context_bonus = 30.0
    elif severity.upper() in ("CRITICAL", "HIGH"):
        context_bonus = 15.0
    else:
        context_bonus = 5.0

    score = severity_component + ioc_component + context_bonus
    return round(min(score, 100.0), 1)


def explain_risk_score(
    severity: str = "MEDIUM",
    ioc_confidence: int = 50,
    has_ioc_match: bool = False,
    event_name: str = "",
    ioc_source: str = "",
) -> dict:
    """
    Return the score along with a human-readable breakdown.
    Useful for the Detection Explainability feature.
    """
    reliability = _get_reliability(ioc_source)
    score = calculate_risk_score(
        severity=severity,
        ioc_confidence=ioc_confidence,
        has_ioc_match=has_ioc_match,
        event_name=event_name,
        ioc_source=ioc_source,
    )

    factors = []

    if severity.upper() in ("CRITICAL", "HIGH"):
        factors.append(f"Severity '{severity}' contributes a high base score.")
    else:
        factors.append(f"Severity '{severity}' contributes a moderate base score.")

    if has_ioc_match:
        adj = round(ioc_confidence * reliability)
        factors.append(
            f"Source IP matched a threat intelligence indicator "
            f"with raw confidence {ioc_confidence}% "
            f"(source reliability {round(reliability * 100)}% → "
            f"adjusted confidence {adj}%)."
        )
        if ioc_source:
            factors.append(
                f"Source '{ioc_source}' has reliability "
                f"{round(reliability * 100, 1)}% "
                f"(based on analyst feedback history)."
            )
    else:
        factors.append("No matching threat intelligence indicator found.")

    if event_name in HIGH_IMPACT_EVENTS:
        factors.append(
            f"'{event_name}' is a high-impact event "
            f"(irreversible or security-critical)."
        )

    return {
        "risk_score":        score,
        "severity":          severity,
        "source_reliability": round(reliability, 4),
        "factors":           factors,
    }


# ---------------------------------------------------------------------------
# Private
# ---------------------------------------------------------------------------

def _get_reliability(source: str) -> float:
    """
    Look up source reliability from the database.
    Returns 0.5 on any error (neutral default preserves existing behaviour).
    """
    if not source:
        return 0.5
    try:
        from backend.database.db import get_source_reliability
        return get_source_reliability(source)
    except Exception:
        return 0.5
