"""
Posture scoring module.

Formula:
  penalty(result) = severity_weight × exposure_factor × criticality_factor
  posture_score   = 100 × (1 − Σ(penalty of FAIL) / Σ(penalty of PASS+FAIL))
  clamped to [0, 100].

Severity weights: CRITICAL=10, HIGH=7, MEDIUM=4, LOW=1, INFO=0
Exposure factor:  1.5 if internet_reachable, else 1.0
Criticality:      1.5 if tag data-class=sensitive, else 1.0
ERROR and NA results are excluded from both numerator and denominator
but counted in coverage stats.
"""

from __future__ import annotations

from typing import Any

from mscan.core.models import CheckResult, Status

SEVERITY_WEIGHTS: dict[str, float] = {
    "CRITICAL": 10.0,
    "HIGH": 7.0,
    "MEDIUM": 4.0,
    "LOW": 1.0,
    "INFO": 0.0,
}


def _penalty(result: CheckResult) -> float:
    weight = SEVERITY_WEIGHTS.get(result.severity.value, 0.0)
    exposure = 1.5 if result.exposure.internet_reachable else 1.0
    critical = 1.5 if result.tags.get("data-class") == "sensitive" else 1.0
    return weight * exposure * critical


def compute_posture_score(results: list[CheckResult]) -> dict[str, Any]:
    """
    Compute the posture score and return it with a full breakdown.

    Returns a dict with:
      posture_score     : float 0-100
      fail_penalty      : total penalty of FAIL results
      max_penalty       : total possible penalty (PASS + FAIL)
      by_service        : {service: {pass, fail, compliance_pct}}
      by_cis_section    : {section: {pass, fail, compliance_pct}}
      top_contributors  : top 10 FAIL results by penalty (descending)
      coverage          : {total, pass, fail, error, na}
      breakdown         : dict for storage in score_history
    """
    fail_penalty = 0.0
    max_penalty = 0.0
    errors = nas = passes = fails = 0

    by_service: dict[str, dict[str, int]] = {}
    by_section: dict[str, dict[str, int]] = {}
    contributors: list[dict[str, Any]] = []

    for r in results:
        if r.status == Status.ERROR:
            errors += 1
            continue
        if r.status == Status.NA:
            nas += 1
            continue

        p = _penalty(r)
        svc = r.service
        sec = r.cis_section or "Uncategorised"

        by_service.setdefault(svc, {"pass": 0, "fail": 0})
        by_section.setdefault(sec, {"pass": 0, "fail": 0})

        if r.status == Status.FAIL:
            fails += 1
            fail_penalty += p
            max_penalty += p
            by_service[svc]["fail"] += 1
            by_section[sec]["fail"] += 1
            contributors.append(
                {
                    "check_id": r.check_id,
                    "resource_id": r.resource_id,
                    "service": r.service,
                    "severity": r.severity.value,
                    "penalty": round(p, 3),
                    "region": r.region,
                }
            )
        else:  # PASS
            passes += 1
            max_penalty += p
            by_service[svc]["pass"] += 1
            by_section[sec]["pass"] += 1

    score = (
        0.0
        if max_penalty == 0
        else max(0.0, min(100.0, 100 * (1 - fail_penalty / max_penalty)))
    )
    score = round(score, 1)

    # Compliance % per service and CIS section
    for d in list(by_service.values()) + list(by_section.values()):
        total = d["pass"] + d["fail"]
        d["compliance_pct"] = round(100 * d["pass"] / total, 1) if total else 100.0

    top10 = sorted(contributors, key=lambda x: -x["penalty"])[:10]

    breakdown = {
        "fail_penalty": round(fail_penalty, 3),
        "max_penalty": round(max_penalty, 3),
        "by_service": by_service,
        "by_cis_section": by_section,
    }

    return {
        "posture_score": score,
        "fail_penalty": round(fail_penalty, 3),
        "max_penalty": round(max_penalty, 3),
        "by_service": by_service,
        "by_cis_section": by_section,
        "top_contributors": top10,
        "coverage": {
            "total": passes + fails + errors + nas,
            "pass": passes,
            "fail": fails,
            "error": errors,
            "na": nas,
        },
        "breakdown": breakdown,
    }


def explain_score(scan_id: str) -> dict[str, Any]:
    """Load a scan from the DB and return its posture score with explanation."""
    from mscan.core.models import CheckResult as CR
    from mscan.core.models import Exposure
    from mscan.core.models import Severity as Sev
    from mscan.core.models import Status as S
    from mscan.db.repo import get_findings

    rows = get_findings(scan_id)
    results = [
        CR(
            check_id=r.check_id,
            service=r.service,
            region=r.region,
            resource_id=r.resource_id,
            resource_arn=r.resource_arn or "",
            status=S(r.status),
            severity=Sev(r.severity),
            cis_control=r.cis_control or "TBD",
            cis_section=r.cis_section or "TBD",
            title=r.title,
            evidence=r.evidence or {},
            tags=r.tags or {},
            exposure=Exposure(**(r.exposure or {})),
        )
        for r in rows
    ]
    result = compute_posture_score(results)
    result["scan_id"] = scan_id
    return result
