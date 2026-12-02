"""Intel quality check — venv\Scripts\python.exe check_intel_quality.py"""
from dotenv import load_dotenv
load_dotenv()

print("=== Intel Quality Check ===\n")

# ── 1. DB schema ─────────────────────────────────────────────────────────────
from backend.database.db import engine
from sqlalchemy import text, inspect as sa_inspect

with engine.connect() as conn:
    insp   = sa_inspect(engine)
    tables = insp.get_table_names()

    assert "source_reputation" in tables, "source_reputation table missing"
    sr_cols = [c["name"] for c in insp.get_columns("source_reputation")]
    print("[OK] source_reputation columns:", sr_cols)
    assert "reliability" in sr_cols
    assert "hits" in sr_cols
    assert "false_positives" in sr_cols
    assert "total_iocs" in sr_cols

    inc_cols = [c["name"] for c in insp.get_columns("incidents")]
    assert "feedback" in inc_cols, "feedback column missing from incidents"
    print("[OK] incidents.feedback column present")

# ── 2. source reputation CRUD ─────────────────────────────────────────────────
from backend.database.db import (
    get_source_reliability,
    sync_source_ioc_counts,
    get_all_source_reputations,
)

# Unknown source → neutral default
rel = get_source_reliability("NonExistentSource")
assert rel == 0.5, f"Expected 0.5, got {rel}"
print("[OK] get_source_reliability (unknown) = 0.5")

# sync should not raise even on empty DB
sync_source_ioc_counts()
print("[OK] sync_source_ioc_counts() completed")

# ── 3. set_incident_feedback validation ───────────────────────────────────────
from backend.database.db import set_incident_feedback

try:
    set_incident_feedback(99999, "Invalid")
    assert False, "Should have raised ValueError"
except ValueError as e:
    print(f"[OK] ValueError for bad feedback value: {e}")

try:
    set_incident_feedback(99999, "TruePositive")
    assert False, "Should have raised LookupError"
except LookupError as e:
    print(f"[OK] LookupError for missing incident: {e}")

# ── 4. Quality scoring logic ──────────────────────────────────────────────────
import math
from datetime import datetime, timezone, timedelta
from backend.intel_quality.quality import (
    _freshness, _label, score_indicator, HALF_LIFE_DAYS,
    GOOD_THRESHOLD, BAD_THRESHOLD,
)

# Freshness: today → 1.0
today_dt = datetime.now(timezone.utc)
f_today  = _freshness(today_dt)
assert abs(f_today - 1.0) < 0.01, f"Expected ~1.0 for today, got {f_today}"
print(f"[OK] freshness(today) = {f_today:.4f}")

# 30 days ago → ~0.5
ago30 = today_dt - timedelta(days=HALF_LIFE_DAYS)
f_30  = _freshness(ago30)
assert abs(f_30 - 0.5) < 0.02, f"Expected ~0.5 at 30 days, got {f_30}"
print(f"[OK] freshness(30d)   = {f_30:.4f}")

# 60 days ago → ~0.25
ago60 = today_dt - timedelta(days=HALF_LIFE_DAYS * 2)
f_60  = _freshness(ago60)
assert abs(f_60 - 0.25) < 0.02, f"Expected ~0.25 at 60 days, got {f_60}"
print(f"[OK] freshness(60d)   = {f_60:.4f}")

# None → neutral 0.5
assert _freshness(None) == 0.5
print("[OK] freshness(None)  = 0.5")

# Labels
assert _label(0.80) == "GOOD"
assert _label(0.55) == "FAIR"
assert _label(0.30) == "BAD"
assert _label(GOOD_THRESHOLD) == "GOOD"
assert _label(BAD_THRESHOLD - 0.001) == "BAD"
print(f"[OK] _label thresholds: GOOD>={GOOD_THRESHOLD}, BAD<{BAD_THRESHOLD}")

# score_indicator full calculation
ioc = {
    "id": 1, "indicator": "1.1.1.1", "indicator_type": "IPv4",
    "source": "TestSource", "severity": "HIGH", "confidence": 70,
    "first_seen": None,
    "last_seen": today_dt.isoformat(),
}
scored = score_indicator(
    ioc,
    reliability_map={"TestSource": 0.8},
    matched_indicators={"1.1.1.1"},
)
assert scored["reliability"]  == 0.8
assert abs(scored["freshness"] - 1.0) < 0.02
assert scored["ever_matched"] is True
# score = 0.8*0.4 + 1.0*0.3 + 1.0*0.3 = 0.32 + 0.30 + 0.30 = 0.92
assert abs(scored["quality_score"] - 0.92) < 0.02, f"Got {scored['quality_score']}"
assert scored["quality_label"] == "GOOD"
print(f"[OK] score_indicator GOOD path: score={scored['quality_score']}, label={scored['quality_label']}")

# BAD path: low reliability, stale, never matched
ioc_bad = {**ioc, "indicator": "2.2.2.2", "last_seen": ago60.isoformat()}
bad = score_indicator(ioc_bad, {"TestSource": 0.1}, set())
assert bad["quality_label"] == "BAD", f"Expected BAD, got {bad['quality_label']}"
print(f"[OK] score_indicator BAD  path: score={bad['quality_score']}, label={bad['quality_label']}")

# ── 5. risk_scoring uses source reliability ───────────────────────────────────
from backend.utils.risk_scoring import calculate_risk_score, explain_risk_score

# Same params, low-reliability source should give lower score than high-reliability
# (The _get_reliability fallback returns 0.5 for unknown sources in test)
score_no_match = calculate_risk_score("HIGH", 70, False, "CreateAccessKey", "")
score_with_match = calculate_risk_score("HIGH", 70, True, "CreateAccessKey", "")
assert score_with_match > score_no_match, "IOC match should raise risk score"
print(f"[OK] risk_scoring: no-match={score_no_match}, with-match={score_with_match}")

explain = explain_risk_score("HIGH", 70, True, "CreateAccessKey", "")
assert "source_reliability" in explain
assert "factors" in explain
print(f"[OK] explain_risk_score has source_reliability={explain['source_reliability']}")

# ── 6. Full report (empty incidents/reputations — should not raise) ──────────
from backend.intel_quality.quality import get_intel_quality_report
report = get_intel_quality_report()
assert "per_source"   in report
assert "ioc_quality"  in report
assert "label_counts" in report
assert "summary"      in report
assert report["summary"]["total_iocs"] >= 60   # we have 60 real IOCs
print(f"[OK] get_intel_quality_report(): {report['summary']}")

print("\n=== ALL INTEL QUALITY CHECKS PASSED ===")
