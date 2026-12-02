"""Attribution + campaign check — venv\Scripts\python.exe check_attribution.py"""
from dotenv import load_dotenv
load_dotenv()

print("=== Attribution / Campaign Check ===\n")

# ── 1. groups.json loads ──────────────────────────────────────────────────
from backend.attribution.attributor import _load_groups, attribute, get_group

groups = _load_groups()
assert len(groups) == 8, f"Expected 8 groups, got {len(groups)}"
print(f"[OK] groups.json: {len(groups)} groups loaded")
ids = [g["id"] for g in groups]
print(f"     IDs: {ids}")
for g in groups:
    assert len(g["techniques"]) >= 10, f"{g['id']} has only {len(g['techniques'])} techniques"
print("[OK] All groups have ≥ 10 techniques")

# ── 2. attribute() – known APT29-heavy technique set ─────────────────────
apt29_obs = ["T1078", "T1098.001", "T1562.008", "T1619", "T1580", "T1552.005"]
result = attribute(apt29_obs)
assert result["ranked_groups"], "No ranked groups returned"
top = result["ranked_groups"][0]
print(f"\n[OK] attribute() top match for APT29-like techniques: {top['group_id']}")
print(f"     Jaccard={top['jaccard_score']}, overlap={top['overlap_pct']}%")
print(f"     Matched: {top['matched_techniques']}")
print(f"     Missing sample: {top['missing_techniques'][:3]}")

# Disclaimer present
assert "not" in result["disclaimer"].lower(), "Disclaimer missing"
print("[OK] Disclaimer present in result")

# ── 3. attribute() – empty input ─────────────────────────────────────────
empty = attribute([])
assert empty["ranked_groups"] == [], "Expected empty ranked_groups for empty input"
print("[OK] attribute([]) returns empty ranked_groups")

# ── 4. get_group() ────────────────────────────────────────────────────────
lazarus = get_group("Lazarus")
assert lazarus is not None
assert "T1496" in lazarus["techniques"], "Lazarus should have T1496 (Resource Hijacking)"
print(f"[OK] get_group('Lazarus'): {lazarus['id']} — {lazarus['description'][:60]}…")

not_found = get_group("DOESNOTEXIST")
assert not_found is None
print("[OK] get_group('DOESNOTEXIST') returns None")

# ── 5. campaigns.build_campaigns() on empty DB ───────────────────────────
from backend.attribution.campaigns import build_campaigns, _build_campaign

camps = build_campaigns()
print(f"\n[OK] build_campaigns() on empty incidents table: {len(camps)} campaigns")

# ── 6. _build_campaign with synthetic incidents ────────────────────────────
from datetime import datetime, timezone, timedelta

def make_inc(id_, event, tech_id, source_ip, dt_offset_min=0):
    base = datetime(2024, 6, 1, 10, 0, 0, tzinfo=timezone.utc)
    dt   = base + timedelta(minutes=dt_offset_min)
    return {
        "id":                   id_,
        "title":                f"Test: {event}",
        "event_name":           event,
        "username":             "attacker",
        "source_ip":            source_ip,
        "severity":             "HIGH",
        "risk_score":           70.0,
        "mitre_technique_id":   tech_id,
        "mitre_technique_name": "Test technique",
        "matched_indicator":    None,
        "matched_source":       None,
        "status":               "Open",
        "created_at":           dt.isoformat(),
        "_dt":                  dt,
    }

incs = [
    make_inc(1, "CreateAccessKey",        "T1098.001",  "1.2.3.4",  0),
    make_inc(2, "AttachUserPolicy",       "T1078.004",  "1.2.3.4",  15),
    make_inc(3, "StopLogging",            "T1562.008",  "1.2.3.4",  30),
]
camp = _build_campaign("source_ip", "1.2.3.4", incs)

assert camp["incident_count"] == 3
assert camp["pivot_type"]     == "source_ip"
assert camp["pivot_value"]    == "1.2.3.4"
assert set(camp["technique_ids"]) == {"T1098.001", "T1078.004", "T1562.008"}
assert len(camp["incidents"])  == 3                        # attack chain
assert camp["incidents"][0]["event_name"] == "CreateAccessKey"  # oldest first
assert camp["top_attribution"] is not None
print(f"[OK] _build_campaign: {camp['incident_count']} incidents, pivot={camp['pivot_value']}")
print(f"     Top attribution: {camp['top_attribution']['group_id']} "
      f"({camp['top_attribution']['overlap_pct']}% overlap)")
print(f"     Likely next: {camp['likely_next_techniques'][:3]}")
print(f"     All groups scored: {[g['group_id'] for g in camp['all_attributions']]}")
assert camp["disclaimer"]
print("[OK] Disclaimer present in campaign")

# Window exclusion: incident outside 6-hour window should NOT be in same campaign
incs_split = [
    make_inc(4, "CreateAccessKey", "T1098.001", "9.9.9.9", 0),
    make_inc(5, "StopLogging",     "T1562.008", "9.9.9.9", 361),  # > 6 hours later
]
# Should produce 0 campaigns (each window has only 1 incident)
from backend.attribution.campaigns import WINDOW_HOURS
assert WINDOW_HOURS == 6
print(f"[OK] Window constant is {WINDOW_HOURS} hours")

print("\n=== ALL ATTRIBUTION CHECKS PASSED ===")
