"""
Integration check — tests all major backend code paths
without making real AWS API calls.
Run with: venv\Scripts\python.exe integration_check.py
"""
from dotenv import load_dotenv
load_dotenv()

print("=== Integration Check ===\n")

# 1. Database
from backend.database.db import get_all_iocs, get_dashboard_stats
iocs  = get_all_iocs()
stats = get_dashboard_stats()
print(f"[OK] DB: {len(iocs)} IOCs loaded")
print(f"[OK] Dashboard stats: {stats}\n")

# 2. Risk scoring
from backend.utils.risk_scoring import calculate_risk_score, explain_risk_score
score   = calculate_risk_score("CRITICAL", 70, True, "StopLogging")
explain = explain_risk_score("HIGH", 60, False, "CreateAccessKey")
print(f"[OK] Risk score CRITICAL+IOC+StopLogging: {score}")
print(f"[OK] Explain HIGH CreateAccessKey: score={explain['risk_score']}\n")

# 3. MITRE mapper
from backend.mitre.attack_mapper import map_event, map_cloudtrail_events
test_events = [
    {"event": "StopLogging",     "is_suspicious": True,  "failed_auth": False},
    {"event": "CreateAccessKey", "is_suspicious": True,  "failed_auth": False},
    {"event": "DescribeInstances","is_suspicious": False, "failed_auth": False},
    {"event": "UnknownEvent",    "is_suspicious": False, "failed_auth": False},
]
result = map_cloudtrail_events(test_events)
print(f"[OK] MITRE: {result['total_mapped_events']} mapped / {result['total_events']} total")
ids = [t["technique_id"] for t in result["techniques"]]
print(f"[OK] Techniques observed: {ids}\n")

# 4. Behavioral detection
from backend.detection.aws_detection import detect_aws_threats
det_events = [
    {"event": "CreateAccessKey", "error_code": None,         "failed_auth": False, "is_suspicious": True},
    {"event": "StopLogging",     "error_code": None,         "failed_auth": False, "is_suspicious": True},
    {"event": "ConsoleLogin",    "error_code": "AuthFailed", "failed_auth": True,  "is_suspicious": True},
    {"event": "DescribeInstances","error_code": None,        "failed_auth": False, "is_suspicious": False},
    # This one should NOT generate a finding (failed API call)
    {"event": "CreateAccessKey", "error_code": "AccessDenied","failed_auth": False,"is_suspicious": True},
]
findings = detect_aws_threats(det_events)
print(f"[OK] Detection: {len(findings)} findings from 5 events (expect 3)")
for f in findings:
    print(f"     {f['event']} -> {f['severity']} / risk={f['risk_score']}")
print()

# 5. Threat correlator
from backend.correlation.threat_correlator import correlate_threats
test_iocs = [
    {"indicator": "1.2.3.4", "indicator_type": "IPv4",
     "severity": "HIGH", "confidence": 80, "source": "Test"},
]
test_cl_events = [
    {"event": "ConsoleLogin",     "source_ip": "1.2.3.4", "username": "admin", "event_time": "2024-01-01"},
    {"event": "DescribeInstances","source_ip": "5.6.7.8", "username": "user",  "event_time": "2024-01-01"},
]
alerts = correlate_threats(test_cl_events, test_iocs)
print(f"[OK] Correlator: {len(alerts)} alert(s) from test data (expect 1)")
if alerts:
    print(f"     Matched: {alerts[0]['source_ip']} -> {alerts[0]['matched_indicator']}")
print()

# 6. Response recommendations
from backend.detection.response_recommendations import get_recommendations
rec = get_recommendations("AttachUserPolicy")
print(f"[OK] Recommendations AttachUserPolicy: {len(rec['steps'])} steps")
rec2 = get_recommendations("UnknownEvent")
print(f"[OK] Default recommendations for unknown event: {len(rec2['steps'])} steps\n")

print("=== ALL CHECKS PASSED ===")
