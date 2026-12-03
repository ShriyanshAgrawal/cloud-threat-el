"""Post-simulation state check."""
from dotenv import load_dotenv; load_dotenv()
from backend.database.db import engine
from sqlalchemy import text

with engine.connect() as conn:
    print("=== Incidents (last 20) ===")
    rows = conn.execute(text("""
        SELECT id, event_name, severity, status, risk_score,
               mitre_technique_id, matched_indicator, feedback, created_at
        FROM incidents ORDER BY created_at DESC LIMIT 20
    """)).mappings().all()
    for r in rows:
        print(f"  #{r['id']:<3} {r['event_name']:<30} {r['severity']:<9} "
              f"risk={r['risk_score'] or '?':<6} mitre={r['mitre_technique_id'] or '-':<12} "
              f"ioc={r['matched_indicator'] or '-':<20} status={r['status']}")

    print("\n=== Honeytokens ===")
    ht = conn.execute(text("SELECT id, token_type, token_value, label FROM honeytokens")).mappings().all()
    for r in ht:
        print(f"  #{r['id']} {r['token_type']:<20} {r['token_value']:<40} {r['label']}")

    print("\n=== IOCs with source Honeytoken or Sim-KillChain ===")
    iocs = conn.execute(text(
        "SELECT indicator, indicator_type, source, severity, confidence "
        "FROM iocs WHERE source IN ('Honeytoken','Sim-KillChain','Demo') ORDER BY id DESC"
    )).mappings().all()
    for r in iocs:
        print(f"  {r['indicator']:<20} {r['indicator_type']:<8} {r['source']:<20} "
              f"sev={r['severity']} conf={r['confidence']}")

    print("\n=== Findings by severity ===")
    rows2 = conn.execute(text(
        "SELECT severity, COUNT(*) as cnt FROM incidents GROUP BY severity ORDER BY cnt DESC"
    )).mappings().all()
    for r in rows2:
        print(f"  {r['severity']:<12} {r['cnt']}")
