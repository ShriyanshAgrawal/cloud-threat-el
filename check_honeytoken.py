"""Honeytoken integration check — run with venv\Scripts\python.exe check_honeytoken.py"""
from dotenv import load_dotenv
load_dotenv()

print("=== Honeytoken Integration Check ===\n")

# 1. Table exists
from backend.database.db import engine
from sqlalchemy import text, inspect as sa_inspect

with engine.connect() as conn:
    insp   = sa_inspect(engine)
    tables = insp.get_table_names()
    assert "honeytokens" in tables, "honeytokens table missing!"
    cols   = [c["name"] for c in insp.get_columns("honeytokens")]
    print("[OK] honeytokens table columns:", cols)

# 2. CRUD
from backend.honeytoken.honeytoken import (
    add_honeytoken, list_honeytokens, delete_honeytoken, is_honeytoken
)

tok = add_honeytoken("access_key_id", "AKIATESTHONEYTOKEN00", "unit test key")
print("[OK] add_honeytoken:", tok)

toks = list_honeytokens()
assert any(t["token_value"] == "AKIATESTHONEYTOKEN00" for t in toks)
print(f"[OK] list_honeytokens: {len(toks)} token(s)")

# 3. is_honeytoken — must match even on AccessDenied
fake_event = {
    "event":            "DescribeInstances",
    "username":         "some-user",
    "source_ip":        "10.0.0.1",
    "access_key_id":    "AKIATESTHONEYTOKEN00",
    "error_code":       "AccessDenied",
    "request_parameters": {},
}
match = is_honeytoken(fake_event)
assert match is not None, "Expected a honeytoken match"
print(f"[OK] is_honeytoken (AccessKeyId, AccessDenied): {match['token_value']}")

no_match = is_honeytoken({
    "event": "ListBuckets", "username": "admin",
    "access_key_id": "AKIANORMAL", "request_parameters": {}
})
assert no_match is None, "Expected no match for normal key"
print("[OK] is_honeytoken (normal key — no match)")

# 4. detect_aws_threats — CRITICAL finding, risk_score=100, even with error_code
from backend.detection.aws_detection import detect_aws_threats

findings = detect_aws_threats([fake_event])
ht = [f for f in findings if f.get("category") == "Honeytoken Triggered"]
assert len(ht) == 1, f"Expected 1 honeytoken finding, got {len(ht)}"
print(f"[OK] detect_aws_threats: severity={ht[0]['severity']}, risk_score={ht[0]['risk_score']}")
assert ht[0]["severity"]   == "CRITICAL"
assert ht[0]["risk_score"] == 100.0

# 5. Source IP auto-inserted into iocs
with engine.connect() as conn:
    row = conn.execute(
        text("SELECT * FROM iocs WHERE indicator = :ip AND source = 'Honeytoken'"),
        {"ip": "10.0.0.1"}
    ).mappings().first()
assert row is not None, "Honeytoken IOC not auto-saved to iocs table"
print(f"[OK] Source IP auto-IOC: {dict(row)}")
assert row["severity"]   == "CRITICAL"
assert row["confidence"] == 95

# 6. Cleanup
deleted = delete_honeytoken(tok["id"])
assert deleted, "delete_honeytoken returned False"
with engine.begin() as conn:
    conn.execute(
        text("DELETE FROM iocs WHERE indicator = :ip AND source = 'Honeytoken'"),
        {"ip": "10.0.0.1"}
    )
print("[OK] Cleanup done\n")

print("=== ALL HONEYTOKEN CHECKS PASSED ===")
