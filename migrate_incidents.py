"""
Migration script — creates/updates all required tables.

Run with: venv\Scripts\python.exe migrate_incidents.py

Idempotent: safe to run multiple times.
"""
from dotenv import load_dotenv
load_dotenv()

from backend.database.db import engine
from sqlalchemy import text, inspect as sa_inspect

# ── incidents: columns added in v2 ──────────────────────────────────────────

INCIDENTS_COLS = [
    ("incident_key",         "VARCHAR(64) NULL"),
    ("title",                "VARCHAR(500) NULL"),
    ("event_name",           "VARCHAR(200) NULL"),
    ("username",             "VARCHAR(200) NULL"),
    ("source_ip",            "VARCHAR(100) NULL"),
    ("matched_indicator",    "VARCHAR(500) NULL"),
    ("matched_source",       "VARCHAR(200) NULL"),
    ("mitre_technique_id",   "VARCHAR(50) NULL"),
    ("mitre_technique_name", "VARCHAR(200) NULL"),
    ("status",               "VARCHAR(50) NULL DEFAULT 'Open'"),
    ("investigation_notes",  "TEXT NULL"),
    ("risk_score",           "FLOAT NULL"),
    # v3: analyst feedback for intel quality
    ("feedback",             "VARCHAR(20) NULL"),
]

with engine.begin() as conn:
    insp     = sa_inspect(engine)
    existing = [c["name"] for c in insp.get_columns("incidents")]
    print("incidents — existing columns:", existing)

    for col_name, col_def in INCIDENTS_COLS:
        if col_name not in existing:
            conn.execute(text(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_def}"))
            print(f"  Added: {col_name}")
        else:
            print(f"  Skip (exists): {col_name}")

    try:
        conn.execute(
            text("ALTER TABLE incidents ADD UNIQUE KEY unique_incident_key (incident_key)")
        )
        print("  Unique key added on incident_key")
    except Exception as exc:
        print(f"  Key note: {str(exc)[:100]}")

# ── honeytokens table ────────────────────────────────────────────────────────

print("\nhoneytokens table —")

with engine.begin() as conn:
    insp   = sa_inspect(engine)
    tables = insp.get_table_names()

    if "honeytokens" not in tables:
        conn.execute(text("""
            CREATE TABLE honeytokens (
                id          INT          NOT NULL AUTO_INCREMENT,
                token_type  VARCHAR(50)  NOT NULL,
                token_value VARCHAR(255) NOT NULL,
                label       VARCHAR(255) NOT NULL DEFAULT '',
                created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (id),
                UNIQUE KEY unique_honeytoken (token_value)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """))
        print("  Created honeytokens table.")
    else:
        print("  Table already exists — no action needed.")

# ── source_reputation table ──────────────────────────────────────────────────

print("\nsource_reputation table —")

with engine.begin() as conn:
    insp   = sa_inspect(engine)
    tables = insp.get_table_names()

    if "source_reputation" not in tables:
        conn.execute(text("""
            CREATE TABLE source_reputation (
                source          VARCHAR(200) NOT NULL,
                reliability     FLOAT        NOT NULL DEFAULT 0.5,
                hits            INT          NOT NULL DEFAULT 0,
                false_positives INT          NOT NULL DEFAULT 0,
                total_iocs      INT          NOT NULL DEFAULT 0,
                updated_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
                                             ON UPDATE CURRENT_TIMESTAMP,
                PRIMARY KEY (source)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """))
        print("  Created source_reputation table.")
    else:
        print("  Table already exists — no action needed.")

print("\nMigration complete.")
