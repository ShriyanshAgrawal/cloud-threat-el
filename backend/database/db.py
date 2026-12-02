import os
import hashlib
from datetime import datetime

from dotenv import load_dotenv
from sqlalchemy import create_engine, text, inspect as sa_inspect

load_dotenv()

DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_HOST = os.getenv("DB_HOST")
DB_NAME = os.getenv("DB_NAME")

DATABASE_URL = (
    f"mysql+pymysql://{DB_USER}:{DB_PASSWORD}"
    f"@{DB_HOST}/{DB_NAME}"
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)


# ---------------------------------------------------------------------------
# IOC helpers
# ---------------------------------------------------------------------------

def save_iocs(indicators):
    """
    Insert new IOC indicators.  Uses INSERT IGNORE so duplicates
    (same indicator + source) are silently skipped.
    Returns the number of rows actually inserted.
    """
    saved = 0
    now = datetime.utcnow()

    with engine.begin() as conn:
        for item in indicators:
            indicator_value = item.get("indicator")
            if not indicator_value:
                continue

            result = conn.execute(
                text("""
                    INSERT IGNORE INTO iocs
                        (indicator, indicator_type, source,
                         severity, confidence, first_seen, last_seen)
                    VALUES
                        (:indicator, :indicator_type, :source,
                         :severity, :confidence, :first_seen, :last_seen)
                """),
                {
                    "indicator":      indicator_value,
                    "indicator_type": item.get("type") or item.get("indicator_type", "UNKNOWN"),
                    "source":         item.get("source", "AlienVault OTX"),
                    "severity":       item.get("severity", "UNASSESSED"),
                    "confidence":     item.get("confidence", 50),
                    "first_seen":     now,
                    "last_seen":      now,
                }
            )
            saved += max(result.rowcount, 0)

    return saved


def get_all_iocs():
    """Return all stored IOC indicators, most recent first."""
    with engine.connect() as conn:
        result = conn.execute(
            text("""
                SELECT id, indicator, indicator_type, source,
                       severity, confidence, first_seen, last_seen
                FROM iocs
                ORDER BY id DESC
            """)
        )
        rows = []
        for row in result.mappings().all():
            r = dict(row)
            # Serialize datetime objects for JSON
            for key in ("first_seen", "last_seen"):
                if isinstance(r.get(key), datetime):
                    r[key] = r[key].isoformat()
            rows.append(r)
        return rows


# ---------------------------------------------------------------------------
# Incident helpers
# ---------------------------------------------------------------------------

def save_incidents(incidents):
    """
    Insert new incidents using a SHA-256 deduplication key.
    Returns the number of rows actually inserted.
    """
    saved = 0

    with engine.begin() as conn:
        for item in incidents:
            event_name        = item.get("event", "Unknown")
            source_ip         = item.get("source_ip") or ""
            matched_indicator = item.get("matched_indicator") or ""

            unique_value = "|".join([event_name, source_ip, matched_indicator])
            incident_key = hashlib.sha256(unique_value.encode()).hexdigest()

            # Risk score
            from backend.utils.risk_scoring import calculate_risk_score
            risk_score = calculate_risk_score(
                severity=item.get("severity", "MEDIUM"),
                ioc_confidence=item.get("confidence", 50),
                has_ioc_match=bool(matched_indicator),
            )

            result = conn.execute(
                text("""
                    INSERT IGNORE INTO incidents
                        (incident_key, title, event_name, username,
                         source_ip, severity, description,
                         matched_indicator, matched_source,
                         mitre_technique_id, mitre_technique_name,
                         status, risk_score)
                    VALUES
                        (:incident_key, :title, :event_name, :username,
                         :source_ip, :severity, :description,
                         :matched_indicator, :matched_source,
                         :mitre_technique_id, :mitre_technique_name,
                         'Open', :risk_score)
                """),
                {
                    "incident_key":        incident_key,
                    "title":               item.get("title", f"Security Incident: {event_name}"),
                    "event_name":          event_name,
                    "username":            item.get("username"),
                    "source_ip":           source_ip or None,
                    "severity":            item.get("severity", "MEDIUM"),
                    "description":         item.get("description"),
                    "matched_indicator":   matched_indicator or None,
                    "matched_source":      item.get("matched_source"),
                    "mitre_technique_id":  item.get("mitre_technique_id"),
                    "mitre_technique_name": item.get("mitre_technique_name"),
                    "risk_score":          risk_score,
                }
            )
            saved += max(result.rowcount, 0)

    return saved


def get_all_incidents():
    """Return all incidents ordered by creation time, most recent first."""
    with engine.connect() as conn:
        result = conn.execute(
            text("""
                SELECT id, incident_key, title, event_name, username,
                       source_ip, severity, description,
                       matched_indicator, matched_source,
                       mitre_technique_id, mitre_technique_name,
                       status, investigation_notes, risk_score,
                       feedback, created_at
                FROM incidents
                ORDER BY created_at DESC
            """)
        )
        rows = []
        for row in result.mappings().all():
            r = dict(row)
            if isinstance(r.get("created_at"), datetime):
                r["created_at"] = r["created_at"].isoformat()
            rows.append(r)
        return rows


def update_incident(incident_id, status, notes=None):
    """
    Update an incident's status and investigation notes.
    Records the change in incident_history.
    Returns True on success, False if the incident was not found.
    Raises ValueError for invalid status values.
    """
    allowed_statuses = ["Open", "Investigating", "Resolved"]
    if status not in allowed_statuses:
        raise ValueError(f"Invalid incident status '{status}'. "
                         f"Allowed: {allowed_statuses}")

    with engine.begin() as conn:
        existing = conn.execute(
            text("SELECT status, investigation_notes FROM incidents WHERE id = :id"),
            {"id": incident_id}
        ).mappings().first()

        if not existing:
            return False

        previous_status = existing["status"]

        conn.execute(
            text("""
                UPDATE incidents
                SET status = :status,
                    investigation_notes = :notes
                WHERE id = :id
            """),
            {"status": status, "notes": notes, "id": incident_id}
        )

        conn.execute(
            text("""
                INSERT INTO incident_history
                    (incident_id, previous_status, new_status, investigation_notes)
                VALUES
                    (:id, :previous, :new, :notes)
            """),
            {
                "id":       incident_id,
                "previous": previous_status,
                "new":      status,
                "notes":    notes,
            }
        )

    return True


def get_incident_history(incident_id):
    """Return the status-change history for a specific incident."""
    with engine.connect() as conn:
        result = conn.execute(
            text("""
                SELECT id, incident_id, previous_status, new_status,
                       investigation_notes, changed_at
                FROM incident_history
                WHERE incident_id = :id
                ORDER BY changed_at ASC
            """),
            {"id": incident_id}
        )
        rows = []
        for row in result.mappings().all():
            r = dict(row)
            if isinstance(r.get("changed_at"), datetime):
                r["changed_at"] = r["changed_at"].isoformat()
            rows.append(r)
        return rows


def get_dashboard_stats():
    """Return aggregate statistics used by the dashboard endpoint."""
    with engine.connect() as conn:
        total_iocs = conn.execute(
            text("SELECT COUNT(*) FROM iocs")
        ).scalar() or 0

        total_incidents = conn.execute(
            text("SELECT COUNT(*) FROM incidents")
        ).scalar() or 0

        open_incidents = conn.execute(
            text("SELECT COUNT(*) FROM incidents WHERE status = 'Open'")
        ).scalar() or 0

        investigating = conn.execute(
            text("SELECT COUNT(*) FROM incidents WHERE status = 'Investigating'")
        ).scalar() or 0

        resolved = conn.execute(
            text("SELECT COUNT(*) FROM incidents WHERE status = 'Resolved'")
        ).scalar() or 0

        severity_dist = conn.execute(
            text("""
                SELECT severity, COUNT(*) as cnt
                FROM incidents
                GROUP BY severity
            """)
        ).mappings().all()

        ioc_matches = conn.execute(
            text("""
                SELECT COUNT(*) FROM incidents
                WHERE matched_indicator IS NOT NULL
                  AND matched_indicator != ''
            """)
        ).scalar() or 0

    return {
        "total_iocs":       total_iocs,
        "total_incidents":  total_incidents,
        "open_incidents":   open_incidents,
        "investigating":    investigating,
        "resolved":         resolved,
        "ioc_matches":      ioc_matches,
        "severity_distribution": {
            row["severity"]: row["cnt"]
            for row in severity_dist
        },
    }


def save_honeytoken_ioc(source_ip: str) -> bool:
    """
    Insert a source IP into the iocs table with Honeytoken provenance.
    Uses INSERT IGNORE so duplicate IPs from the same source are skipped.
    Returns True if a new row was inserted.
    """
    if not source_ip:
        return False

    now = datetime.utcnow()
    with engine.begin() as conn:
        result = conn.execute(
            text("""
                INSERT IGNORE INTO iocs
                    (indicator, indicator_type, source,
                     severity, confidence, first_seen, last_seen)
                VALUES
                    (:indicator, 'IPv4', 'Honeytoken',
                     'CRITICAL', 95, :now, :now)
            """),
            {"indicator": source_ip, "now": now}
        )
    return result.rowcount > 0


# ---------------------------------------------------------------------------
# Source reputation helpers
# ---------------------------------------------------------------------------

def _ensure_source_reputation(conn, source: str, total_iocs: int = 0) -> None:
    """
    Insert a source_reputation row if one does not already exist.
    Sets total_iocs on the first insert; subsequent calls are no-ops.
    """
    conn.execute(
        text("""
            INSERT IGNORE INTO source_reputation
                (source, reliability, hits, false_positives, total_iocs)
            VALUES
                (:source, 0.5, 0, 0, :total_iocs)
        """),
        {"source": source, "total_iocs": total_iocs}
    )


def get_source_reliability(source: str) -> float:
    """
    Return the current reliability score (0–1) for a source.
    Returns 0.5 (neutral default) if the source is not yet tracked.
    """
    if not source:
        return 0.5
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT reliability FROM source_reputation WHERE source = :s"),
            {"s": source}
        ).mappings().first()
    return float(row["reliability"]) if row else 0.5


def set_incident_feedback(incident_id: int, feedback: str) -> dict:
    """
    Record analyst feedback on an IOC-matched incident.

    feedback must be 'TruePositive' or 'FalsePositive'.

    Side-effects
    ------------
    - Writes feedback to the incidents row.
    - Upserts the matched_source into source_reputation.
    - Adjusts reliability:  TP → +0.05 clamped to 1.0
                            FP → -0.10 clamped to 0.0
    - Increments hits (TP) or false_positives (FP) counters.

    Returns a dict with the updated reputation row.
    Raises ValueError for unrecognised feedback values.
    """
    allowed = ("TruePositive", "FalsePositive")
    if feedback not in allowed:
        raise ValueError(f"feedback must be one of {allowed}")

    with engine.begin() as conn:
        # Fetch the incident to get its matched_source
        inc = conn.execute(
            text("""
                SELECT id, matched_source, matched_indicator
                FROM incidents
                WHERE id = :id
            """),
            {"id": incident_id}
        ).mappings().first()

        if not inc:
            raise LookupError(f"Incident {incident_id} not found")

        # Write the feedback field
        conn.execute(
            text("UPDATE incidents SET feedback = :fb WHERE id = :id"),
            {"fb": feedback, "id": incident_id}
        )

        source = (inc["matched_source"] or "").strip()
        if not source:
            # No source to adjust — still record the feedback
            return {"source": None, "reliability": None}

        # Count how many IOCs this source has contributed
        total_iocs_row = conn.execute(
            text("SELECT COUNT(*) FROM iocs WHERE source = :s"),
            {"s": source}
        ).scalar() or 0

        _ensure_source_reputation(conn, source, total_iocs=total_iocs_row)

        if feedback == "TruePositive":
            conn.execute(
                text("""
                    UPDATE source_reputation
                    SET hits        = hits + 1,
                        reliability = LEAST(reliability + 0.05, 1.0),
                        total_iocs  = :total
                    WHERE source = :s
                """),
                {"s": source, "total": total_iocs_row}
            )
        else:  # FalsePositive
            conn.execute(
                text("""
                    UPDATE source_reputation
                    SET false_positives = false_positives + 1,
                        reliability     = GREATEST(reliability - 0.10, 0.0),
                        total_iocs      = :total
                    WHERE source = :s
                """),
                {"s": source, "total": total_iocs_row}
            )

        updated = conn.execute(
            text("""
                SELECT source, reliability, hits, false_positives, total_iocs
                FROM source_reputation
                WHERE source = :s
            """),
            {"s": source}
        ).mappings().first()

    return dict(updated) if updated else {}


def get_all_source_reputations() -> list:
    """Return all source_reputation rows, ordered by reliability descending."""
    with engine.connect() as conn:
        result = conn.execute(
            text("""
                SELECT source, reliability, hits, false_positives,
                       total_iocs, updated_at
                FROM source_reputation
                ORDER BY reliability DESC
            """)
        )
        rows = []
        for row in result.mappings().all():
            r = dict(row)
            if isinstance(r.get("updated_at"), datetime):
                r["updated_at"] = r["updated_at"].isoformat()
            rows.append(r)
        return rows


def sync_source_ioc_counts() -> None:
    """
    Recalculate total_iocs for every source and upsert into
    source_reputation.  Called by the intel-quality endpoint so
    counts stay accurate even when new IOCs are collected between
    feedback events.
    """
    with engine.begin() as conn:
        counts = conn.execute(
            text("""
                SELECT source, COUNT(*) AS cnt
                FROM iocs
                WHERE source IS NOT NULL AND source != ''
                GROUP BY source
            """)
        ).mappings().all()

        for row in counts:
            conn.execute(
                text("""
                    INSERT INTO source_reputation (source, total_iocs)
                    VALUES (:s, :cnt)
                    ON DUPLICATE KEY UPDATE total_iocs = :cnt
                """),
                {"s": row["source"], "cnt": row["cnt"]}
            )


def test_database():
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    print("Database connected successfully")


if __name__ == "__main__":
    test_database()
