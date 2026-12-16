"""Database repository — single module that speaks SQL for the mscan scanner."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as OrmSession
from sqlalchemy.orm import sessionmaker

from mscan.core.config import settings
from mscan.core.models import CheckResult, ScanSummary
from mscan.db.models import (
    Approval,
    AuditLog,
    Base,
    CheckResultRow,
    DriftEvent,
    DriftState,
    RemediationPlanRow,
    Scan,
    ScoreHistory,
)

_engine: Engine | None = None


def create_database_engine(db_url: str | None = None) -> Engine:
    url = db_url or settings.db_url
    opts = {"check_same_thread": False} if url.startswith("sqlite:") else {}
    return create_engine(url, connect_args=opts)


def create_tables(db_url: str | None = None) -> None:
    engine = create_database_engine(db_url)
    try:
        Base.metadata.create_all(engine)
    finally:
        engine.dispose()


def get_session_factory(db_url: str | None = None) -> sessionmaker:
    return sessionmaker(
        bind=create_database_engine(db_url),
        autoflush=False,
        expire_on_commit=False,
    )


def _get_engine() -> Engine:
    global _engine
    if _engine is None:
        _engine = create_database_engine()
        Base.metadata.create_all(_engine)
    return _engine


def _session() -> OrmSession:
    return OrmSession(_get_engine())


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


def save_scan(summary: ScanSummary) -> None:
    with _session() as s:
        row = Scan(
            id=summary.scan_id,
            started_at=summary.started_at,
            completed_at=summary.ended_at,
            status="COMPLETED",
            region_scope=summary.regions,
        )
        s.merge(row)
        s.commit()


def get_scan(scan_id: str) -> Scan | None:
    with _session() as s:
        return s.get(Scan, scan_id)


def list_scans() -> list[Scan]:
    with _session() as s:
        return list(s.scalars(select(Scan).order_by(Scan.started_at.desc())))


# ---------------------------------------------------------------------------
# Check results
# ---------------------------------------------------------------------------


def save_results(results: list[CheckResult], scan_id: str) -> None:
    with _session() as s:
        for r in results:
            row = CheckResultRow(
                id=str(uuid4()),
                scan_id=scan_id,
                check_id=r.check_id,
                service=r.service,
                region=r.region,
                resource_id=r.resource_id,
                resource_arn=r.resource_arn,
                status=r.status.value,
                severity=r.severity.value,
                cis_control=r.cis_control,
                cis_section=r.cis_section,
                title=r.title,
                evidence=r.evidence,
                explanation=r.explanation,
                remediation_text=r.remediation_text,
                auto_fixable=r.auto_fixable,
                fixer_id=r.fixer_id,
                exposure={
                    "internet_reachable": r.exposure.internet_reachable,
                    "exposed_ports": r.exposure.exposed_ports,
                },
                tags=r.tags,
                timestamp=r.timestamp,
            )
            s.add(row)
        s.commit()


def get_findings(
    scan_id: str,
    severity: str | None = None,
    service: str | None = None,
    status: str | None = None,
) -> list[CheckResultRow]:
    with _session() as s:
        q = select(CheckResultRow).where(CheckResultRow.scan_id == scan_id)
        if severity:
            q = q.where(CheckResultRow.severity == severity.upper())
        if service:
            q = q.where(CheckResultRow.service == service.lower())
        if status:
            q = q.where(CheckResultRow.status == status.upper())
        return list(s.scalars(q))


def get_result_by_id(result_id: str) -> CheckResultRow | None:
    with _session() as s:
        return s.get(CheckResultRow, result_id)


# ---------------------------------------------------------------------------
# Score history
# ---------------------------------------------------------------------------


def save_score(scan_id: str, score: float, breakdown: dict | None = None) -> None:
    with _session() as s:
        s.add(
            ScoreHistory(
                id=str(uuid4()), scan_id=scan_id, score=score, breakdown=breakdown or {}
            )
        )
        s.commit()


def get_score_history() -> list[ScoreHistory]:
    with _session() as s:
        return list(s.scalars(select(ScoreHistory).order_by(ScoreHistory.created_at)))


# ---------------------------------------------------------------------------
# Remediation plans
# ---------------------------------------------------------------------------


def save_plan(row: RemediationPlanRow) -> None:
    with _session() as s:
        s.merge(row)
        s.commit()


def get_plan(plan_id: str) -> RemediationPlanRow | None:
    with _session() as s:
        return s.get(RemediationPlanRow, plan_id)


def list_plans() -> list[RemediationPlanRow]:
    with _session() as s:
        return list(
            s.scalars(
                select(RemediationPlanRow).order_by(
                    RemediationPlanRow.created_at.desc()
                )
            )
        )


def save_approval(row: Approval) -> None:
    with _session() as s:
        s.add(row)
        s.commit()


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


def get_audit_log(limit: int = 500) -> list[AuditLog]:
    with _session() as s:
        return list(
            s.scalars(select(AuditLog).order_by(AuditLog.created_at).limit(limit))
        )


# ---------------------------------------------------------------------------
# Drift
# ---------------------------------------------------------------------------


def claim_drift_event(row: DriftEvent) -> bool:
    """Insert the event. Return False if its event_id was already processed."""
    with _session() as s:
        s.add(row)
        try:
            s.commit()
        except IntegrityError:
            s.rollback()
            return False
        return True


def finish_drift_event(
    event_id: str, latency_ms: float | None, new_findings: list[dict]
) -> None:
    with _session() as s:
        row = s.scalars(select(DriftEvent).where(DriftEvent.event_id == event_id)).one()
        row.detection_latency_ms = latency_ms
        row.new_findings = new_findings
        s.commit()


def list_drift_events(only_with_findings: bool = True) -> list[DriftEvent]:
    with _session() as s:
        rows = list(
            s.scalars(select(DriftEvent).order_by(DriftEvent.detected_at.desc()))
        )
    return [r for r in rows if r.new_findings] if only_with_findings else rows


def get_drift_state(key: str = "cloudtrail") -> DriftState | None:
    with _session() as s:
        return s.get(DriftState, key)


def save_drift_state(key: str, event_id: str | None, event_time: str | None) -> None:
    with _session() as s:
        s.merge(
            DriftState(
                key=key,
                last_event_id=event_id,
                last_event_time=event_time,
                updated_at=datetime.now(UTC),
            )
        )
        s.commit()
