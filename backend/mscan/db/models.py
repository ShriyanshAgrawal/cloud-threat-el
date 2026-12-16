"""SQLAlchemy persistence models for scans and remediation auditing."""

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _new_id() -> str:
    """Generate a stable string identifier."""
    return str(uuid4())


def _utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Base class for scanner database models."""


class Scan(Base):
    """One scanner run."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(32), default="RUNNING")
    region_scope: Mapped[list[str] | None] = mapped_column(JSON)


class CheckResultRow(Base):
    """A persisted check result, including PASS, FAIL, ERROR, and NA states."""

    __tablename__ = "check_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    check_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    service: Mapped[str] = mapped_column(String(64), nullable=False)
    region: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(512), nullable=False)
    resource_arn: Mapped[str | None] = mapped_column(String(1024))
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    cis_control: Mapped[str | None] = mapped_column(String(128))
    cis_section: Mapped[str | None] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    explanation: Mapped[str] = mapped_column(Text, default="")
    remediation_text: Mapped[str] = mapped_column(Text, default="")
    auto_fixable: Mapped[bool] = mapped_column(Boolean, default=False)
    fixer_id: Mapped[str | None] = mapped_column(String(128))
    exposure: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    tags: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now
    )


class RemediationPlanRow(Base):
    """A remediation plan with its approval and execution lifecycle metadata."""

    __tablename__ = "remediation_plans"
    __table_args__ = (
        CheckConstraint("risk_tier IN (1, 2, 3)", name="ck_plan_risk_tier"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("check_results.id"), nullable=False, index=True
    )
    fixer_id: Mapped[str] = mapped_column(String(128), nullable=False)
    risk_tier: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(32), default="PLANNED")
    diff: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    blast_radius: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now
    )
    approved_by: Mapped[str | None] = mapped_column(String(256))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    snapshot_ref: Mapped[str | None] = mapped_column(String(1024))
    terraform_patch: Mapped[str | None] = mapped_column(Text)


class Approval(Base):
    """A human decision recorded against a remediation plan."""

    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    plan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("remediation_plans.id", ondelete="CASCADE"),
        nullable=False,
    )
    approved_by: Mapped[str] = mapped_column(String(256), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now
    )
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    impact_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text)


class AuditLog(Base):
    """An append-oriented audit event with hash-chain fields."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    actor: Mapped[str] = mapped_column(String(256), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(512))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now
    )


class ScoreHistory(Base):
    """Posture score snapshot associated with a scan."""

    __tablename__ = "score_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    score: Mapped[float] = mapped_column(Float, nullable=False)
    breakdown: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now
    )


class DriftEvent(Base):
    """One processed CloudTrail change event. ``event_id`` is unique so a replayed
    event is recognised and skipped."""

    __tablename__ = "drift_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    event_id: Mapped[str] = mapped_column(String(256), nullable=False, unique=True)
    event_name: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(512))
    actor: Mapped[str] = mapped_column(String(256), nullable=False, default="unknown")
    event_time: Mapped[str] = mapped_column(String(64), default="")
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now
    )
    detection_latency_ms: Mapped[float | None] = mapped_column(Float)
    new_findings: Mapped[list[Any]] = mapped_column(JSON, default=list)


class DriftState(Base):
    """Poller cursor: the newest event seen, so a restart resumes where it stopped."""

    __tablename__ = "drift_state"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_event_id: Mapped[str | None] = mapped_column(String(256))
    last_event_time: Mapped[str | None] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now
    )
