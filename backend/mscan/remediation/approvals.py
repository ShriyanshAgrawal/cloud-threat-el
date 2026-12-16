"""Approval management — record and validate human approvals."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from mscan.audit.hashchain import append_audit
from mscan.core.errors import ApprovalError
from mscan.db.models import Approval, RemediationPlanRow
from mscan.db.repo import _session

APPROVAL_TTL_MINUTES = 30


def approve_plan(plan_id: str, approver: str, notes: str = "",
                 impact_acknowledged: bool = False) -> Approval:
    """
    Record a human approval for a plan.

    Transitions the plan from PENDING_APPROVAL → APPROVED and writes an audit entry.
    Raises ValueError if the plan is in an invalid state.
    """
    with _session() as s:
        plan = s.get(RemediationPlanRow, plan_id)
        if plan is None:
            raise ValueError(f"Plan {plan_id} not found")
        if plan.state not in ("PLANNED", "PENDING_APPROVAL"):
            raise ValueError(f"Plan {plan_id} is in state {plan.state}; cannot approve")
        if plan.risk_tier == 2 and not impact_acknowledged:
            raise ValueError(
                "Tier-2 plan requires impact_acknowledged=True before approval"
            )

        now = datetime.now(timezone.utc)
        plan.state = "APPROVED"
        plan.approved_by = approver
        plan.approved_at = now
        s.commit()

        approval = Approval(
            id=str(uuid4()),
            plan_id=plan_id,
            approved_by=approver,
            approved_at=now,
            decision="APPROVED",
            impact_acknowledged=impact_acknowledged,
            notes=notes or "",
        )
        s.add(approval)
        s.commit()
        s.refresh(approval)

    append_audit("RemediationPlan", plan_id, "APPROVED",
                 approver, {"notes": notes, "impact_acknowledged": impact_acknowledged})
    return approval


def reject_plan(plan_id: str, approver: str, notes: str = "") -> None:
    """Reject a plan — transitions it to REJECTED."""
    with _session() as s:
        plan = s.get(RemediationPlanRow, plan_id)
        if plan is None:
            raise ValueError(f"Plan {plan_id} not found")
        plan.state = "REJECTED"
        s.commit()

    append_audit("RemediationPlan", plan_id, "REJECTED",
                 approver, {"notes": notes})


def assert_approved(plan: RemediationPlanRow) -> None:
    """
    Raise ApprovalError unless the plan has a current, unexpired approval.

    Called by the executor before every apply().
    """
    if plan.state != "APPROVED":
        raise ApprovalError(
            f"Plan {plan.id} is in state '{plan.state}', not APPROVED."
        )
    if plan.approved_at is None:
        raise ApprovalError(f"Plan {plan.id} has no approval timestamp.")

    approved_at = plan.approved_at
    if approved_at.tzinfo is None:
        approved_at = approved_at.replace(tzinfo=timezone.utc)

    expiry = approved_at + timedelta(minutes=APPROVAL_TTL_MINUTES)
    if datetime.now(timezone.utc) > expiry:
        raise ApprovalError(
            f"Approval for plan {plan.id} expired at {expiry.isoformat()}."
        )
