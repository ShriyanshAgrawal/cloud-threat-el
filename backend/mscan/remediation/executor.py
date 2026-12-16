"""
Remediation executor.

Enforces ALL five safety conditions before touching AWS:
  1. Plan exists with a diff
  2. Snapshot taken immediately before apply
  3. Approval is current and unexpired
  4. Resource name matches allowed prefix (or override flag), not protected, not ignored
  5. Risk tier is 1 or 2 — tier 3 is advisory only

All changes use the remediator session. The only read it makes itself is the
mscan:ignore tag lookup (tag_guard), which uses the read-only scanner session.
On AWS the remediator session needs an MFA code (core/session.py); without valid
credentials execution and rollback stop before touching anything.
"""

from __future__ import annotations

from datetime import UTC, datetime

from botocore.exceptions import ClientError

from mscan.audit.hashchain import append_audit
from mscan.core.config import settings
from mscan.core.errors import (
    RemediationError,
    RemediatorCredentialError,
    SafetyError,
)
from mscan.core.session import end_remediator_session
from mscan.db.models import RemediationPlanRow
from mscan.db.repo import get_plan, get_result_by_id, save_plan
from mscan.remediation.approvals import assert_approved
from mscan.remediation.fixers import _base as fixer_base
from mscan.remediation.planner import _load_fixer
from mscan.remediation.snapshot import save_snapshot
from mscan.remediation.tag_guard import assert_not_ignored


def _check_safety(plan: RemediationPlanRow, finding, force: bool = False) -> None:
    """Raise SafetyError or ApprovalError if any safety condition is unmet."""

    # Condition 5 — tier 3 never executed
    if plan.risk_tier == 3:
        append_audit(
            "RemediationPlan",
            plan.id,
            "REFUSED_TIER3",
            "executor",
            {"fixer_id": plan.fixer_id},
        )
        raise SafetyError(
            f"Plan {plan.id} is tier 3 (advisory only) and will never be executed."
        )

    # Condition 3 — approval current
    assert_approved(plan)

    # Condition 4a — prefix allowlist. Match the human-readable name when the
    # finding carries one (security groups are identified by sg-xxxx ids, which
    # never carry the prefix); otherwise the resource id is the name.
    resource_id = finding.resource_id
    name = (finding.evidence or {}).get("resource_name") or resource_id
    allowed = settings.allowed_prefixes
    if not force and not any(name.startswith(p) for p in allowed):
        raise SafetyError(
            f"Resource '{name}' does not match allowed prefixes {allowed}. "
            f"Pass force=True (--i-know-what-im-doing) to override."
        )

    # Condition 4b — not in protected list (by id or by name)
    if (
        resource_id in settings.protected_resource_list
        or name in settings.protected_resource_list
    ):
        raise SafetyError(
            f"Resource '{resource_id}' is in PROTECTED_RESOURCES "
            "and cannot be modified."
        )

    # Condition 4c — not tagged mscan:ignore=true
    tags = finding.tags or {}
    if tags.get("mscan:ignore", "").lower() == "true":
        raise SafetyError(
            f"Resource '{resource_id}' is tagged mscan:ignore=true "
            "and is excluded from remediation."
        )


_EXPIRED_CODES = {"ExpiredToken", "ExpiredTokenException", "RequestExpired"}


def _credentials_expired(exc: Exception) -> bool:
    return (
        isinstance(exc, ClientError)
        and exc.response.get("Error", {}).get("Code") in _EXPIRED_CODES
    )


def _require_remediator_session(plan_id: str, action: str, actor: str) -> None:
    """Refuse to continue without valid remediator credentials (no fallback)."""
    try:
        fixer_base.get_remediator_session()
    except RemediatorCredentialError as exc:
        append_audit(
            "RemediationPlan",
            plan_id,
            "BLOCKED_NO_CREDENTIALS",
            actor,
            {"action": action, "reason": str(exc)},
        )
        raise


def execute_plan(
    plan_id: str, actor: str = "mscan", force: bool = False
) -> RemediationPlanRow:
    """
    Execute an approved remediation plan.

    Returns the updated plan row (state=EXECUTED or FAILED).
    Raises ApprovalError, SafetyError, or RemediationError on failure.
    On exception the plan is marked FAILED and automatic rollback is attempted.
    """
    plan = get_plan(plan_id)
    if plan is None:
        raise RemediationError(f"Plan {plan_id} not found")

    finding = get_result_by_id(plan.finding_id)
    if finding is None:
        raise RemediationError(f"Finding {plan.finding_id} not found")

    # Safety checks (raises on failure — no AWS calls made yet)
    _check_safety(plan, finding, force=force)
    # Live tag check. Applies even with force: the override covers the name prefix only.
    assert_not_ignored(finding, "execute", actor)
    # Valid remediator credentials before anything is snapshotted or changed.
    _require_remediator_session(plan_id, "execute", actor)

    fixer = _load_fixer(plan.fixer_id, finding)

    # Condition 2 — snapshot immediately before apply
    try:
        snapshot_data = fixer.snapshot_current()
        snapshot_ref = save_snapshot(plan_id, snapshot_data)
        plan.snapshot_ref = snapshot_ref
        save_plan(plan)
    except Exception as exc:
        raise RemediationError(f"Snapshot failed: {exc}") from exc

    # Mark EXECUTING
    plan.state = "EXECUTING"
    plan.executed_at = datetime.now(UTC)
    save_plan(plan)
    append_audit(
        "RemediationPlan",
        plan_id,
        "EXECUTING",
        actor,
        {"fixer_id": plan.fixer_id, "snapshot_ref": snapshot_ref},
    )

    # Apply (uses remediator session internally via fixer)
    try:
        fixer.apply()
    except Exception as exc:
        if _credentials_expired(exc):
            end_remediator_session()  # force a new MFA code; no further calls
        plan.state = "FAILED"
        save_plan(plan)
        append_audit(
            "RemediationPlan",
            plan_id,
            "FAILED",
            actor,
            {"error": str(exc), "snapshot_ref": snapshot_ref},
        )
        # Attempt automatic rollback
        try:
            rollback_plan(plan_id, actor=actor, reason=f"auto-rollback after: {exc}")
        except Exception:
            pass
        raise RemediationError(f"Execution failed: {exc}") from exc

    plan.state = "EXECUTED"
    save_plan(plan)
    append_audit(
        "RemediationPlan", plan_id, "EXECUTED", actor, {"fixer_id": plan.fixer_id}
    )
    return plan


def rollback_plan(
    plan_id: str, actor: str = "mscan", reason: str = "manual rollback"
) -> RemediationPlanRow:
    """Restore from snapshot and mark the plan ROLLED_BACK."""
    plan = get_plan(plan_id)
    if plan is None:
        raise RemediationError(f"Plan {plan_id} not found")
    if not plan.snapshot_ref:
        raise RemediationError(f"Plan {plan_id} has no snapshot; cannot roll back")

    finding = get_result_by_id(plan.finding_id)
    # Rollback changes AWS too, so it needs the same remediator credentials.
    _require_remediator_session(plan_id, "rollback", actor)
    fixer = _load_fixer(plan.fixer_id, finding)

    from mscan.remediation.snapshot import load_snapshot

    snapshot = load_snapshot(plan.snapshot_ref)
    fixer.rollback(snapshot)

    plan.state = "ROLLED_BACK"
    save_plan(plan)
    append_audit(
        "RemediationPlan",
        plan_id,
        "ROLLED_BACK",
        actor,
        {"reason": reason, "snapshot_ref": plan.snapshot_ref},
    )
    return plan
