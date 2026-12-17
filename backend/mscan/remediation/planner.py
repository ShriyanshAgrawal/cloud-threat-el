"""
Remediation planner — creates a dry-run plan from a FAIL finding.

No AWS writes happen here. The planner only reads the current config,
computes a before/after diff, determines the risk tier, and estimates
the blast radius.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from mscan.audit.hashchain import append_audit
from mscan.core.config import settings
from mscan.core.errors import FixerNotEnabledError, RemediationError
from mscan.db.models import CheckResultRow, RemediationPlanRow
from mscan.db.repo import get_result_by_id, save_plan

# Map fixer_id → risk tier
FIXER_TIERS: dict[str, int] = {
    # Tier 1 — safe, reversible config changes
    "s3_block_public_access": 1,
    "s3_enable_versioning": 1,
    "s3_enable_default_encryption": 1,
    "s3_enforce_tls_policy": 1,
    "cloudtrail_start_logging": 1,
    "cloudtrail_enable_log_validation": 1,
    "iam_password_policy_update": 1,
    "rds_enable_backup_retention": 1,
    # Tier 2 — may disrupt workloads
    "sg_revoke_open_admin_ports": 2,
    "rds_disable_public_access": 2,
    "ebs_enable_default_encryption": 2,
    # Tier 3 — advisory only, never executed
    "iam_remove_admin_policy": 3,
    "iam_delete_access_key": 3,
    "iam_enforce_root_mfa": 3,
    "ec2_enforce_imdsv2": 3,
}


NOT_ENABLED_REASON = "Fixer not enabled for real AWS (not in AWS_ENABLED_FIXERS)."


def ensure_fixer_enabled(
    fixer_id: str, entity: str, entity_id: str, event: str, actor: str
) -> None:
    """In AWS mode refuse fixers outside AWS_ENABLED_FIXERS, before any AWS call.

    Moto mode allows every fixer. The refusal is written to the audit trail.
    """
    if settings.demo_backend == "moto" or fixer_id in settings.enabled_fixers:
        return
    append_audit(
        entity,
        entity_id,
        event,
        actor,
        {"fixer_id": fixer_id, "reason": NOT_ENABLED_REASON},
    )
    raise FixerNotEnabledError(f"{NOT_ENABLED_REASON} ({fixer_id})")


def create_plan(
    finding_id: str, created_by: str = "mscan", override: bool = False
) -> RemediationPlanRow:
    """
    Create a RemediationPlan for a FAIL finding.

    Returns the persisted plan row. For tier-3 findings the plan is
    created as advisory — the executor will refuse to run it.
    Raises RemediationError if the finding has no fixer.
    """
    finding = get_result_by_id(finding_id)
    if finding is None:
        raise RemediationError(f"Finding {finding_id} not found")
    if finding.status != "FAIL":
        raise RemediationError(
            f"Finding {finding_id} has status {finding.status}; "
            "only FAIL findings can be remediated"
        )
    fixer_id = finding.fixer_id
    if not fixer_id:
        raise RemediationError(
            f"Finding {finding_id} ({finding.check_id}) has no fixer registered"
        )

    # Real AWS is limited to AWS_ENABLED_FIXERS (S3 only). Checked before any AWS call.
    ensure_fixer_enabled(fixer_id, "Finding", finding_id, "PLAN_BLOCKED", created_by)

    # Condition 4: never plan a change for a resource tagged mscan:ignore=true.
    from mscan.remediation.tag_guard import assert_not_ignored

    assert_not_ignored(finding, "plan", created_by)

    # The dry run reads the resource through the remediator role. Check those
    # credentials first: a fixer must never compute a diff from a failed read.
    from mscan.remediation.fixers import _base as fixer_base

    fixer_base.get_remediator_session()

    risk_tier = FIXER_TIERS.get(fixer_id, 3)

    # Load the fixer to compute the dry-run diff
    fixer = _load_fixer(fixer_id, finding)
    try:
        diff_before, diff_after, blast_radius = fixer.plan_diff()
    except Exception as exc:
        # No plan from an unreadable before-state; record why (no secrets in exc).
        append_audit(
            "Finding",
            finding_id,
            "PLAN_BLOCKED",
            created_by,
            {"fixer_id": fixer_id, "reason": str(exc)},
        )
        raise
    terraform_patch = fixer.to_terraform()  # R12: keep the fix as code

    plan = RemediationPlanRow(
        id=str(uuid4()),
        finding_id=finding_id,
        fixer_id=fixer_id,
        risk_tier=risk_tier,
        state="PENDING_APPROVAL",
        diff={"before": diff_before, "after": diff_after},
        blast_radius=blast_radius,
        terraform_patch=terraform_patch,
        created_by=created_by,
        created_at=datetime.now(UTC),
    )
    save_plan(plan)
    append_audit(
        "RemediationPlan",
        plan.id,
        "PLANNED",
        created_by,
        {
            "finding_id": finding_id,
            "fixer_id": fixer_id,
            "risk_tier": risk_tier,
            "diff": plan.diff,
        },
    )
    return plan


def _load_fixer(fixer_id: str, finding: CheckResultRow):
    """Import and instantiate the correct fixer class."""
    from mscan.remediation.fixers import FIXER_REGISTRY

    cls = FIXER_REGISTRY.get(fixer_id)
    if cls is None:
        raise RemediationError(f"No fixer class registered for '{fixer_id}'")
    return cls(finding)
