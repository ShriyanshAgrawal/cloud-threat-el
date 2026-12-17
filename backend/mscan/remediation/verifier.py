"""Post-fix verifier: rescan the resource, mark VERIFIED or FAILED_VERIFY."""

from __future__ import annotations

import importlib
from datetime import UTC, datetime

from mscan.audit.hashchain import append_audit
from mscan.core.errors import RemediationError
from mscan.core.registry import CheckContext, registry
from mscan.core.session import get_scanner_session
from mscan.db.models import RemediationPlanRow
from mscan.db.repo import get_plan, get_result_by_id, save_plan


def verify_plan(plan_id: str, actor: str = "mscan") -> RemediationPlanRow:
    """
    Rescan only the affected resource to confirm the fix worked.

    - Marks VERIFIED if the check now passes.
    - Marks FAILED_VERIFY if it still fails or raises.
    - Runs all other checks on the same resource as a regression check;
      logs any new failures in the audit entry.
    """
    plan = get_plan(plan_id)
    if plan is None:
        raise RemediationError(f"Plan {plan_id} not found")
    # FAILED_VERIFY may be re-checked: verification is a read-only rescan.
    if plan.state not in ("EXECUTED", "FAILED_VERIFY"):
        raise RemediationError(
            f"Plan {plan_id} is in state {plan.state}; expected EXECUTED"
        )

    finding = get_result_by_id(plan.finding_id)
    if finding is None:
        raise RemediationError(f"Finding {plan.finding_id} not found")

    # Load all check modules so the registry is populated
    for mod in [
        "mscan.checks.s3",
        "mscan.checks.iam",
        "mscan.checks.ec2",
        "mscan.checks.vpc",
        "mscan.checks.rds",
        "mscan.checks.cloudtrail",
    ]:
        try:
            importlib.import_module(mod)
        except ImportError:
            pass

    session = get_scanner_session()
    ctx = CheckContext(session=session, region=finding.region)

    # Run the specific check
    metas = [m for m in registry.list_checks() if m.check_id == finding.check_id]
    if not metas:
        plan.state = "FAILED_VERIFY"
        save_plan(plan)
        append_audit(
            "RemediationPlan",
            plan_id,
            "FAILED_VERIFY",
            actor,
            {"reason": f"Check {finding.check_id} not found in registry"},
        )
        return plan

    results = registry.run_check(metas[0], ctx, scan_id="verify")
    target = [r for r in results if r.resource_id == finding.resource_id]

    verified = any(r.status.value == "PASS" for r in target)

    # Regression: a check on the same resource that was NOT failing in the
    # original scan but fails now. Failures that already existed are not regressions.
    from mscan.db.repo import get_findings

    failed_before = {
        f.check_id
        for f in get_findings(finding.scan_id, status="FAIL")
        if f.resource_id == finding.resource_id
    }
    service_metas = registry.list_checks(services=[finding.service])
    regressions = []
    for m in service_metas:
        if m.check_id == finding.check_id or m.check_id in failed_before:
            continue
        for r in registry.run_check(m, ctx, scan_id="verify-regression"):
            if r.resource_id == finding.resource_id and r.status.value == "FAIL":
                regressions.append({"check_id": r.check_id, "title": r.title})

    plan.state = "VERIFIED" if verified else "FAILED_VERIFY"
    plan.verified_at = datetime.now(UTC)
    save_plan(plan)
    append_audit(
        "RemediationPlan",
        plan_id,
        "VERIFIED" if verified else "FAILED_VERIFY",
        actor,
        {"target_pass": verified, "regressions": regressions},
    )
    return plan
