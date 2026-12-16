"""
mscan Flask Blueprint — mounted at /api in the main app.py.

All existing TI routes continue to work unchanged.
These new routes live under /api/* prefix.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

bp = Blueprint("mscan", __name__, url_prefix="/api")


@bp.route("/health")
def health():
    return jsonify({"status": "ok", "module": "mscan"})


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


@bp.route("/scans", methods=["POST"])
def start_scan():
    data = request.get_json(silent=True) or {}
    services = data.get("services") or None
    regions = data.get("regions") or None
    try:
        from mscan.core.orchestrator import run_scan

        summary = run_scan(services=services, regions=regions)
        return jsonify(
            {
                "scan_id": summary.scan_id,
                "total": summary.total,
                "passed": summary.passed,
                "failed": summary.failed,
                "errors": summary.errors,
                "duration_s": summary.duration_s,
                "status": "success",
            }
        ), 202
    except Exception as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 500


@bp.route("/scans")
def list_scans():
    from mscan.db.repo import list_scans as _ls

    rows = _ls()
    return jsonify(
        {
            "scans": [
                {
                    "id": r.id,
                    "started_at": str(r.started_at),
                    "status": r.status,
                    "region_scope": r.region_scope,
                }
                for r in rows
            ],
            "status": "success",
        }
    )


@bp.route("/scans/<scan_id>")
def get_scan(scan_id: str):
    from mscan.db.repo import get_scan as _gs

    row = _gs(scan_id)
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(
        {
            "scan": {
                "id": row.id,
                "started_at": str(row.started_at),
                "status": row.status,
            },
            "status": "success",
        }
    )


@bp.route("/scans/<scan_id>/findings")
def get_findings(scan_id: str):
    from mscan.db.repo import get_findings as _gf

    sev = request.args.get("severity")
    svc = request.args.get("service")
    status = request.args.get("status")
    rows = _gf(scan_id, severity=sev, service=svc, status=status)
    return jsonify(
        {
            "scan_id": scan_id,
            "total": len(rows),
            "findings": [
                {
                    "id": r.id,
                    "check_id": r.check_id,
                    "service": r.service,
                    "region": r.region,
                    "resource_id": r.resource_id,
                    "status": r.status,
                    "severity": r.severity,
                    "cis_control": r.cis_control,
                    "cis_section": r.cis_section,
                    "title": r.title,
                    "explanation": r.explanation,
                    "remediation_text": r.remediation_text,
                    "auto_fixable": r.auto_fixable,
                    "fixer_id": r.fixer_id,
                    "exposure": r.exposure,
                    "evidence": r.evidence,
                }
                for r in rows
            ],
            "status": "success",
        }
    )


# ---------------------------------------------------------------------------
# Posture score
# ---------------------------------------------------------------------------


@bp.route("/score/history")
def score_history():
    from mscan.db.repo import get_score_history

    rows = get_score_history()
    return jsonify(
        {
            "history": [
                {"scan_id": r.scan_id, "score": r.score, "timestamp": str(r.created_at)}
                for r in rows
            ],
            "status": "success",
        }
    )


@bp.route("/score/<scan_id>/explain")
def explain_score(scan_id: str):
    from mscan.scoring.posture import explain_score as _es

    return jsonify({**_es(scan_id), "status": "success"})


@bp.route("/compliance/<scan_id>")
def compliance(scan_id: str):
    from mscan.scoring.posture import explain_score as _es

    data = _es(scan_id)
    return jsonify(
        {
            "scan_id": scan_id,
            "posture_score": data["posture_score"],
            "by_service": data["by_service"],
            "by_cis_section": data["by_cis_section"],
            "status": "success",
        }
    )


# ---------------------------------------------------------------------------
# Remediation
# ---------------------------------------------------------------------------


@bp.route("/remediation/plan", methods=["POST"])
def create_plans():
    data = request.get_json(silent=True) or {}
    finding_ids = data.get("finding_ids", [])
    created_by = data.get("created_by", "analyst")
    from mscan.remediation.planner import create_plan

    plans = []
    errors = []
    for fid in finding_ids:
        try:
            p = create_plan(fid, created_by=created_by)
            plans.append(
                {
                    "id": p.id,
                    "state": p.state,
                    "risk_tier": p.risk_tier,
                    "diff": p.diff,
                    "blast_radius": p.blast_radius,
                }
            )
        except Exception as exc:
            errors.append({"finding_id": fid, "error": str(exc)})
    return jsonify({"plans": plans, "errors": errors, "status": "success"})


@bp.route("/remediation/plans")
def list_plans():
    from mscan.db.repo import list_plans as _lp

    return jsonify(
        {
            "plans": [
                {
                    "id": r.id,
                    "fixer_id": r.fixer_id,
                    "risk_tier": r.risk_tier,
                    "state": r.state,
                    "created_at": str(r.created_at),
                    "terraform_patch": r.terraform_patch,
                }
                for r in _lp()
            ],
            "status": "success",
        }
    )


@bp.route("/remediation/<plan_id>/approve", methods=["POST"])
def approve(plan_id: str):
    data = request.get_json(silent=True) or {}
    from mscan.remediation.approvals import approve_plan

    try:
        approve_plan(
            plan_id,
            approver=data.get("approver", "analyst"),
            notes=data.get("notes", ""),
            impact_acknowledged=data.get("impact_acknowledged", False),
        )
        return jsonify({"plan_id": plan_id, "status": "success"})
    except Exception as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 400


@bp.route("/remediation/<plan_id>/reject", methods=["POST"])
def reject(plan_id: str):
    data = request.get_json(silent=True) or {}
    from mscan.remediation.approvals import reject_plan

    reject_plan(
        plan_id, approver=data.get("approver", "analyst"), notes=data.get("notes", "")
    )
    return jsonify({"plan_id": plan_id, "status": "success"})


@bp.route("/remediation/<plan_id>/execute", methods=["POST"])
def execute(plan_id: str):
    data = request.get_json(silent=True) or {}
    force = data.get("force", False)
    from mscan.core.errors import ApprovalError, SafetyError
    from mscan.remediation.executor import execute_plan

    try:
        p = execute_plan(plan_id, actor=data.get("actor", "analyst"), force=force)
        return jsonify({"plan_id": plan_id, "state": p.state, "status": "success"})
    except (ApprovalError, SafetyError) as exc:
        return jsonify({"error": str(exc), "status": "refused"}), 403
    except Exception as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 500


@bp.route("/remediation/<plan_id>/rollback", methods=["POST"])
def rollback(plan_id: str):
    data = request.get_json(silent=True) or {}
    from mscan.remediation.executor import rollback_plan

    p = rollback_plan(
        plan_id,
        actor=data.get("actor", "analyst"),
        reason=data.get("reason", "manual rollback"),
    )
    return jsonify({"plan_id": plan_id, "state": p.state, "status": "success"})


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


@bp.route("/audit")
def audit_log():
    from mscan.db.repo import get_audit_log

    rows = get_audit_log()
    return jsonify(
        {
            "entries": [
                {
                    "id": r.id,
                    "event_type": r.event_type,
                    "actor": r.actor,
                    "resource_id": r.resource_id,
                    "details": r.details,
                    "entry_hash": r.entry_hash[:12] + "...",
                    "created_at": str(r.created_at),
                }
                for r in rows
            ],
            "status": "success",
        }
    )


@bp.route("/audit/verify")
def verify_audit():
    from mscan.audit.hashchain import verify_chain

    broken = verify_chain()
    return jsonify(
        {
            "chain_intact": broken is None,
            "first_broken_id": broken,
            "status": "success",
        }
    )


# ---------------------------------------------------------------------------
# Drift
# ---------------------------------------------------------------------------


@bp.route("/drift/events")
def drift_events():
    """
    Returns recent config-change CloudTrail events that may indicate drift.
    Reuses the existing cloudtrail_analyzer cache — no extra AWS call.
    """
    try:
        from backend.log_analysis.cloudtrail_analyzer import _cache_result
        from mscan.drift.trigger import DRIFT_EVENTS, process_events

        events = [e for e in (_cache_result or []) if e.get("event") in DRIFT_EVENTS]
        drift = process_events(events)
        return jsonify(
            {"drift_events": drift, "total": len(drift), "status": "success"}
        )
    except Exception as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


@bp.route("/reports/<scan_id>.html")
def report_html(scan_id: str):
    from mscan.reports.builder import generate_report

    path = generate_report(scan_id, fmt="html")
    from flask import send_file

    return send_file(path, mimetype="text/html")


@bp.route("/reports/<scan_id>.pdf")
def report_pdf(scan_id: str):
    from mscan.reports.builder import generate_report

    path = generate_report(scan_id, fmt="pdf")
    from flask import send_file

    return send_file(path, mimetype="application/pdf")


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


@bp.route("/evaluation/latest")
def evaluation():
    import json
    import os

    p = os.path.join("eval", "results", "metrics.json")
    if not os.path.exists(p):
        return jsonify(
            {"error": "No evaluation results yet. Run eval/evaluate.py"}
        ), 404
    with open(p) as f:
        return jsonify({**json.load(f), "status": "success"})
