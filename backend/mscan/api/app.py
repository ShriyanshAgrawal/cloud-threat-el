"""
mscan Flask Blueprint — mounted at /api in the main app.py.

All existing TI routes continue to work unchanged.
These new routes live under /api/* prefix.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request, send_file

from mscan.core.errors import FixerNotEnabledError, RemediatorCredentialError

# Load the remediation modules once, at startup. Imported lazily inside the routes,
# a module first loaded after its files changed on disk would be mixed with older
# copies already in memory (an ImportError for ensure_fixer_enabled was seen this way).
from mscan.remediation import executor as _executor  # noqa: E402, F401
from mscan.remediation import planner as _planner  # noqa: E402, F401

bp = Blueprint("mscan", __name__, url_prefix="/api")


@bp.route("/health")
def health():
    """Also tells the dashboard which data source it is looking at."""
    from mscan.core.config import settings

    mode = "fixtures" if settings.fixture_dir else settings.demo_backend
    return jsonify({"status": "ok", "module": "mscan", "mode": mode})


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
        except FixerNotEnabledError as exc:
            errors.append(
                {"finding_id": fid, "error": str(exc), "code": "fixer_not_enabled"}
            )
        except RemediatorCredentialError as exc:
            errors.append(
                {"finding_id": fid, "error": str(exc), "code": "mfa_required"}
            )
        except Exception as exc:
            errors.append({"finding_id": fid, "error": str(exc)})
    return jsonify({"plans": plans, "errors": errors, "status": "success"})


@bp.route("/remediation/plans")
def list_plans():
    from mscan.db.repo import get_result_by_id
    from mscan.db.repo import list_plans as _lp

    def _plan_json(r):
        finding = get_result_by_id(r.finding_id)
        diff = r.diff or {}
        return {
            "id": r.id,
            "finding_id": r.finding_id,
            "check_id": finding.check_id if finding else None,
            "resource_id": finding.resource_id if finding else None,
            "title": finding.title if finding else None,
            "fixer_id": r.fixer_id,
            "risk_tier": r.risk_tier,
            "state": r.state,
            "created_at": str(r.created_at),
            "created_by": r.created_by,
            "approved_by": r.approved_by,
            "approved_at": str(r.approved_at) if r.approved_at else None,
            "executed_at": str(r.executed_at) if r.executed_at else None,
            "verified_at": str(r.verified_at) if r.verified_at else None,
            "diff": {"before": diff.get("before"), "after": diff.get("after")},
            "blast_radius": r.blast_radius or [],
            "snapshot_ref": r.snapshot_ref,
            "terraform_patch": r.terraform_patch,
        }

    return jsonify({"plans": [_plan_json(r) for r in _lp()], "status": "success"})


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

    try:
        reject_plan(
            plan_id,
            approver=data.get("approver", "analyst"),
            notes=data.get("notes", ""),
        )
    except Exception as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 400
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
    except RemediatorCredentialError as exc:
        return jsonify({"error": str(exc), "status": "mfa_required"}), 401
    except FixerNotEnabledError as exc:
        return jsonify({"error": str(exc), "status": "fixer_not_enabled"}), 403
    except (ApprovalError, SafetyError) as exc:
        return jsonify({"error": str(exc), "status": "refused"}), 403
    except Exception as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 500


@bp.route("/remediation/<plan_id>/rollback", methods=["POST"])
def rollback(plan_id: str):
    data = request.get_json(silent=True) or {}
    from mscan.remediation.executor import rollback_plan

    try:
        p = rollback_plan(
            plan_id,
            actor=data.get("actor", "analyst"),
            reason=data.get("reason", "manual rollback"),
        )
    except RemediatorCredentialError as exc:
        return jsonify({"error": str(exc), "status": "mfa_required"}), 401
    except Exception as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 400
    return jsonify({"plan_id": plan_id, "state": p.state, "status": "success"})


@bp.route("/remediator/session")
def remediator_session_status():
    """Is an MFA-backed remediator session needed and active? No secrets returned."""
    from mscan.core.session import remediator_status

    return jsonify({**remediator_status(), "status": "success"})


@bp.route("/remediator/session", methods=["POST"])
def remediator_session_start():
    """Assume the remediator role with a 6-digit MFA code from the operator.

    The code is used for this one STS call and is not stored or logged. The API only
    listens on 127.0.0.1.
    """
    from mscan.core.session import remediator_status, start_remediator_session

    data = request.get_json(silent=True) or {}
    try:
        start_remediator_session(
            str(data.get("token_code", "")), actor=str(data.get("actor", "analyst"))
        )
    except RemediatorCredentialError as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 401
    return jsonify({**remediator_status(), "status": "success"})


@bp.route("/remediator/session", methods=["DELETE"])
def remediator_session_end():
    from mscan.core.session import end_remediator_session, remediator_status

    end_remediator_session()
    return jsonify({**remediator_status(), "status": "success"})


@bp.route("/remediation/<plan_id>/verify", methods=["POST"])
def verify(plan_id: str):
    """Rescan only the fixed resource and mark the plan VERIFIED or FAILED_VERIFY."""
    data = request.get_json(silent=True) or {}
    from mscan.remediation.verifier import verify_plan

    try:
        p = verify_plan(plan_id, actor=data.get("actor", "analyst"))
    except Exception as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 400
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
    """Drift detected by the poller (`mscan drift`). Reads the database only."""
    from mscan.db.repo import get_drift_state, list_drift_events

    rows = list_drift_events()
    state = get_drift_state()
    return jsonify(
        {
            "drift_events": [
                {
                    "event_id": r.event_id,
                    "event_name": r.event_name,
                    "resource_id": r.resource_id,
                    "actor": r.actor,
                    "event_time": r.event_time,
                    "detected_at": str(r.detected_at),
                    "detection_latency_ms": r.detection_latency_ms,
                    "new_findings": r.new_findings,
                }
                for r in rows
            ],
            "total": len(rows),
            "last_polled_event_time": state.last_event_time if state else None,
            "status": "success",
        }
    )


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


@bp.route("/reports/<scan_id>.html")
def report_html(scan_id: str):
    from mscan.reports.builder import generate_report

    try:
        path = generate_report(scan_id, fmt="html")
    except LookupError as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 404
    from flask import send_file

    return send_file(path, mimetype="text/html")


@bp.route("/reports/<scan_id>.pdf")
def report_pdf(scan_id: str):
    from mscan.reports.builder import generate_report

    try:
        path = generate_report(scan_id, fmt="pdf")
    except LookupError as exc:
        return jsonify({"error": str(exc), "status": "failed"}), 404
    from flask import send_file

    return send_file(path, mimetype="application/pdf")


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def _with_live_remediation(benchmark: dict | None) -> dict | None:
    """Recompute remediation metrics from the database so the page is never stale.

    Scan timings still come from benchmark.json. Returns the file's data unchanged if
    there are no plans yet or the eval package is not importable.
    """
    from mscan.core.config import settings
    from mscan.db.repo import get_audit_log, list_plans

    try:
        from eval.benchmark import manual_vs_tool, remediation_metrics
    except ImportError:
        return benchmark
    plans = list_plans()
    if not plans:
        return benchmark
    from pathlib import Path

    live = remediation_metrics(plans, get_audit_log(limit=1_000_000))
    out = dict(benchmark or {"backend": settings.demo_backend})
    out["remediation"] = live
    out.setdefault(
        "manual_vs_tool",
        manual_vs_tool(Path("eval/manual_times.csv"), live["tool_seconds_by_fixer"]),
    )
    return out


@bp.route("/evaluation/latest")
def evaluation():
    import json
    from pathlib import Path

    from mscan.core.config import settings

    results = Path(settings.results_dir)

    def _load(name: str):
        path = results / name
        return json.loads(path.read_text()) if path.exists() else None

    metrics = _load("metrics.json")
    benchmark = _load("benchmark.json")
    prowler = _load("prowler_comparison.json")
    if not settings.fixture_dir:
        benchmark = _with_live_remediation(benchmark)
    if not (metrics or benchmark or prowler):
        return jsonify(
            {"error": "No evaluation results yet. Run eval/evaluate.py"}
        ), 404
    # Metrics stay at the top level for backwards compatibility.
    return jsonify(
        {
            **(metrics or {}),
            "benchmark": benchmark,
            "prowler": prowler,
            "status": "success",
        }
    )


@bp.before_request
def _serve_fixtures():
    """Last-resort demo mode: answer GET requests from recorded fixtures.

    Enabled by setting FIXTURE_DIR. Used when neither AWS nor moto is available.
    """
    import json
    from pathlib import Path

    from mscan.core.config import settings

    if not settings.fixture_dir:
        return None
    if request.method != "GET":
        return jsonify(
            {
                "error": "Fixture mode is read-only. Use demo/serve.py for live data.",
                "status": "refused",
            }
        ), 403
    if request.path == "/api/health":
        return None  # health reports the mode itself, not a recording
    if request.path.startswith("/api/reports/"):
        sample = Path(settings.fixture_dir) / "sample_report.html"
        if request.path.endswith(".html") and sample.exists():
            return send_file(sample, mimetype="text/html")
        return jsonify(
            {
                "error": "Only the sample HTML report exists in fixture mode.",
                "status": "failed",
            }
        ), 404
    path = Path(settings.fixture_dir) / "api.json"
    recorded = json.loads(path.read_text()) if path.exists() else {}
    if request.path in recorded:
        return jsonify(recorded[request.path])
    return jsonify({"error": "not in fixtures", "status": "failed"}), 404
