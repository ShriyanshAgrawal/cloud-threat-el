"""
AWS Cloud Threat Intelligence Platform — Flask API
"""
from flask import Flask, jsonify, request
from flask_cors import CORS

from backend.aws_scanner.scanner import run_all_scans
from backend.log_analysis.cloudtrail_analyzer import analyze_cloudtrail
from backend.correlation.threat_correlator import correlate_threats
from backend.threat_intelligence.ioc_collector import collect_otx_iocs
from backend.mitre.attack_mapper import map_cloudtrail_events, map_event
from backend.mitre.coverage import get_coverage
from backend.detection.aws_detection import detect_aws_threats
from backend.detection.response_recommendations import get_recommendations
from backend.database.db import (
    save_iocs,
    get_all_iocs,
    save_incidents,
    get_all_incidents,
    update_incident,
    get_incident_history,
    get_dashboard_stats,
    set_incident_feedback,
)
from backend.intel_quality.quality import get_intel_quality_report
from backend.honeytoken.honeytoken import (
    add_honeytoken,
    list_honeytokens,
    delete_honeytoken,
)
from backend.attribution.campaigns import build_campaigns, get_campaign

# Register mscan blueprint
from backend.mscan.api.app import bp as mscan_bp

app = Flask(__name__)

CORS(
    app,
    resources={
        r"/*": {
            "origins": [
                "http://localhost:5173",
                "http://127.0.0.1:5173",
            ]
        }
    }
)

app.register_blueprint(mscan_bp)


# ---------------------------------------------------------------------------
# HOME
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "message": "AWS Cloud Threat Intelligence Platform",
        "status":  "running",
        "version": "2.0",
    })


# ---------------------------------------------------------------------------
# DASHBOARD STATS
# ---------------------------------------------------------------------------

@app.route("/dashboard", methods=["GET"])
def dashboard():
    """
    Returns aggregate statistics for the dashboard overview.
    Avoids running expensive AWS scans on every page load.
    """
    try:
        stats = get_dashboard_stats()
        return jsonify({**stats, "status": "success"})
    except Exception as err:
        app.logger.exception("Dashboard stats failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# AWS SECURITY SCANNER
# ---------------------------------------------------------------------------

@app.route("/scan", methods=["GET"])
def scan():
    try:
        findings = run_all_scans()
        severity_counts = {}
        for f in findings:
            sev = f.get("severity", "UNKNOWN")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        return jsonify({
            "total_findings":    len(findings),
            "severity_counts":   severity_counts,
            "findings":          findings,
            "status":            "success",
        })
    except Exception as err:
        app.logger.exception("AWS scan failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# CLOUDTRAIL ANALYSIS
# ---------------------------------------------------------------------------

@app.route("/analyze-logs", methods=["GET"])
def analyze_logs():
    try:
        hours  = int(request.args.get("hours", 24))
        hours  = max(1, min(hours, 168))  # Clamp to 1 hour – 7 days
        events = analyze_cloudtrail(hours=hours)

        suspicious_count  = sum(1 for e in events if e.get("is_suspicious"))
        failed_auth_count = sum(1 for e in events if e.get("failed_auth"))

        return jsonify({
            "total_events":      len(events),
            "suspicious_count":  suspicious_count,
            "failed_auth_count": failed_auth_count,
            "hours_analyzed":    hours,
            "events":            events,
            "status":            "success",
        })
    except Exception as err:
        app.logger.exception("CloudTrail analysis failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# THREAT INTELLIGENCE
# ---------------------------------------------------------------------------

@app.route("/collect-iocs", methods=["POST"])
def collect_iocs():
    try:
        indicators = collect_otx_iocs()
        saved      = save_iocs(indicators)
        return jsonify({
            "total_collected":  len(indicators),
            "new_records_saved": saved,
            "message": (
                f"Collected {len(indicators)} indicators, "
                f"{saved} new records saved."
            ),
            "status": "success",
        })
    except ValueError as err:
        return jsonify({"error": str(err), "status": "failed"}), 400
    except Exception as err:
        app.logger.exception("IOC collection failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


@app.route("/iocs", methods=["GET"])
def get_iocs():
    try:
        indicators = get_all_iocs()

        # Optional type filter
        ioc_type = request.args.get("type")
        if ioc_type:
            indicators = [
                i for i in indicators
                if i.get("indicator_type", "").lower() == ioc_type.lower()
            ]

        return jsonify({
            "total_iocs": len(indicators),
            "indicators": indicators,
            "status":     "success",
        })
    except Exception as err:
        app.logger.exception("IOC retrieval failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# THREAT CORRELATION
# ---------------------------------------------------------------------------

@app.route("/correlate", methods=["GET"])
def correlate():
    try:
        events = analyze_cloudtrail()
        iocs   = get_all_iocs()
        alerts = correlate_threats(events, iocs)

        return jsonify({
            "total_events": len(events),
            "total_iocs":   len(iocs),
            "total_alerts": len(alerts),
            "alerts":       alerts,
            "status":       "success",
        })
    except Exception as err:
        app.logger.exception("Threat correlation failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# MITRE ATT&CK MAPPING
# ---------------------------------------------------------------------------

@app.route("/mitre", methods=["GET"])
def mitre_mapping():
    try:
        events = analyze_cloudtrail()
        result = map_cloudtrail_events(events)
        return jsonify({**result, "status": "success"})
    except Exception as err:
        app.logger.exception("MITRE mapping failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# INCIDENTS
# ---------------------------------------------------------------------------

@app.route("/incidents", methods=["GET"])
def get_incidents():
    try:
        incidents = get_all_incidents()

        # Optional status filter
        status_filter = request.args.get("status")
        if status_filter:
            incidents = [
                i for i in incidents
                if i.get("status", "").lower() == status_filter.lower()
            ]

        return jsonify({
            "total_incidents": len(incidents),
            "incidents":       incidents,
            "status":          "success",
        })
    except Exception as err:
        app.logger.exception("Incident retrieval failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


@app.route("/incidents/sync", methods=["POST"])
def sync_incidents():
    try:
        events   = analyze_cloudtrail()
        iocs     = get_all_iocs()
        findings = detect_aws_threats(events)
        alerts   = correlate_threats(events, iocs)

        incident_candidates = []

        # Behavioral detection findings
        for finding in findings:
            mapping = map_event(finding.get("event", ""))
            rec     = get_recommendations(finding.get("event", ""))

            incident_candidates.append({
                **finding,
                "title": (
                    f"{finding['category']}: {finding.get('event', 'Unknown')}"
                ),
                "description":          finding.get("detection_reason"),
                "mitre_technique_id":   (
                    (mapping.get("sub") or mapping["technique"])
                    if mapping["technique"] != "Unknown" else None
                ),
                "mitre_technique_name": (
                    mapping["name"]
                    if mapping["technique"] != "Unknown" else None
                ),
                "response_steps":       rec.get("steps", []),
            })

        # IOC correlation alerts
        for alert in alerts:
            mapping = map_event(alert.get("event", ""))
            incident_candidates.append({
                **alert,
                "title": f"Threat IOC Match: {alert.get('event', 'Unknown')}",
                "description": (
                    f"CloudTrail source IP {alert.get('source_ip')} matched "
                    f"a stored threat indicator from {alert.get('matched_source')}."
                ),
                "mitre_technique_id":   (
                    (mapping.get("sub") or mapping["technique"])
                    if mapping["technique"] != "Unknown" else None
                ),
                "mitre_technique_name": (
                    mapping["name"]
                    if mapping["technique"] != "Unknown" else None
                ),
            })

        saved    = save_incidents(incident_candidates)
        current  = get_all_incidents()

        return jsonify({
            "events_analyzed":      len(events),
            "behavioral_findings":  len(findings),
            "ioc_alerts":           len(alerts),
            "incident_candidates":  len(incident_candidates),
            "new_records_saved":    saved,
            "total_incidents":      len(current),
            "status":               "success",
        })
    except Exception as err:
        app.logger.exception("Incident sync failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


@app.route("/incidents/<int:incident_id>", methods=["PUT"])
def edit_incident(incident_id):
    try:
        data   = request.get_json(silent=True) or {}
        status = data.get("status")
        notes  = data.get("investigation_notes")

        if not status:
            return jsonify({
                "error":  "status is required",
                "status": "failed",
            }), 400

        result = update_incident(incident_id, status, notes)

        if not result:
            return jsonify({
                "error":  "Incident not found",
                "status": "failed",
            }), 404

        return jsonify({
            "message":     "Incident updated",
            "incident_id": incident_id,
            "status":      "success",
        })
    except ValueError as err:
        return jsonify({"error": str(err), "status": "failed"}), 400
    except Exception as err:
        app.logger.exception("Incident update failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


@app.route("/incidents/<int:incident_id>/history", methods=["GET"])
def incident_history(incident_id):
    try:
        history = get_incident_history(incident_id)
        return jsonify({
            "incident_id": incident_id,
            "history":     history,
            "status":      "success",
        })
    except Exception as err:
        app.logger.exception("Incident history failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# ATTACK TIMELINE
# ---------------------------------------------------------------------------

@app.route("/timeline", methods=["GET"])
def attack_timeline():
    """
    Returns a chronological view of CloudTrail events, detection findings,
    and MITRE mappings for the last 24 hours.  Used by the Attack Timeline view.
    """
    try:
        events   = analyze_cloudtrail()
        iocs     = get_all_iocs()
        findings = detect_aws_threats(events)
        alerts   = correlate_threats(events, iocs)

        # Build a lookup of IOC-matched source IPs
        matched_ips = {a.get("source_ip") for a in alerts if a.get("source_ip")}

        timeline = []
        for event in events:
            mapping     = map_event(event.get("event", ""))
            is_finding  = any(
                f.get("event") == event.get("event")
                and f.get("event_time") == event.get("event_time")
                and f.get("username") == event.get("username")
                for f in findings
            )
            ioc_matched = event.get("source_ip") in matched_ips

            timeline.append({
                "timestamp":           event.get("event_time"),
                "event":               event.get("event"),
                "username":            event.get("username"),
                "source_ip":           event.get("source_ip"),
                "event_source":        event.get("event_source"),
                "aws_region":          event.get("aws_region"),
                "is_suspicious":       event.get("is_suspicious"),
                "failed_auth":         event.get("failed_auth"),
                "ioc_matched":         ioc_matched,
                "detection_flagged":   is_finding,
                "mitre_technique_id":  (
                    (mapping.get("sub") or mapping["technique"])
                    if mapping["technique"] != "Unknown" else None
                ),
                "mitre_technique_name": (
                    mapping["name"]
                    if mapping["technique"] != "Unknown" else None
                ),
                "mitre_tactic":        mapping.get("tactic"),
            })

        # Sort chronologically
        timeline.sort(key=lambda x: x.get("timestamp") or "")

        flagged_count = sum(1 for t in timeline if t["detection_flagged"] or t["ioc_matched"])

        return jsonify({
            "total_events":   len(timeline),
            "flagged_events": flagged_count,
            "timeline":       timeline,
            "status":         "success",
        })
    except Exception as err:
        app.logger.exception("Timeline generation failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# RESPONSE RECOMMENDATIONS
# ---------------------------------------------------------------------------

@app.route("/recommendations/<event_name>", methods=["GET"])
def recommendations(event_name):
    try:
        rec = get_recommendations(event_name)
        return jsonify({
            "event_name": event_name,
            **rec,
            "status":     "success",
        })
    except Exception as err:
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# DETECTION COVERAGE
# ---------------------------------------------------------------------------

@app.route("/coverage", methods=["GET"])
def coverage():
    """
    Return the detection coverage matrix.

    Optional query param:
      ?group=APT29   — overlay coverage against that group's known techniques

    Returns a tactic×technique matrix with detection counts, covered flags,
    and (when a group is supplied) gap analysis.
    """
    try:
        group_id = (request.args.get("group") or "").strip() or None
        result   = get_coverage(group_id)
        return jsonify({**result, "status": "success"})
    except Exception as err:
        app.logger.exception("Coverage matrix failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# INTEL QUALITY
# ---------------------------------------------------------------------------

@app.route("/intel-quality", methods=["GET"])
def intel_quality():
    """
    Returns per-source reliability stats and per-indicator quality scores
    (GOOD / FAIR / BAD) based on freshness decay, source reliability, and
    match history.
    """
    try:
        report = get_intel_quality_report()
        return jsonify({**report, "status": "success"})
    except Exception as err:
        app.logger.exception("Intel quality report failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


@app.route("/incidents/<int:incident_id>/feedback", methods=["PUT"])
def incident_feedback(incident_id):
    """
    Record analyst feedback on an IOC-matched incident.

    Request body: { "feedback": "TruePositive" | "FalsePositive" }

    Side-effects:
    - Sets incidents.feedback
    - Adjusts source_reputation.reliability for the matched source
      (+0.05 for TP, -0.10 for FP, clamped to [0, 1])
    """
    try:
        data     = request.get_json(silent=True) or {}
        feedback = (data.get("feedback") or "").strip()

        if not feedback:
            return jsonify({"error": "feedback is required", "status": "failed"}), 400

        updated = set_incident_feedback(incident_id, feedback)
        return jsonify({
            "message":           f"Feedback '{feedback}' recorded",
            "incident_id":       incident_id,
            "source_reputation": updated,
            "status":            "success",
        })
    except (ValueError, LookupError) as err:
        return jsonify({"error": str(err), "status": "failed"}), 400
    except Exception as err:
        app.logger.exception("Incident feedback failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# CAMPAIGNS & ATTRIBUTION
# ---------------------------------------------------------------------------

@app.route("/campaigns", methods=["GET"])
def campaigns():
    """
    Return all detected attack campaigns grouped from the incidents table.
    Campaigns share a source IP or username within a 6-hour window.
    """
    try:
        result = build_campaigns()
        return jsonify({
            "total_campaigns": len(result),
            "campaigns":       result,
            "status":          "success",
        })
    except Exception as err:
        app.logger.exception("Campaign grouping failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


@app.route("/attribution/<campaign_id>", methods=["GET"])
def attribution(campaign_id):
    """
    Return the full attribution detail for a single campaign,
    including ranked adversary groups and predicted next techniques.
    """
    try:
        campaign = get_campaign(campaign_id)
        if campaign is None:
            return jsonify({
                "error":  f"Campaign '{campaign_id}' not found",
                "status": "failed",
            }), 404
        return jsonify({**campaign, "status": "success"})
    except Exception as err:
        app.logger.exception("Attribution lookup failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# HONEYTOKENS
# ---------------------------------------------------------------------------

@app.route("/honeytokens", methods=["GET"])
def get_honeytokens():
    """List all registered honeytokens."""
    try:
        tokens = list_honeytokens()
        return jsonify({
            "total_honeytokens": len(tokens),
            "honeytokens":       tokens,
            "status":            "success",
        })
    except Exception as err:
        app.logger.exception("Honeytoken list failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


@app.route("/honeytokens", methods=["POST"])
def create_honeytoken():
    """
    Register a new honeytoken.

    Request body (JSON):
      { "token_type": "access_key_id"|"iam_username"|"bucket_name",
        "token_value": "AKIA...",
        "label": "optional description" }
    """
    try:
        data = request.get_json(silent=True) or {}
        token_type  = (data.get("token_type") or "").strip()
        token_value = (data.get("token_value") or "").strip()
        label       = (data.get("label") or "").strip()

        if not token_type or not token_value:
            return jsonify({
                "error":  "token_type and token_value are required",
                "status": "failed",
            }), 400

        token = add_honeytoken(token_type, token_value, label)
        return jsonify({
            "message": "Honeytoken registered",
            "honeytoken": token,
            "status":  "success",
        }), 201

    except ValueError as err:
        return jsonify({"error": str(err), "status": "failed"}), 400
    except Exception as err:
        app.logger.exception("Honeytoken creation failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


@app.route("/honeytokens/<int:token_id>", methods=["DELETE"])
def remove_honeytoken(token_id):
    """Delete a registered honeytoken by ID."""
    try:
        deleted = delete_honeytoken(token_id)
        if not deleted:
            return jsonify({
                "error":  "Honeytoken not found",
                "status": "failed",
            }), 404
        return jsonify({
            "message": f"Honeytoken {token_id} deleted",
            "status":  "success",
        })
    except Exception as err:
        app.logger.exception("Honeytoken delete failed")
        return jsonify({"error": str(err), "status": "failed"}), 500


# ---------------------------------------------------------------------------
# RUN
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
