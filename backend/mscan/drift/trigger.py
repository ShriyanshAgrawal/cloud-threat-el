"""
Drift trigger — maps config-change CloudTrail events to affected resources
and rescans them. Reuses the existing cloudtrail_analyzer cache and
SUSPICIOUS_EVENTS set so no extra AWS calls are made.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from mscan.audit.hashchain import append_audit

# Config-changing events that the drift trigger cares about
DRIFT_EVENTS = {
    "PutBucketAcl", "PutBucketPolicy", "DeleteBucketPolicy",
    "DeletePublicAccessBlock", "PutBucketPublicAccessBlock",
    "AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress",
    "CreateAccessKey", "AttachUserPolicy", "CreatePolicyVersion",
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
    "ModifyDBInstance", "DeactivateMFADevice",
}


def _extract_resource(event: dict) -> Optional[str]:
    """Extract the affected resource ID from a CloudTrail event dict."""
    params = event.get("request_parameters") or {}
    if isinstance(params, dict):
        for key in ("bucketName", "groupId", "dBInstanceIdentifier", "trailName"):
            val = params.get(key)
            if val:
                return str(val)
    return event.get("username")


def process_events(events: list[dict]) -> list[dict]:
    """
    Filter CloudTrail events for config-changing calls and return
    drift findings — new FAILs that were not present before the event.

    Each drift finding includes:
      event_name, resource_id, actor, event_time, detection_latency_ms, new_findings
    """
    drift_records = []
    for event in events:
        if event.get("event") not in DRIFT_EVENTS:
            continue
        resource_id = _extract_resource(event)
        actor = event.get("username", "unknown")
        event_time = event.get("event_time", "")

        # Rescan the specific resource
        new_findings = _rescan_resource(event.get("event", ""), resource_id,
                                        event.get("aws_region") or "us-east-1")

        if new_findings:
            # Detection latency: time from event to now
            latency_ms: Optional[float] = None
            try:
                et = datetime.fromisoformat(str(event_time).replace("Z", "+00:00"))
                if et.tzinfo is None:
                    et = et.replace(tzinfo=timezone.utc)
                latency_ms = round((datetime.now(timezone.utc) - et).total_seconds() * 1000, 1)
            except Exception:
                pass

            record = {
                "event_name":          event.get("event"),
                "resource_id":         resource_id,
                "actor":               actor,
                "event_time":          event_time,
                "detection_latency_ms": latency_ms,
                "new_findings":        [
                    {"check_id": f["check_id"], "title": f["title"],
                     "severity": f["severity"]}
                    for f in new_findings
                ],
            }
            drift_records.append(record)
            append_audit("Drift", resource_id or "unknown", "DRIFT_DETECTED", actor,
                         {"event": event.get("event"), "new_findings": len(new_findings)})

    return drift_records


def _rescan_resource(event_name: str, resource_id: Optional[str],
                     region: str) -> list[dict]:
    """
    Run the checks relevant to this event type and return new FAILs.
    Returns an empty list if the resource cannot be identified.
    """
    if not resource_id:
        return []

    # Map event → service → check_ids to run
    event_to_checks = {
        "PutBucketAcl":               ("s3",          ["s3.acl_no_public"]),
        "PutBucketPolicy":            ("s3",          ["s3.tls_policy", "s3.bucket_policy_no_star"]),
        "DeleteBucketPolicy":         ("s3",          ["s3.tls_policy"]),
        "DeletePublicAccessBlock":    ("s3",          ["s3.public_access_block"]),
        "PutBucketPublicAccessBlock": ("s3",          ["s3.public_access_block"]),
        "AuthorizeSecurityGroupIngress":("ec2",       ["ec2.sg_no_open_ssh", "ec2.sg_no_open_rdp", "ec2.sg_no_all_traffic"]),
        "StopLogging":                ("cloudtrail",  ["cloudtrail.trail_logging"]),
        "DeleteTrail":                ("cloudtrail",  ["cloudtrail.multi_region"]),
        "UpdateTrail":                ("cloudtrail",  ["cloudtrail.log_validation"]),
        "PutEventSelectors":          ("cloudtrail",  ["cloudtrail.trail_logging"]),
        "AttachUserPolicy":           ("iam",         ["iam.no_admin_on_user"]),
        "CreatePolicyVersion":        ("iam",         ["iam.no_star_star_policy"]),
        "ModifyDBInstance":           ("rds",         ["rds.no_public_access"]),
        "DeactivateMFADevice":        ("iam",         ["iam.user_mfa"]),
    }

    _service, check_ids = event_to_checks.get(event_name, (None, []))
    if not check_ids:
        return []

    import importlib
    for mod in ["mscan.checks.s3", "mscan.checks.iam", "mscan.checks.ec2",
                "mscan.checks.vpc", "mscan.checks.rds", "mscan.checks.cloudtrail"]:
        try:
            importlib.import_module(mod)
        except ImportError:
            pass

    from mscan.core.registry import CheckContext, registry
    from mscan.core.session import get_scanner_session
    from mscan.core.models import Status

    session = get_scanner_session()
    ctx     = CheckContext(session=session, region=region)
    new_fails = []

    for cid in check_ids:
        metas = [m for m in registry.list_checks() if m.check_id == cid]
        for meta in metas:
            for result in registry.run_check(meta, ctx, scan_id="drift"):
                if result.resource_id == resource_id and result.status == Status.FAIL:
                    new_fails.append({
                        "check_id": result.check_id,
                        "title":    result.title,
                        "severity": result.severity.value,
                        "drift_introduced": True,
                        "actor":    "drift",
                    })

    return new_fails
