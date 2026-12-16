"""
Drift trigger: for each configuration-changing CloudTrail event, rescan only the
affected resource and record any new failure as drift, with the acting principal and
the detection latency. Each CloudTrail eventID is processed once; a replay is skipped.
"""

from __future__ import annotations

import hashlib
import importlib
import logging
from datetime import UTC, datetime

from mscan.audit.hashchain import append_audit
from mscan.db.models import DriftEvent
from mscan.drift.mapping import (
    DRIFT_EVENTS,
    EVENT_SPECS,
    resolve_resource,
    result_matches,
)

log = logging.getLogger(__name__)

__all__ = ["DRIFT_EVENTS", "process_events"]

_CHECK_MODULES = [
    "mscan.checks.s3",
    "mscan.checks.iam",
    "mscan.checks.ec2",
    "mscan.checks.vpc",
    "mscan.checks.rds",
    "mscan.checks.cloudtrail",
]


def _event_key(event: dict, resource_id: str | None) -> str:
    """The CloudTrail eventID, or a stable hash when a caller did not supply one."""
    if event.get("event_id"):
        return str(event["event_id"])
    raw = "|".join(
        [
            str(event.get("event", "")),
            str(event.get("event_time", "")),
            str(event.get("username", "")),
            str(resource_id),
        ]
    )
    return "synthetic:" + hashlib.sha256(raw.encode()).hexdigest()[:32]


def _latency_ms(event_time: object) -> float | None:
    try:
        when = datetime.fromisoformat(str(event_time).replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return round((datetime.now(UTC) - when).total_seconds() * 1000, 1)


def _already_failing() -> set[tuple[str, str]]:
    """(check_id, resource_id) pairs that already failed in the latest full scan."""
    from mscan.db.repo import get_findings, list_scans

    scans = list_scans()
    if not scans:
        return set()
    return {
        (f.check_id, f.resource_id) for f in get_findings(scans[0].id, status="FAIL")
    }


def process_events(events: list[dict]) -> list[dict]:
    """Process change events and return one record per event that caused new failures.

    An event is skipped when its eventID was already processed. A failure that was
    already present in the latest scan is not new, so it is not reported as drift.
    """
    from mscan.db.repo import claim_drift_event, finish_drift_event

    records: list[dict] = []
    baseline: set[tuple[str, str]] | None = None
    for event in events:
        name = event.get("event", "")
        if name not in DRIFT_EVENTS:
            continue
        actor = event.get("username") or "unknown"
        event_time = str(event.get("event_time", ""))
        region = event.get("aws_region") or "us-east-1"
        resource_id = resolve_resource(name, event.get("request_parameters"), actor)
        key = _event_key(event, resource_id)
        latency = _latency_ms(event_time)

        claimed = claim_drift_event(
            DriftEvent(
                event_id=key,
                event_name=name,
                resource_id=resource_id,
                actor=actor,
                event_time=event_time,
                detection_latency_ms=latency,
                new_findings=[],
            )
        )
        if not claimed:
            continue  # replay: already processed, no second audit row
        if resource_id is None:
            log.warning("drift: cannot tell which resource %s changed (%s)", name, key)
            continue

        if baseline is None:
            baseline = _already_failing()
        fails = [
            f
            for f in _rescan_resource(name, resource_id, region)
            if (f["check_id"], f["resource_id"]) not in baseline
        ]
        for f in fails:
            f["actor"] = actor
        finish_drift_event(key, latency, fails)
        if not fails:
            continue
        records.append(
            {
                "event_id": key,
                "event_name": name,
                "resource_id": resource_id,
                "actor": actor,
                "event_time": event_time,
                "detection_latency_ms": latency,
                "new_findings": fails,
            }
        )
        append_audit(
            "Drift",
            resource_id,
            "DRIFT_DETECTED",
            actor,
            {"event": name, "event_id": key, "new_findings": len(fails)},
        )
    return records


def _rescan_resource(event_name: str, resource_id: str, region: str) -> list[dict]:
    """Run only the checks tied to this event; return FAILs on the changed resource."""
    spec = EVENT_SPECS.get(event_name)
    if spec is None:
        return []

    for mod in _CHECK_MODULES:
        importlib.import_module(mod)

    from mscan.core.models import Status
    from mscan.core.registry import CheckContext, registry
    from mscan.core.session import get_scanner_session

    ctx = CheckContext(session=get_scanner_session(), region=region)
    wanted = set(spec.checks)
    fails: list[dict] = []
    for meta in registry.list_checks():
        if meta.check_id not in wanted:
            continue
        for result in registry.run_check(meta, ctx, scan_id="drift"):
            if result.status == Status.FAIL and result_matches(
                event_name, resource_id, result.resource_id, region
            ):
                fails.append(
                    {
                        "check_id": result.check_id,
                        "resource_id": result.resource_id,
                        "title": result.title,
                        "severity": result.severity.value,
                        "drift_introduced": True,
                    }
                )
    return fails
