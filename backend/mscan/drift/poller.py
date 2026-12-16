"""CloudTrail poller: replaces the old threat-intel analyzer for drift detection.

Reads write events (``ReadOnly=false``) with the read-only scanner session, hands the
configuration changes to the drift trigger, and remembers where it stopped. Overlap
between polls is harmless: the trigger skips any eventID it has already processed.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from botocore.exceptions import ClientError

from mscan.drift.mapping import DRIFT_EVENTS

log = logging.getLogger(__name__)

STATE_KEY = "cloudtrail"
# CloudTrail can deliver an event minutes after it happened, so each poll looks back
# past the last event it saw instead of starting exactly at it.
OVERLAP = timedelta(minutes=15)
DEFAULT_LOOKBACK = timedelta(minutes=15)
THROTTLE_CODES = {"ThrottlingException", "Throttling", "RequestLimitExceeded"}
MAX_RETRIES = 5
PAGE_PAUSE_S = 0.6  # LookupEvents allows about 2 requests per second per region


class DriftPollError(RuntimeError):
    """The CloudTrail lookup kept failing after retries."""


def _lookup_page(client: Any, sleep: Callable[[float], None], **kwargs: Any) -> dict:
    """Call lookup_events, backing off exponentially when CloudTrail throttles."""
    for attempt in range(MAX_RETRIES + 1):
        try:
            return client.lookup_events(**kwargs)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in THROTTLE_CODES:
                raise
            if attempt == MAX_RETRIES:
                raise DriftPollError(
                    f"CloudTrail still throttling after {MAX_RETRIES} retries"
                ) from exc
            delay = min(2**attempt, 30)
            log.warning("CloudTrail throttled, retrying in %ss", delay)
            sleep(delay)
    raise AssertionError("unreachable")


def normalise(item: dict) -> dict | None:
    """Turn one LookupEvents item into the dict the drift trigger expects."""
    raw = item.get("CloudTrailEvent")
    detail = json.loads(raw) if isinstance(raw, str) else (raw or {})
    identity = detail.get("userIdentity") or {}
    when = item.get("EventTime") or detail.get("eventTime")
    if isinstance(when, datetime):
        when = when.astimezone(UTC).isoformat()
    actor = (
        item.get("Username")
        or identity.get("userName")
        or identity.get("arn")
        or "unknown"
    )
    event_id = item.get("EventId") or detail.get("eventID")
    name = item.get("EventName") or detail.get("eventName")
    if not (name and event_id):
        return None
    return {
        "event": name,
        "event_id": event_id,
        "username": actor,
        "event_time": str(when or ""),
        "aws_region": detail.get("awsRegion"),
        "request_parameters": detail.get("requestParameters"),
    }


def fetch_events(
    client: Any,
    start: datetime,
    end: datetime,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict]:
    """Return normalised write events between start and end, oldest first."""
    out: list[dict] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {
            "LookupAttributes": [
                {"AttributeKey": "ReadOnly", "AttributeValue": "false"}
            ],
            "StartTime": start,
            "EndTime": end,
            "MaxResults": 50,
        }
        if token:
            kwargs["NextToken"] = token
        page = _lookup_page(client, sleep, **kwargs)
        for item in page.get("Events", []):
            event = normalise(item)
            if event is not None:
                out.append(event)
        token = page.get("NextToken")
        if not token:
            break
        sleep(PAGE_PAUSE_S)
    out.sort(key=lambda e: e["event_time"])
    return out


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def poll_once(
    client_factory: Callable[[str], Any] | None = None,
    regions: list[str] | None = None,
    lookback: timedelta = DEFAULT_LOOKBACK,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict]:
    """Run one polling cycle and return the drift records it produced."""
    from mscan.core.session import get_client, get_scanner_session
    from mscan.db.repo import get_drift_state, save_drift_state
    from mscan.drift.trigger import process_events

    session = get_scanner_session()
    if regions is None:
        from mscan.core.config import settings
        from mscan.core.orchestrator import _resolve_regions

        regions = _resolve_regions(
            list(settings.region_list) if settings.region_list else None, session
        )
    factory = client_factory or (lambda r: get_client(session, "cloudtrail", r))

    now = datetime.now(UTC)
    state = get_drift_state(STATE_KEY)
    last = _parse(state.last_event_time) if state else None
    start = (last - OVERLAP) if last else (now - lookback)

    events: list[dict] = []
    for region in regions:
        events.extend(fetch_events(factory(region), start, now, sleep))
    events.sort(key=lambda e: e["event_time"])
    changes = [e for e in events if e["event"] in DRIFT_EVENTS]
    records = process_events(changes)

    if events:
        newest = events[-1]
        newest_time = max(_parse(e["event_time"]) or start for e in events)
        if last is None or newest_time > last:
            save_drift_state(STATE_KEY, newest["event_id"], newest_time.isoformat())
    return records


def watch(
    interval_s: int = 60,
    on_records: Callable[[list[dict]], None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    max_cycles: int | None = None,
    **poll_kwargs: Any,
) -> None:
    """Poll forever (or ``max_cycles`` times). A failed cycle is logged, not fatal."""
    cycles = 0
    while max_cycles is None or cycles < max_cycles:
        cycles += 1
        try:
            records = poll_once(sleep=sleep, **poll_kwargs)
            if on_records:
                on_records(records)
        except DriftPollError as exc:
            log.error("drift poll failed: %s", exc)
        if max_cycles is None or cycles < max_cycles:
            sleep(interval_s)
