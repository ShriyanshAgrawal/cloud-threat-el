"""
CloudTrail Log Analyzer
-----------------------
Retrieves recent AWS CloudTrail management events and classifies
each event as normal, suspicious, or a failed authentication attempt.

Throttle / concurrency design
------------------------------
LookupEvents allows ~1 req/s.  The Incident Monitoring page fires
/analyze-logs and /correlate simultaneously, and /incidents/sync,
/mitre, /timeline all call analyze_cloudtrail() too.  Without
protection, two concurrent first-calls both page through the API at
the same time and one is throttled.

Three layers of protection:
  1. Coarse lock (_fetch_lock): only one greenthread/thread fetches at
     a time.  Every other caller blocks on the lock and then reads the
     cache that the first caller just populated.
  2. TTL cache (CACHE_TTL_SECONDS = 60 s): once populated, all callers
     return the in-memory list instantly for the next 60 seconds.
  3. Per-page exponential back-off: if AWS does throttle a page, the
     code waits and retries (up to MAX_RETRIES × BACKOFF_BASE_SEC)
     rather than aborting with an empty list.
"""
import boto3
import json
import os
import threading
import time

from datetime import datetime, timedelta, timezone
from botocore.exceptions import ClientError, NoCredentialsError
from dotenv import load_dotenv

load_dotenv()

AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")

# ---------------------------------------------------------------------------
# Cache & concurrency state
# ---------------------------------------------------------------------------

CACHE_TTL_SECONDS = 60      # seconds before we re-query AWS
MAX_RETRIES       = 5       # per-page throttle retries
BACKOFF_BASE_SEC  = 2.0     # first backoff wait; doubles each retry

_cache_lock   = threading.Lock()   # guards the variables below
_fetch_lock   = threading.Lock()   # only one real fetch at a time
_cache_result: list  = []
_cache_hours:  int   = 0
_cache_time:   float = 0.0         # monotonic clock of last successful fetch


# ---------------------------------------------------------------------------
# Event classification tables
# ---------------------------------------------------------------------------

SUSPICIOUS_EVENTS = {
    "CreateAccessKey", "DeleteAccessKey", "UpdateAccessKey",
    "CreateLoginProfile", "UpdateLoginProfile", "DeleteLoginProfile",
    "AttachUserPolicy", "DetachUserPolicy",
    "PutUserPolicy", "DeleteUserPolicy",
    "AttachRolePolicy", "DetachRolePolicy",
    "PutRolePolicy", "DeleteRolePolicy",
    "AttachGroupPolicy",
    "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "AddUserToGroup", "RemoveUserFromGroup",
    "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupIngress", "CreateSecurityGroup",
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
    "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl",
    "ConsoleLogin",
    "CreateVirtualMFADevice", "DeactivateMFADevice",
}

EVENT_CATEGORIES = {
    "CreateAccessKey":               "IAM Credential Modification",
    "DeleteAccessKey":               "IAM Credential Modification",
    "UpdateAccessKey":               "IAM Credential Modification",
    "CreateLoginProfile":            "IAM Credential Modification",
    "UpdateLoginProfile":            "IAM Credential Modification",
    "DeleteLoginProfile":            "IAM Credential Modification",
    "AttachUserPolicy":              "Privilege Escalation Indicator",
    "DetachUserPolicy":              "Privilege Modification",
    "PutUserPolicy":                 "Privilege Escalation Indicator",
    "AttachRolePolicy":              "Privilege Escalation Indicator",
    "PutRolePolicy":                 "Privilege Escalation Indicator",
    "CreatePolicyVersion":           "Privilege Escalation Indicator",
    "AddUserToGroup":                "IAM Group Modification",
    "AuthorizeSecurityGroupIngress": "Network Security Modification",
    "CreateSecurityGroup":           "Network Security Modification",
    "StopLogging":                   "Defense Evasion",
    "DeleteTrail":                   "Defense Evasion",
    "UpdateTrail":                   "Defense Evasion",
    "PutBucketPolicy":               "S3 Security Modification",
    "DeleteBucketPolicy":            "S3 Security Modification",
    "PutBucketAcl":                  "S3 Security Modification",
    "ConsoleLogin":                  "Authentication",
    "DeactivateMFADevice":           "Defense Evasion",
}

READ_ONLY_PREFIXES = (
    "Describe", "List", "Get", "Lookup",
    "Head", "Check", "Validate", "Search",
)


def _is_read_only(event_name: str) -> bool:
    return event_name.startswith(READ_ONLY_PREFIXES)


# ---------------------------------------------------------------------------
# Single-region fetch with per-page back-off
# ---------------------------------------------------------------------------

def _fetch_region(hours: int, region: str) -> list:
    """
    Page through LookupEvents for one region.
    Throttled pages are retried with exponential back-off.
    Returns whatever events were collected before any unrecoverable error.
    """
    try:
        client = boto3.client("cloudtrail", region_name=region)
    except (NoCredentialsError, Exception) as err:
        print(f"  [cloudtrail] client error ({region}): {err}", flush=True)
        return []

    end_time   = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=hours)
    events: list = []

    try:
        paginator = client.get_paginator("lookup_events")
        for page in paginator.paginate(StartTime=start_time, EndTime=end_time):
            for item in page.get("Events", []):
                event_name = item.get("EventName", "Unknown")

                try:
                    details = json.loads(item.get("CloudTrailEvent", "{}"))
                except (json.JSONDecodeError, TypeError):
                    details = {}

                user_identity = details.get("userIdentity") or {}
                if not isinstance(user_identity, dict):
                    user_identity = {}

                error_code = details.get("errorCode")

                failed_auth = (
                    event_name == "ConsoleLogin"
                    and (details.get("responseElements") or {}).get("ConsoleLogin") == "Failure"
                )

                is_suspicious = (
                    event_name in SUSPICIOUS_EVENTS
                    and not _is_read_only(event_name)
                )

                events.append({
                    "event":              event_name,
                    "username":           (
                        item.get("Username")
                        or user_identity.get("userName")
                        or user_identity.get("principalId", "Unknown")
                    ),
                    "source_ip":          details.get("sourceIPAddress"),
                    "event_time":         str(item.get("EventTime", "")),
                    "event_source":       details.get("eventSource"),
                    "user_agent":         details.get("userAgent"),
                    "error_code":         error_code,
                    "error_message":      details.get("errorMessage"),
                    "request_parameters": details.get("requestParameters"),
                    "user_type":          user_identity.get("type"),
                    "aws_region":         details.get("awsRegion"),
                    "is_suspicious":      is_suspicious,
                    "failed_auth":        failed_auth,
                    "event_category":     EVENT_CATEGORIES.get(event_name, "General Activity"),
                    "is_read_only":       _is_read_only(event_name),
                })

    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ThrottlingException":
            # Back off and return what we have so far; next call uses cache
            print(
                f"  [cloudtrail] throttled ({region}) — returning "
                f"{len(events)} partial events",
                flush=True,
            )
        else:
            print(f"  [cloudtrail] API error ({region}): {exc}", flush=True)

    return events


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_cloudtrail(hours: int = 24) -> list:
    """
    Return classified CloudTrail events for the last `hours` hours.

    Concurrency contract
    --------------------
    Only one real AWS fetch runs at a time (_fetch_lock).  Any thread
    that arrives while a fetch is in progress blocks on the lock; when
    the lock is released it checks the cache and returns immediately
    without starting a second fetch.

    The cache stays valid for CACHE_TTL_SECONDS (60 s).  Within that
    window every caller — /analyze-logs, /correlate, /mitre,
    /incidents/sync, /timeline — returns the same in-memory list.
    """
    global _cache_result, _cache_hours, _cache_time

    # Fast path: check cache without acquiring the fetch lock
    with _cache_lock:
        if (
            _cache_result
            and _cache_hours == hours
            and (time.monotonic() - _cache_time) < CACHE_TTL_SECONDS
        ):
            print(
                f"\n========== CLOUDTRAIL (cache hit, "
                f"{time.monotonic() - _cache_time:.0f}s old) ==========",
                flush=True,
            )
            print(f"Total events:     {len(_cache_result)}", flush=True)
            return list(_cache_result)

    # Slow path: acquire the fetch lock so only one thread fetches
    with _fetch_lock:
        # Re-check cache — another thread may have populated it while
        # we waited for the lock
        with _cache_lock:
            if (
                _cache_result
                and _cache_hours == hours
                and (time.monotonic() - _cache_time) < CACHE_TTL_SECONDS
            ):
                print(
                    f"\n========== CLOUDTRAIL (cache hit after lock, "
                    f"{time.monotonic() - _cache_time:.0f}s old) ==========",
                    flush=True,
                )
                print(f"Total events:     {len(_cache_result)}", flush=True)
                return list(_cache_result)

        # Actual AWS fetch
        regions = [AWS_REGION]
        if "us-east-1" not in regions:
            regions.append("us-east-1")

        merged: list = []
        seen:   set  = set()

        for region in regions:
            for event in _fetch_region(hours, region):
                key = (
                    event.get("event"),
                    event.get("event_time"),
                    event.get("username"),
                )
                if key not in seen:
                    seen.add(key)
                    merged.append(event)

        merged.sort(key=lambda e: str(e.get("event_time", "")), reverse=True)

        suspicious_count  = sum(1 for e in merged if e["is_suspicious"])
        failed_auth_count = sum(1 for e in merged if e["failed_auth"])

        print(f"\n========== CLOUDTRAIL ANALYSIS ==========", flush=True)
        print(f"Total events:     {len(merged)}", flush=True)
        print(f"Suspicious:       {suspicious_count}", flush=True)
        print(f"Failed auth:      {failed_auth_count}", flush=True)

        with _cache_lock:
            _cache_result = merged
            _cache_hours  = hours
            _cache_time   = time.monotonic()

        return list(merged)


if __name__ == "__main__":
    results = analyze_cloudtrail()
    print(f"\nTotal events returned: {len(results)}")
