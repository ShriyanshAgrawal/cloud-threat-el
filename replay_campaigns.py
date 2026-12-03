"""
Campaign Replay  -  instant, no-AWS demo data
=============================================
Feeds six realistic, multi-stage intrusion scenarios through the
platform's REAL detection pipeline (honeytoken check -> behavioural
rules -> IOC correlation -> MITRE mapping -> incident store), then
back-dates the resulting incidents so the Campaigns, Attribution,
Coverage, Intel Quality and Honeytoken pages all light up at once.

Nothing is sent to AWS.  Nothing is faked at the database level: the
events are synthetic CloudTrail records, but every incident you see
was produced by backend.detection / backend.correlation /
backend.mitre exactly as /incidents/sync produces them.

Scenarios (all source IPs are RFC 5737 documentation addresses, so no
real host is ever implicated):

  1. Compromised CI/CD key      203.0.113.45   recon -> persistence ->
                                               priv-esc -> log tampering
  2. Help-desk social engineering 198.51.100.77  MFA reset -> console
                                               access -> new backdoor key
  3. Leaked key, resource hijack 192.0.2.150    no threat-intel hit;
                                               caught by behaviour alone
  4. Honeytoken: decoy user      192.0.2.99     a decoy IAM user's key is
                                               used (every call DENIED)
  5. Honeytoken: decoy bucket    192.0.2.98     someone probes a decoy bucket
                                               (every call DENIED)
  6. Authorised key rotation     198.51.100.10  a noisy IOC feed produces
                                               a false positive

Usage (from the project root)
-----------------------------
  python simulate/replay_campaigns.py            # (re)seed demo data
  python simulate/replay_campaigns.py --cleanup  # remove ALL replay data
  python simulate/replay_campaigns.py --scenarios cicd,benign   # subset only

Scenario keys: cicd, helpdesk, leaked, honeytoken_user, honeytoken_bucket, benign

Re-running reseeds from scratch with fresh timestamps, so run it right
before a demo.  Everything it creates is tagged and removed by --cleanup.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
from datetime import datetime, timedelta, timezone

# Allow `python simulate/replay_campaigns.py` as well as `-m simulate.replay_campaigns`
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv

load_dotenv()

from sqlalchemy import bindparam, text  # noqa: E402

from backend.database.db import (  # noqa: E402
    engine,
    get_all_iocs,
    save_incidents,
    set_incident_feedback,
    update_incident,
)
from backend.correlation.threat_correlator import correlate_threats  # noqa: E402
from backend.detection.aws_detection import detect_aws_threats  # noqa: E402
from backend.detection.response_recommendations import get_recommendations  # noqa: E402
from backend.honeytoken.honeytoken import add_honeytoken  # noqa: E402
from backend.log_analysis.cloudtrail_analyzer import (  # noqa: E402
    EVENT_CATEGORIES,
    SUSPICIOUS_EVENTS,
    _is_read_only,
)
from backend.mitre.attack_mapper import map_event  # noqa: E402

# ---------------------------------------------------------------------------
# Tags used to find (and remove) everything this script creates
# ---------------------------------------------------------------------------

INCIDENT_TAG = "SIM-REPLAY"          # stored in the legacy incidents.incident_name column
IOC_PREFIX = "Sim-Replay:"           # prefix on iocs.source / source_reputation.source
HONEY_LABEL_PREFIX = "[sim-replay]"  # prefix on honeytokens.label

# Honeytokens (decoys that no legitimate user should ever touch)
DECOY_USER = "svc-backup-admin-decoy"
DECOY_BUCKET = "prod-customer-backups-decoy"
HONEYTOKENS = [
    ("iam_username", DECOY_USER, f"{HONEY_LABEL_PREFIX} Decoy 'backup admin' IAM user"),
    ("bucket_name", DECOY_BUCKET, f"{HONEY_LABEL_PREFIX} Decoy customer-backup bucket"),
]

# Source IPs: RFC 5737 TEST-NET blocks (reserved for documentation)
IP_CICD = "203.0.113.45"
IP_HELPDESK = "198.51.100.77"
IP_LEAKED = "192.0.2.150"
IP_HONEY = "192.0.2.99"
IP_BUCKET = "192.0.2.98"
IP_BENIGN = "198.51.100.10"
SIM_IPS = [IP_CICD, IP_HELPDESK, IP_LEAKED, IP_HONEY, IP_BUCKET, IP_BENIGN]

SRC_APT29 = f"{IOC_PREFIX} APT29 Infrastructure Feed"
SRC_BLOCKLIST = f"{IOC_PREFIX} Community Blocklist"
SRC_PROXY = f"{IOC_PREFIX} Open Proxy List"

EVENT_SOURCES = {
    "ConsoleLogin": "signin.amazonaws.com",
    "GetCallerIdentity": "sts.amazonaws.com",
    "StopLogging": "cloudtrail.amazonaws.com",
    "UpdateTrail": "cloudtrail.amazonaws.com",
    "PutEventSelectors": "cloudtrail.amazonaws.com",
    "DeleteTrail": "cloudtrail.amazonaws.com",
}
for _n in ("DescribeRegions", "DescribeVpcs", "DescribeSubnets", "DescribeSecurityGroups",
           "DescribeInstances", "CreateSecurityGroup", "AuthorizeSecurityGroupIngress"):
    EVENT_SOURCES[_n] = "ec2.amazonaws.com"
for _n in ("ListBuckets", "ListObjects", "PutBucketPolicy", "PutBucketAcl", "GetObject"):
    EVENT_SOURCES[_n] = "s3.amazonaws.com"

# ---------------------------------------------------------------------------
# Threat-intel rows
# ---------------------------------------------------------------------------
# (indicator, type, source, severity, confidence, days_since_last_seen)

IOCS = [
    # A well-maintained, recently refreshed feed
    (IP_CICD,                        "IPv4",            SRC_APT29,     "HIGH",   90, 0),
    ("update-check.sim-c2.example",  "domain",          SRC_APT29,     "HIGH",   88, 1),
    ("https://cdn.sim-c2.example/s", "URL",             SRC_APT29,     "HIGH",   85, 2),
    ("a" * 64,                       "FileHash-SHA256", SRC_APT29,     "MEDIUM", 80, 3),
    # A mediocre feed
    (IP_HELPDESK,                    "IPv4",            SRC_BLOCKLIST, "MEDIUM", 55, 20),
    ("login-portal.sim-phish.example", "domain",         SRC_BLOCKLIST, "MEDIUM", 50, 25),
    # A stale, noisy feed (will earn false-positive feedback)
    (IP_BENIGN,                      "IPv4",            SRC_PROXY,     "LOW",    30, 140),
    ("198.51.100.200",               "IPv4",            SRC_PROXY,     "LOW",    30, 150),
    ("198.51.100.201",               "IPv4",            SRC_PROXY,     "LOW",    30, 155),
]

# ---------------------------------------------------------------------------
# Scenario definitions
# ---------------------------------------------------------------------------
# Each step: (minutes after scenario start, event_name, options)
# options: error (str), params (dict), failed (bool, for ConsoleLogin)

SCENARIOS = [
    {
        "key": "cicd",
        "title": "Compromised CI/CD key",
        "user": "svc-deploy",
        "ip": IP_CICD,
        "ua": "aws-cli/2.15.30 Python/3.11.8 Linux/6.5 exe/x86_64.ubuntu.22",
        "start_hours_ago": 5.5,
        "steps": [
            (0,   "ListUsers", {}),
            (4,   "ListRoles", {}),
            (9,   "ListBuckets", {}),
            (15,  "DescribeInstances", {}),
            (31,  "CreateAccessKey", {"params": {"userName": "svc-deploy"}}),
            (47,  "AttachUserPolicy", {"params": {
                "userName": "svc-deploy",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}),
            (63,  "CreatePolicyVersion", {}),
            (95,  "UpdateTrail", {"params": {"name": "management-events"}}),
            (98,  "StopLogging", {"params": {"name": "management-events"}}),
            (121, "PutBucketPolicy", {"params": {"bucketName": "acme-prod-data"}}),
        ],
    },
    {
        "key": "helpdesk",
        "title": "Help-desk social engineering",
        "user": "helpdesk.contractor",
        "ip": IP_HELPDESK,
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0",
        "start_hours_ago": 28,
        "steps": [
            (0,  "ConsoleLogin", {"failed": True}),
            (2,  "ConsoleLogin", {"failed": True}),
            (3,  "ConsoleLogin", {"failed": True}),
            (19, "ConsoleLogin", {}),                       # succeeds after MFA reset
            (22, "DeactivateMFADevice", {"params": {"userName": "helpdesk.contractor"}}),
            (27, "CreateLoginProfile", {"params": {"userName": "j.morrison"}}),
            (34, "AddUserToGroup", {"params": {"groupName": "PlatformAdmins",
                                               "userName": "helpdesk.contractor"}}),
            (41, "CreateAccessKey", {"params": {"userName": "helpdesk.contractor"}}),
            (55, "ListBuckets", {}),
            (61, "GetObject", {"params": {"bucketName": "acme-hr-exports",
                                          "key": "payroll/2026-q4.csv"}}),
        ],
    },
    {
        "key": "leaked",
        "title": "Leaked key, resource hijack",
        "user": "ci-runner-legacy",
        "ip": IP_LEAKED,
        "ua": "aws-sdk-go/1.44.2 (go1.19; linux; amd64)",
        "start_hours_ago": 52,
        "steps": [
            (0,  "DescribeRegions", {}),
            (2,  "DescribeVpcs", {}),
            (4,  "DescribeSecurityGroups", {}),
            (7,  "DescribeInstances", {}),
            (14, "CreateSecurityGroup", {"params": {"groupName": "default-svc"}}),
            (16, "AuthorizeSecurityGroupIngress", {"params": {
                "groupId": "sg-0sim000000000001", "cidrIp": "0.0.0.0/0", "fromPort": 22}}),
            (25, "CreateAccessKey", {"params": {"userName": "ci-runner-legacy"}}),
            (33, "PutUserPolicy", {"params": {"userName": "ci-runner-legacy",
                                              "policyName": "allow-all"}}),
        ],
    },
    {
        "key": "honeytoken_user",
        "title": "Honeytoken: decoy user",
        "user": DECOY_USER,
        "ip": IP_HONEY,
        "ua": "Boto3/1.34.40 md/Botocore#1.34.40 ua/2.0 os/linux#5.15",
        "start_hours_ago": 1.25,
        "steps": [
            # Every call is DENIED - the honeytoken must still fire.
            (0,  "GetCallerIdentity", {}),
            (1,  "ListBuckets", {"error": "AccessDenied"}),
            (3,  "ListUsers", {"error": "AccessDenied"}),
            (5,  "CreateAccessKey", {"error": "AccessDenied",
                                     "params": {"userName": DECOY_USER}}),
        ],
    },
    {
        "key": "honeytoken_bucket",
        "title": "Honeytoken: decoy bucket",
        "user": "ext.analyst",
        "ip": IP_BUCKET,
        "ua": "Cyberduck/8.7.2 (Windows 10)/(amd64)",
        "start_hours_ago": 0.6,
        "steps": [
            # Ordinary-looking account, but it reaches for the decoy bucket.
            (0,  "ListObjects", {"error": "AccessDenied",
                                 "params": {"bucketName": DECOY_BUCKET}}),
            (2,  "GetObject", {"error": "AccessDenied",
                               "params": {"bucketName": DECOY_BUCKET,
                                          "key": "customers-full.sql.gz"}}),
        ],
    },
    {
        "key": "benign",
        "title": "Authorised key rotation",
        "user": "alice.devops",
        "ip": IP_BENIGN,
        "ua": "aws-cli/2.15.30 Python/3.11.8 Darwin/23.3.0",
        "start_hours_ago": 3,
        "steps": [
            (0,  "CreateAccessKey", {"params": {"userName": "alice.devops"}}),
            (12, "DeleteAccessKey", {"params": {"userName": "alice.devops"}}),
        ],
    },
]


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def _out(msg: str = "") -> None:
    print(msg, flush=True)


def _rule(title: str) -> None:
    _out(f"\n{'-' * 66}\n  {title}\n{'-' * 66}")


# ---------------------------------------------------------------------------
# Event synthesis
# ---------------------------------------------------------------------------

def _make_event(name: str, scenario: dict, when: datetime, opts: dict) -> dict:
    """Build an event dict in exactly the shape cloudtrail_analyzer emits."""
    return {
        "event":              name,
        "username":           opts.get("user", scenario["user"]),
        "source_ip":          scenario["ip"],
        "event_time":         str(when),
        "event_source":       EVENT_SOURCES.get(name, "iam.amazonaws.com"),
        "user_agent":         scenario["ua"],
        "error_code":         opts.get("error"),
        "error_message":      "Simulated denial" if opts.get("error") else None,
        "request_parameters": opts.get("params"),
        "user_type":          "IAMUser",
        "aws_region":         "us-east-1",
        "is_suspicious":      name in SUSPICIOUS_EVENTS and not _is_read_only(name),
        "failed_auth":        bool(opts.get("failed")),
        "event_category":     EVENT_CATEGORIES.get(name, "General Activity"),
        "is_read_only":       _is_read_only(name),
    }


def build_events(now: datetime, scenarios: list[dict]) -> list[dict]:
    events = []
    for sc in scenarios:
        start = now - timedelta(hours=sc["start_hours_ago"])
        for minutes, name, opts in sc["steps"]:
            events.append(_make_event(name, sc, start + timedelta(minutes=minutes), opts))
    events.sort(key=lambda e: e["event_time"])
    return events


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------

def seed_iocs(now: datetime) -> int:
    n = 0
    with engine.begin() as conn:
        for indicator, itype, source, severity, conf, age_days in IOCS:
            last_seen = now - timedelta(days=age_days)
            first_seen = last_seen - timedelta(days=14)
            r = conn.execute(
                text("""
                    INSERT IGNORE INTO iocs
                        (indicator, indicator_type, source, severity,
                         confidence, first_seen, last_seen)
                    VALUES (:i, :t, :s, :sev, :c, :fs, :ls)
                """),
                {"i": indicator, "t": itype, "s": source, "sev": severity,
                 "c": conf, "fs": first_seen, "ls": last_seen},
            )
            n += max(r.rowcount, 0)
    return n


def seed_honeytokens() -> int:
    n = 0
    for ttype, value, label in HONEYTOKENS:
        try:
            add_honeytoken(ttype, value, label)
            n += 1
        except Exception as exc:  # already registered by the user -> leave theirs alone
            _out(f"  [skip] honeytoken {value!r}: {str(exc)[:70]}")
    return n


def build_candidates(events: list[dict]) -> list[dict]:
    """
    Run the real detectors and assemble incident candidates exactly as
    POST /incidents/sync does (see backend/app.py::sync_incidents).
    """
    findings = detect_aws_threats(events)

    # Reload IOCs AFTER detection: a honeytoken hit promotes its source IP
    # into the IOC table, and the next correlation pass should see it.
    iocs = get_all_iocs()
    alerts = correlate_threats(events, iocs)

    def _mitre(event_name: str) -> tuple:
        m = map_event(event_name)
        if m["technique"] == "Unknown":
            return None, None
        return (m.get("sub") or m["technique"]), m["name"]

    candidates = []
    for f in findings:
        tid, tname = _mitre(f.get("event", ""))
        rec = get_recommendations(f.get("event", ""))
        candidates.append({
            **f,
            "title": f"{f['category']}: {f.get('event', 'Unknown')}",
            "description": f.get("detection_reason"),
            "mitre_technique_id": tid,
            "mitre_technique_name": tname,
            "response_steps": rec.get("steps", []),
        })
    for a in alerts:
        tid, tname = _mitre(a.get("event", ""))
        candidates.append({
            **a,
            "title": f"Threat IOC Match: {a.get('event', 'Unknown')}",
            "description": (
                f"CloudTrail source IP {a.get('source_ip')} matched "
                f"a stored threat indicator from {a.get('matched_source')}."
            ),
            "mitre_technique_id": tid,
            "mitre_technique_name": tname,
        })
    return candidates


def _incident_key(c: dict) -> str:
    # Must match backend.database.db.save_incidents
    raw = "|".join([c.get("event", "Unknown"),
                    c.get("source_ip") or "",
                    c.get("matched_indicator") or ""])
    return hashlib.sha256(raw.encode()).hexdigest()


def _parse_event_time(s: str) -> datetime:
    dt = datetime.fromisoformat(s)
    # Store as naive local time to match MySQL's NOW() default on created_at
    return dt.astimezone().replace(tzinfo=None) if dt.tzinfo else dt


def save_and_backdate(candidates: list[dict]) -> tuple[int, int]:
    """Save via the real save_incidents(), then tag + back-date each new row."""
    candidates = sorted(candidates, key=lambda c: c.get("event_time") or "")

    # Keys that already exist (e.g. real incidents) must never be tagged
    with engine.connect() as conn:
        existing = {r[0] for r in conn.execute(text("SELECT incident_key FROM incidents"))}

    saved = save_incidents(candidates)

    tagged = 0
    with engine.begin() as conn:
        for c in candidates:  # oldest first -> earliest duplicate wins
            key = _incident_key(c)
            if key in existing:
                continue
            r = conn.execute(
                text("""
                    UPDATE incidents
                       SET incident_name = :tag, created_at = :ts
                     WHERE incident_key = :k AND incident_name IS NULL
                """),
                {"tag": INCIDENT_TAG, "ts": _parse_event_time(c["event_time"]), "k": key},
            )
            tagged += max(r.rowcount, 0)
    return saved, tagged


def _incidents(**where) -> list[dict]:
    clause = " AND ".join(f"{k} = :{k}" for k in where) or "1=1"
    with engine.connect() as conn:
        rows = conn.execute(
            text(f"""SELECT id, event_name, source_ip, matched_source, title
                       FROM incidents
                      WHERE incident_name = :tag AND {clause}
                      ORDER BY created_at"""),
            {"tag": INCIDENT_TAG, **where},
        ).mappings().all()
    return [dict(r) for r in rows]


def apply_analyst_workflow() -> None:
    """
    Simulate an analyst working the queue: TP/FP feedback (moves source
    reliability, which moves future risk scores) and status changes.
    """
    # Feed 1: confirmed hits
    for inc in _incidents(matched_source=SRC_APT29):
        set_incident_feedback(inc["id"], "TruePositive")

    # Feed 2: one genuine hit, one coincidence
    blocklist = _incidents(matched_source=SRC_BLOCKLIST)
    for i, inc in enumerate(blocklist):
        set_incident_feedback(inc["id"], "FalsePositive" if i == 0 else "TruePositive")

    # Feed 3: stale proxy list flagged a legitimate admin
    for inc in _incidents(matched_source=SRC_PROXY):
        set_incident_feedback(inc["id"], "FalsePositive")

    # Status changes (writes incident_history rows too)
    for inc in _incidents(event_name="StopLogging", source_ip=IP_CICD):
        update_incident(inc["id"], "Investigating",
                        "Trail 'management-events' stopped from an IP on the APT29 feed. "
                        "Re-enabled logging; rotating svc-deploy credentials.")
    for inc in _incidents(source_ip=IP_BENIGN):
        update_incident(inc["id"], "Resolved",
                        "Authorised rotation (change ticket CHG-4821). IP is a corporate "
                        "VPN egress wrongly listed on the Open Proxy feed.")
    for ip, note in (
        (IP_HONEY, "Decoy credential used from an unknown IP. Treating as a credential "
                   "leak; checking where the key was exposed."),
        (IP_BUCKET, "Decoy bucket probed by a normal-looking account. Account is likely "
                    "compromised; forcing credential reset."),
    ):
        for inc in _incidents(source_ip=ip):
            if inc["title"].startswith("Honeytoken"):
                update_incident(inc["id"], "Investigating", note)


# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

def cleanup() -> dict:
    with engine.begin() as conn:
        inc = conn.execute(
            text("DELETE FROM incidents WHERE incident_name = :tag"), {"tag": INCIDENT_TAG}
        ).rowcount
        ioc = conn.execute(
            text("DELETE FROM iocs WHERE source LIKE :p"), {"p": f"{IOC_PREFIX}%"}
        ).rowcount
        # IPs auto-promoted by the honeytoken rule
        ioc += conn.execute(
            text("DELETE FROM iocs WHERE source = 'Honeytoken' AND indicator IN :ips")
            .bindparams(bindparam("ips", expanding=True)),
            {"ips": SIM_IPS},
        ).rowcount
        # Reputation row the quality report creates for auto-promoted honeytoken IPs
        conn.execute(text("""
            DELETE FROM source_reputation
             WHERE source = 'Honeytoken'
               AND NOT EXISTS (SELECT 1 FROM iocs WHERE source = 'Honeytoken')
        """))
        ht = conn.execute(
            text("DELETE FROM honeytokens WHERE label LIKE :p"), {"p": f"{HONEY_LABEL_PREFIX}%"}
        ).rowcount
        rep = conn.execute(
            text("DELETE FROM source_reputation WHERE source LIKE :p"), {"p": f"{IOC_PREFIX}%"}
        ).rowcount
    return {"incidents": inc, "iocs": ioc, "honeytokens": ht, "source_reputation": rep}


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def report() -> None:
    from backend.attribution.campaigns import build_campaigns

    _rule("What the platform made of it")
    campaigns = [
        c for c in build_campaigns()
        if c["pivot_value"] in SIM_IPS or c["pivot_value"] in {s["user"] for s in SCENARIOS}
    ]
    if not campaigns:
        _out("  (no campaigns built)")
        return

    for c in sorted(campaigns, key=lambda c: c["start_time"] or ""):
        top = c.get("top_attribution") or {}
        _out(f"\n  {c['pivot_type']}={c['pivot_value']}  -  {len(c['incidents'])} incidents")
        ranked = c.get("all_attributions") or ([top] if top else [])
        if ranked:
            board = "  >  ".join(f"{g['group_id']} {g['jaccard_score']:.2f}" for g in ranked[:3])
            _out(f"    attribution (Jaccard): {board}")
        tids = ", ".join(c["technique_ids"]) or "-"
        _out(f"    techniques observed : {tids}")
        nxt = ", ".join(c.get("likely_next_techniques", [])[:4]) or "-"
        _out(f"    likely next moves   : {nxt}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(description="Instant multi-campaign demo data (no AWS calls).")
    ap.add_argument("--scenarios", default="",
                    help="Comma-separated scenario keys to replay (default: all). "
                         "A subset leaves ATT&CK coverage gaps visible on the Coverage page.")
    ap.add_argument("--cleanup", action="store_true",
                    help="Remove every incident, IOC, honeytoken and reputation row this script made.")
    args = ap.parse_args()

    _out("\n=== Campaign Replay: instant demo data (no AWS calls) ===")

    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            conn.execute(text("SELECT incident_name, feedback FROM incidents LIMIT 1"))
            conn.execute(text("SELECT 1 FROM honeytokens LIMIT 1"))
    except Exception as exc:
        _out(f"\n[FAIL] Database not ready: {str(exc)[:200]}")
        _out("       Check .env credentials and run:  python migrate_incidents.py")
        sys.exit(1)

    chosen = SCENARIOS
    if args.scenarios.strip():
        wanted = [k.strip() for k in args.scenarios.split(",") if k.strip()]
        known = {sc["key"] for sc in SCENARIOS}
        unknown = [k for k in wanted if k not in known]
        if unknown:
            _out(f"\n[FAIL] Unknown scenario(s): {', '.join(unknown)}")
            _out(f"       Valid keys: {', '.join(sorted(known))}")
            sys.exit(2)
        chosen = [sc for sc in SCENARIOS if sc["key"] in wanted]

    removed = cleanup()
    if args.cleanup:
        _out(f"\n[OK] Removed: {removed}")
        return
    if any(removed.values()):
        _out(f"  Cleared previous replay data: {removed}")

    now = datetime.now(timezone.utc)

    _rule("1/5  Threat intelligence")
    _out(f"  {seed_iocs(now)} IOCs inserted across 3 feeds (good / mediocre / stale)")

    _rule("2/5  Honeytokens")
    _out(f"  {seed_honeytokens()} honeytokens registered "
         f"({DECOY_USER!r}, {DECOY_BUCKET!r})")

    _rule("3/5  Synthetic CloudTrail -> real detection pipeline")
    events = build_events(now, chosen)
    _out(f"  {len(events)} events across {len(chosen)} scenarios")
    candidates = build_candidates(events)
    behavioural = sum(1 for c in candidates if not c.get("matched_indicator"))
    _out(f"  {behavioural} behavioural findings + {len(candidates) - behavioural} IOC matches")

    _rule("4/5  Saving incidents")
    saved, tagged = save_and_backdate(candidates)
    _out(f"  {saved} incidents saved ({tagged} back-dated over the last 52 hours)")

    _rule("5/5  Analyst workflow")
    apply_analyst_workflow()
    _out("  Feedback + status changes recorded (feeds reliability -> risk scoring)")

    report()

    _rule("Demo walkthrough")
    _out("""\
  Campaigns      One cluster per actor, ranked against known ATT&CK groups
  Honeytokens    Decoy user + decoy bucket triggered by calls that were all DENIED
  Intel Quality  Feedback has already moved feed reliability: APT29 feed up,
                 stale proxy list down (its old IOCs are scored BAD)
  Coverage Map   Open it BEFORE seeding (all grey) and again after (lit up).
                 For gap analysis, replay a subset: --scenarios cicd
  Incident Resp. Open any incident for evidence, MITRE mapping and playbook

  Remove it all afterwards:  python simulate/replay_campaigns.py --cleanup
""")


if __name__ == "__main__":
    main()
