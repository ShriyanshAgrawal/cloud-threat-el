"""
Normal Activity Seeder
----------------------
Generates realistic day-to-day AWS API calls that appear in CloudTrail
as normal, non-suspicious events.

Purpose: populate the CloudTrail event log with legitimate background
activity so the Incident Monitoring page shows a realistic mix of
normal vs suspicious events, rather than mostly platform self-calls.

All calls are READ-ONLY.  Nothing is created, modified, or deleted.
Every call uses your existing AWS credentials and region.

Usage (from project root):
  python -m simulate.seed_normal_activity            # run once
  python -m simulate.seed_normal_activity --rounds 3 # repeat 3 times
  python -m simulate.seed_normal_activity --dry-run  # print without calling AWS
"""
from __future__ import annotations

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()

AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")

# ---------------------------------------------------------------------------
# Colour helpers (Windows-safe)
# ---------------------------------------------------------------------------

if os.name == "nt":
    os.system("")

_TTY = sys.stdout.isatty()


def _c(code, s):
    return f"\033[{code}m{s}\033[0m" if _TTY else s


def green(s):  return _c("32", s)
def yellow(s): return _c("33", s)
def dim(s):    return _c("2",  s)
def bold(s):   return _c("1",  s)


# ---------------------------------------------------------------------------
# Activity catalogue
#
# Each entry:  (service, method, kwargs, label, mitre_note)
#
# MITRE note is shown for reference only — these are all legitimate calls
# that an attacker would also make during reconnaissance, which is exactly
# why they should appear in a realistic CloudTrail log.
# ---------------------------------------------------------------------------

def build_steps(region: str) -> list[tuple]:
    ec2 = boto3.client("ec2",          region_name=region)
    iam = boto3.client("iam")
    s3  = boto3.client("s3",           region_name=region)
    sts = boto3.client("sts")
    ct  = boto3.client("cloudtrail",   region_name=region)
    org = boto3.client("organizations")

    return [
        # ── Identity & account ────────────────────────────────────────────
        (sts,  "get_caller_identity",   {},
         "STS: who am I?",              "identity probe"),
        (iam,  "get_account_summary",   {},
         "IAM: account summary",        "account enumeration"),
        (iam,  "list_account_aliases",  {},
         "IAM: account aliases",        "account enumeration"),

        # ── IAM users, roles, groups, policies ───────────────────────────
        (iam,  "list_users",            {},
         "IAM: list users",             "T1087.004 Account Discovery"),
        (iam,  "list_roles",            {},
         "IAM: list roles",             "T1087.004 Account Discovery"),
        (iam,  "list_groups",           {},
         "IAM: list groups",            "Account Discovery"),
        (iam,  "list_policies",         {"Scope": "Local"},
         "IAM: list customer policies", "Account Discovery"),
        (iam,  "get_account_password_policy", {},
         "IAM: password policy",        "Account Discovery"),

        # ── EC2 / VPC / networking ────────────────────────────────────────
        (ec2,  "describe_regions",      {},
         "EC2: list regions",           "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_availability_zones", {},
         "EC2: availability zones",     "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_vpcs",         {},
         "EC2: list VPCs",              "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_subnets",      {},
         "EC2: list subnets",           "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_security_groups", {},
         "EC2: list security groups",   "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_instances",    {},
         "EC2: list instances",         "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_key_pairs",    {},
         "EC2: list key pairs",         "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_images",       {"Owners": ["self"]},
         "EC2: list own AMIs",          "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_snapshots",    {"OwnerIds": ["self"]},
         "EC2: list own snapshots",     "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_volumes",      {},
         "EC2: list EBS volumes",       "T1580 Cloud Infrastructure Discovery"),
        (ec2,  "describe_internet_gateways", {},
         "EC2: list internet gateways", "Network topology"),
        (ec2,  "describe_route_tables", {},
         "EC2: list route tables",      "Network topology"),
        (ec2,  "describe_network_interfaces", {},
         "EC2: list network interfaces","Network topology"),
        (ec2,  "describe_elastic_ips",  {},
         "EC2: list Elastic IPs",       "Asset discovery"),
        (ec2,  "describe_load_balancers" if False else "describe_vpn_connections", {},
         "EC2: VPN connections",        "Network topology"),

        # ── S3 ────────────────────────────────────────────────────────────
        (s3,   "list_buckets",          {},
         "S3: list buckets",            "T1619 Cloud Storage Discovery"),

        # ── CloudTrail ────────────────────────────────────────────────────
        (ct,   "describe_trails",       {"includeShadowTrails": False},
         "CloudTrail: describe trails", "Logging discovery"),
        (ct,   "get_event_selectors",   {"TrailName": ""},   # handled below
         "CloudTrail: event selectors", "Logging discovery"),

        # ── Organizations (may fail if not in an org — handled) ───────────
        (org,  "describe_organization", {},
         "Orgs: describe organization", "Account structure"),
        (org,  "list_accounts",         {},
         "Orgs: list accounts",         "Account structure"),
    ]


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_once(region: str, pace: float, dry: bool) -> dict[str, int]:
    counts = {"ok": 0, "skip": 0, "fail": 0}

    ec2 = boto3.client("ec2", region_name=region)
    iam = boto3.client("iam")
    s3  = boto3.client("s3",  region_name=region)
    sts = boto3.client("sts")
    ct  = boto3.client("cloudtrail", region_name=region)

    # Build the step list (not using build_steps helper so we can skip
    # the CloudTrail trail-name lookup in dry mode)
    steps: list[tuple] = [
        # Identity
        (sts, "get_caller_identity",    {},  "STS: who am I?"),
        (iam, "get_account_summary",    {},  "IAM: account summary"),
        (iam, "list_account_aliases",   {},  "IAM: account aliases"),
        # IAM
        (iam, "list_users",             {},  "IAM: list users"),
        (iam, "list_roles",             {},  "IAM: list roles"),
        (iam, "list_groups",            {},  "IAM: list groups"),
        (iam, "list_policies",          {"Scope": "Local"}, "IAM: list customer policies"),
        (iam, "get_account_password_policy", {},            "IAM: password policy"),
        # EC2 / VPC
        (ec2, "describe_regions",       {},  "EC2: list regions"),
        (ec2, "describe_availability_zones", {}, "EC2: availability zones"),
        (ec2, "describe_vpcs",          {},  "EC2: list VPCs"),
        (ec2, "describe_subnets",       {},  "EC2: list subnets"),
        (ec2, "describe_security_groups", {}, "EC2: list security groups"),
        (ec2, "describe_instances",     {},  "EC2: list instances"),
        (ec2, "describe_key_pairs",     {},  "EC2: list key pairs"),
        (ec2, "describe_images",        {"Owners": ["self"]}, "EC2: list own AMIs"),
        (ec2, "describe_snapshots",     {"OwnerIds": ["self"]}, "EC2: list own snapshots"),
        (ec2, "describe_volumes",       {},  "EC2: list EBS volumes"),
        (ec2, "describe_internet_gateways", {}, "EC2: internet gateways"),
        (ec2, "describe_route_tables",  {},  "EC2: route tables"),
        (ec2, "describe_network_interfaces", {}, "EC2: network interfaces"),
        (ec2, "describe_addresses",     {},  "EC2: Elastic IPs"),
        (ec2, "describe_vpn_connections", {}, "EC2: VPN connections"),
        # S3
        (s3,  "list_buckets",           {},  "S3: list buckets"),
        # CloudTrail
        (ct,  "describe_trails",        {"includeShadowTrails": False},
                                             "CloudTrail: describe trails"),
    ]

    for client, method, kwargs, label in steps:
        if dry:
            print(f"  {dim('[DRY]')}  {label}")
            counts["ok"] += 1
            continue

        try:
            getattr(client, method)(**kwargs)
            print(f"  {green('[OK]')}   {label}")
            counts["ok"] += 1
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            # Some calls legitimately fail when the service isn't used
            # (no VPN connections, no org, etc.) — count as skip
            silent = {
                "NoSuchEntity", "AWSOrganizationsNotInUseException",
                "AccessDenied", "AccessDeniedException",
                "InvalidClientTokenId", "AuthFailure",
            }
            if code in silent:
                print(f"  {yellow('[SKIP]')} {label}  ({code})")
                counts["skip"] += 1
            else:
                print(f"  {yellow('[SKIP]')} {label}  ({code})")
                counts["skip"] += 1
        except Exception as exc:
            print(f"  {yellow('[SKIP]')} {label}  ({type(exc).__name__})")
            counts["skip"] += 1

        time.sleep(pace)

    return counts


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Generate normal CloudTrail background activity."
    )
    ap.add_argument("--rounds",  type=int,   default=1,
                    help="How many times to run the full activity set (default 1).")
    ap.add_argument("--pace",    type=float, default=0.3,
                    help="Seconds between API calls (default 0.3).")
    ap.add_argument("--dry-run", action="store_true",
                    help="Print actions without calling AWS.")
    ap.add_argument("--region",  default=AWS_REGION,
                    help=f"AWS region (default: {AWS_REGION} from .env).")
    args = ap.parse_args()

    print()
    print(bold("  Normal Activity Seeder"))
    print(f"  Region  : {args.region}")
    print(f"  Rounds  : {args.rounds}")
    print(f"  Mode    : {'DRY-RUN' if args.dry_run else 'EXECUTE'}")
    print()

    total_ok = total_skip = 0

    for r in range(1, args.rounds + 1):
        if args.rounds > 1:
            print(bold(f"  ── Round {r}/{args.rounds} ──"))
        counts = run_once(args.region, args.pace, args.dry_run)
        total_ok   += counts["ok"]
        total_skip += counts["skip"]
        if r < args.rounds:
            print(f"\n  Waiting 5 s before next round...")
            time.sleep(5)

    print()
    print(f"  Done.  {green(str(total_ok))} OK  "
          f"{yellow(str(total_skip))} skipped")
    print()
    if not args.dry_run:
        print(dim("  CloudTrail delivers events with a 5-15 min delay."))
        print(dim("  Then refresh Incident Monitoring in the platform."))
    print()


if __name__ == "__main__":
    main()
