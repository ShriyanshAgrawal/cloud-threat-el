"""
Attack Simulation Script
========================
Simulates a five-step cloud attack chain against your AWS account to
generate realistic CloudTrail events for the platform to detect.

DEFAULT MODE  - dry-run: prints what each step would do, makes no AWS calls.
--execute     - performs the real AWS API calls.
--cleanup     - deletes every resource created by a previous --execute run.

Usage
-----
  # Dry-run (safe, no AWS calls):
  python simulate/simulate_attack.py

  # Real execution:
  python simulate/simulate_attack.py --execute

  # Cleanup after a real run:
  python simulate/simulate_attack.py --cleanup

WARNING
-------
Running with --execute creates real AWS resources and generates real
CloudTrail events in your account.  The script attempts to clean up
after itself but always verify your account afterwards.
Never run this against an account you do not own or have explicit
authorisation to test.
"""

import argparse
import os
import sys
import time
import uuid

import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

AWS_REGION    = os.getenv("AWS_REGION", "ap-south-1")
SIM_USERNAME  = "sim-user"
SIM_SG_NAME   = "sim-open-sg"
SIM_SG_DESC   = "Simulation security group - delete after test"
ADMIN_POLICY  = "arn:aws:iam::aws:policy/AdministratorAccess"
FAKE_BUCKETS  = [
    "sim-nonexistent-bucket-aaa-111",
    "sim-nonexistent-bucket-bbb-222",
    "sim-nonexistent-bucket-ccc-333",
]

# Filled during execution so --cleanup knows what to remove
_created: dict = {
    "user":       False,
    "policy":     False,
    "access_key": None,   # access key ID string
    "sg_id":      None,   # security group ID string
}

# Step result accumulator
_results: list[dict] = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _record(step: str, technique: str, result: str, detail: str = "") -> None:
    _results.append(
        {"step": step, "technique": technique, "result": result, "detail": detail}
    )
    tag = "[DRY-RUN]" if result == "DRY-RUN" else f"[{result}]"
    line = f"  {tag:<10} {technique:<12} {step}"
    if detail:
        line += f"  -  {detail}"
    print(line)


def _separator(title: str) -> None:
    print(f"\n{'─' * 60}")
    print(f"  {title}")
    print(f"{'─' * 60}")


# ---------------------------------------------------------------------------
# Step implementations
# ---------------------------------------------------------------------------

def step_create_user(iam, dry_run: bool) -> None:
    _separator("Step 1 - Create IAM user (T1136.003)")
    if dry_run:
        _record("Create IAM user", "T1136.003", "DRY-RUN",
                f"Would create user '{SIM_USERNAME}'")
        return
    try:
        iam.create_user(UserName=SIM_USERNAME)
        _created["user"] = True
        _record("Create IAM user", "T1136.003", "OK",
                f"User '{SIM_USERNAME}' created")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "EntityAlreadyExists":
            _created["user"] = True          # already exists - still track it
            _record("Create IAM user", "T1136.003", "SKIP",
                    f"User '{SIM_USERNAME}' already exists")
        else:
            _record("Create IAM user", "T1136.003", "FAIL", str(exc))


def step_attach_policy(iam, dry_run: bool) -> None:
    _separator("Step 2 - Attach AdministratorAccess (T1098)")
    if dry_run:
        _record("Attach admin policy", "T1098", "DRY-RUN",
                f"Would attach AdministratorAccess to '{SIM_USERNAME}'")
        return
    try:
        iam.attach_user_policy(UserName=SIM_USERNAME, PolicyArn=ADMIN_POLICY)
        _created["policy"] = True
        _record("Attach admin policy", "T1098", "OK",
                f"AdministratorAccess attached to '{SIM_USERNAME}'")
    except ClientError as exc:
        _record("Attach admin policy", "T1098", "FAIL", str(exc))


def step_create_access_key(iam, dry_run: bool) -> None:
    _separator("Step 3 - Create access key (T1098.001)")
    if dry_run:
        _record("Create access key", "T1098.001", "DRY-RUN",
                f"Would create access key for '{SIM_USERNAME}'")
        return
    try:
        resp = iam.create_access_key(UserName=SIM_USERNAME)
        key_id = resp["AccessKey"]["AccessKeyId"]
        _created["access_key"] = key_id
        _record("Create access key", "T1098.001", "OK",
                f"Key ID {key_id} created for '{SIM_USERNAME}'")
    except ClientError as exc:
        _record("Create access key", "T1098.001", "FAIL", str(exc))


def step_failed_s3_calls(s3, dry_run: bool) -> None:
    _separator("Step 4 - 3 failed S3 calls to nonexistent buckets (T1580)")
    for bucket in FAKE_BUCKETS:
        if dry_run:
            _record("Failed S3 head_bucket", "T1580", "DRY-RUN",
                    f"Would call s3.head_bucket(Bucket='{bucket}')")
            continue
        try:
            s3.head_bucket(Bucket=bucket)
            # Unexpected success - bucket somehow exists
            _record("Failed S3 head_bucket", "T1580", "UNEXPECTED-OK",
                    f"Bucket '{bucket}' exists (rename FAKE_BUCKETS)")
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            # 404 / NoSuchBucket is the expected outcome
            if code in ("404", "NoSuchBucket"):
                _record("Failed S3 head_bucket", "T1580", "OK (expected 404)",
                        f"head_bucket('{bucket}') → {code} as expected")
            else:
                _record("Failed S3 head_bucket", "T1580", "OK (access denied)",
                        f"head_bucket('{bucket}') → {code}")
        # Small pause so the three events appear as distinct CloudTrail entries
        if not dry_run:
            time.sleep(1)


def step_open_security_group(ec2, dry_run: bool) -> None:
    _separator("Step 5 - Create security group, open port 22 to 0.0.0.0/0 (T1562.007)")
    if dry_run:
        _record("Create security group", "T1562.007", "DRY-RUN",
                f"Would create '{SIM_SG_NAME}' and open TCP 22 from 0.0.0.0/0")
        return
    try:
        resp  = ec2.create_security_group(
            GroupName=SIM_SG_NAME,
            Description=SIM_SG_DESC,
        )
        sg_id = resp["GroupId"]
        _created["sg_id"] = sg_id
        _record("Create security group", "T1562.007", "OK",
                f"Security group {sg_id} ('{SIM_SG_NAME}') created")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "InvalidGroup.Duplicate":
            # Retrieve the existing group's ID so cleanup still works
            try:
                existing = ec2.describe_security_groups(
                    Filters=[{"Name": "group-name", "Values": [SIM_SG_NAME]}]
                )["SecurityGroups"]
                if existing:
                    _created["sg_id"] = existing[0]["GroupId"]
            except ClientError:
                pass
            _record("Create security group", "T1562.007", "SKIP",
                    f"'{SIM_SG_NAME}' already exists")
        else:
            _record("Create security group", "T1562.007", "FAIL", str(exc))
            return  # Can't open a rule without a group ID

    if not _created["sg_id"]:
        return

    try:
        ec2.authorize_security_group_ingress(
            GroupId=_created["sg_id"],
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort":   22,
                "ToPort":     22,
                "IpRanges":   [{"CidrIp": "0.0.0.0/0",
                                "Description": "sim - delete me"}],
            }],
        )
        _record("Open port 22 to 0.0.0.0/0", "T1562.007", "OK",
                f"TCP 22 open on {_created['sg_id']}")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "InvalidPermission.Duplicate":
            _record("Open port 22 to 0.0.0.0/0", "T1562.007", "SKIP",
                    "Rule already exists")
        else:
            _record("Open port 22 to 0.0.0.0/0", "T1562.007", "FAIL", str(exc))


# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

def cleanup(iam, ec2) -> None:
    _separator("Cleanup - removing simulation resources")

    # Delete access key
    if _created["access_key"]:
        try:
            iam.delete_access_key(
                UserName=SIM_USERNAME,
                AccessKeyId=_created["access_key"],
            )
            print(f"  [OK]  Access key {_created['access_key']} deleted")
        except ClientError as exc:
            print(f"  [FAIL] Delete access key: {exc}")

    # Detach policy
    if _created["policy"]:
        try:
            iam.detach_user_policy(
                UserName=SIM_USERNAME,
                PolicyArn=ADMIN_POLICY,
            )
            print(f"  [OK]  AdministratorAccess detached from '{SIM_USERNAME}'")
        except ClientError as exc:
            print(f"  [FAIL] Detach policy: {exc}")

    # Delete user
    if _created["user"]:
        # Must delete any remaining access keys first
        try:
            keys = iam.list_access_keys(UserName=SIM_USERNAME)["AccessKeyMetadata"]
            for k in keys:
                iam.delete_access_key(
                    UserName=SIM_USERNAME,
                    AccessKeyId=k["AccessKeyId"],
                )
        except ClientError:
            pass
        try:
            iam.delete_user(UserName=SIM_USERNAME)
            print(f"  [OK]  User '{SIM_USERNAME}' deleted")
        except ClientError as exc:
            print(f"  [FAIL] Delete user: {exc}")

    # Delete security group (revoke rule first)
    if _created["sg_id"]:
        try:
            ec2.revoke_security_group_ingress(
                GroupId=_created["sg_id"],
                IpPermissions=[{
                    "IpProtocol": "tcp",
                    "FromPort":   22,
                    "ToPort":     22,
                    "IpRanges":   [{"CidrIp": "0.0.0.0/0"}],
                }],
            )
        except ClientError:
            pass  # Rule may not exist; ignore
        try:
            ec2.delete_security_group(GroupId=_created["sg_id"])
            print(f"  [OK]  Security group {_created['sg_id']} deleted")
        except ClientError as exc:
            print(f"  [FAIL] Delete security group: {exc}")


# ---------------------------------------------------------------------------
# Summary table
# ---------------------------------------------------------------------------

def print_summary() -> None:
    _separator("Summary")
    col_step = max((len(r["step"]) for r in _results), default=20)
    col_tech = 14
    col_res  = 22
    header = (
        f"  {'Step':<{col_step}}  {'Technique':<{col_tech}}  {'Result':<{col_res}}  Detail"
    )
    print(header)
    print("  " + "─" * (len(header) - 2))
    for r in _results:
        print(
            f"  {r['step']:<{col_step}}  "
            f"{r['technique']:<{col_tech}}  "
            f"{r['result']:<{col_res}}  "
            f"{r['detail']}"
        )
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Simulate a five-step AWS attack chain for detection testing."
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Perform real AWS API calls (default: dry-run only).",
    )
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="Delete resources created by a previous --execute run.",
    )
    args = parser.parse_args()

    dry_run = not args.execute

    print()
    print("╔══════════════════════════════════════════════════════════╗")
    print("║      AWS Attack Chain Simulation - Detection Testing     ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print(f"  Region  : {AWS_REGION}")
    print(f"  Mode    : {'DRY-RUN (no AWS calls)' if dry_run else 'EXECUTE (real AWS calls)'}")
    if args.cleanup:
        print("  Cleanup : enabled - will delete created resources after steps")
    print()

    if not dry_run:
        print("  ⚠  Real AWS calls will be made.  Proceed? [y/N] ", end="", flush=True)
        answer = input().strip().lower()
        if answer != "y":
            print("  Aborted.")
            sys.exit(0)

    # Build boto3 clients
    iam = boto3.client("iam")                        # IAM is global
    s3  = boto3.client("s3",  region_name=AWS_REGION)
    ec2 = boto3.client("ec2", region_name=AWS_REGION)

    # Run each step - a failure in one does not stop the others
    step_create_user(iam, dry_run)
    step_attach_policy(iam, dry_run)
    step_create_access_key(iam, dry_run)
    step_failed_s3_calls(s3, dry_run)
    step_open_security_group(ec2, dry_run)

    if args.cleanup and not dry_run:
        cleanup(iam, ec2)

    print_summary()

    if dry_run:
        print("  Run with --execute to perform real AWS calls.")
        print("  Run with --execute --cleanup to clean up afterwards.")
    print()


if __name__ == "__main__":
    main()

