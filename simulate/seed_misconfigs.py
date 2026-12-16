"""Seed deliberately misconfigured resources (all named ``mscan-demo-``).

Default is a dry run that prints what would be created. ``--execute`` creates the
resources and writes a ground-truth file; ``--cleanup`` removes everything with
the prefix. Compliant decoys are created too and must NOT be flagged.

The ground truth records the identifier the scanner reports: the bucket name for
buckets and the real ``sg-...`` id for security groups.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

PREFIX = "mscan-demo-"
DEFAULT_GROUND_TRUTH = Path(__file__).with_name("ground_truth.json")

# (name, kind, [(check_id, expected_status), ...])
RESOURCES = [
    (
        "mscan-demo-public-bucket-1",
        "bucket",
        [("s3.public_access_block", "FAIL"), ("s3.versioning", "FAIL")],
    ),
    ("mscan-demo-public-bucket-2", "bucket", [("s3.public_access_block", "FAIL")]),
    ("mscan-demo-unversioned-bucket", "bucket", [("s3.versioning", "FAIL")]),
    (
        "mscan-demo-secure-bucket",
        "hardened_bucket",
        [("s3.public_access_block", "PASS"), ("s3.versioning", "PASS")],
    ),
    (
        "mscan-demo-open-sg-ssh",
        "sg_ssh",
        [("ec2.sg_no_open_ssh", "FAIL"), ("ec2.sg_no_open_rdp", "PASS")],
    ),
    (
        "mscan-demo-open-sg-rdp",
        "sg_rdp",
        [("ec2.sg_no_open_rdp", "FAIL"), ("ec2.sg_no_open_ssh", "PASS")],
    ),
    ("mscan-demo-open-sg-all", "sg_all", [("ec2.sg_no_all_traffic", "FAIL")]),
    (
        "mscan-demo-locked-sg",
        "sg_locked",
        [
            ("ec2.sg_no_open_ssh", "PASS"),
            ("ec2.sg_no_open_rdp", "PASS"),
            ("ec2.sg_no_all_traffic", "PASS"),
        ],
    ),
]

_WORLD = [{"CidrIp": "0.0.0.0/0"}]


def _region() -> str:
    return os.getenv("AWS_REGION", "ap-south-1")


def _s3():
    return boto3.client("s3", region_name=_region())


def _ec2():
    return boto3.client("ec2", region_name=_region())


def _create_bucket(name: str, hardened: bool = False) -> str:
    s3 = _s3()
    if _region() == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": _region()}
        )
    if hardened:
        s3.put_public_access_block(
            Bucket=name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        s3.put_bucket_versioning(
            Bucket=name, VersioningConfiguration={"Status": "Enabled"}
        )
    return name


def _create_sg(name: str, permissions: list[dict]) -> str:
    ec2 = _ec2()
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])
    kwargs = {"GroupName": name, "Description": f"mscan demo {name}"}
    if vpcs["Vpcs"]:
        kwargs["VpcId"] = vpcs["Vpcs"][0]["VpcId"]
    try:
        group_id = ec2.create_security_group(**kwargs)["GroupId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.Duplicate":
            raise
        found = ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [name]}]
        )["SecurityGroups"]
        return found[0]["GroupId"]
    if permissions:
        ec2.authorize_security_group_ingress(
            GroupId=group_id, IpPermissions=permissions
        )
    return group_id


def _create(name: str, kind: str) -> str:
    """Create one resource and return the id the scanner will report for it."""
    if kind == "bucket":
        return _create_bucket(name)
    if kind == "hardened_bucket":
        return _create_bucket(name, hardened=True)
    port_rule = lambda port: [  # noqa: E731
        {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": _WORLD}
    ]
    if kind == "sg_ssh":
        return _create_sg(name, port_rule(22))
    if kind == "sg_rdp":
        return _create_sg(name, port_rule(3389))
    if kind == "sg_all":
        return _create_sg(name, [{"IpProtocol": "-1", "IpRanges": _WORLD}])
    if kind == "sg_locked":
        return _create_sg(name, [])
    raise ValueError(f"unknown resource kind {kind}")


def plan() -> None:
    print("\n  Resources that would be created:\n")
    for name, kind, expectations in RESOURCES:
        exp = ", ".join(f"{c}={s}" for c, s in expectations)
        print(f"    {kind:<16} {name:<32} expect: {exp}")
    print("\n  Run with --execute to create them.")


def seed(ground_truth_path: Path = DEFAULT_GROUND_TRUTH) -> list[dict]:
    """Create every resource and write the ground-truth file."""
    truth: list[dict] = []
    for name, kind, expectations in RESOURCES:
        try:
            resource_id = _create(name, kind)
        except ClientError as exc:
            print(f"  [SKIP] {name}: {exc.response['Error']['Code']}")
            continue
        print(f"  [OK]   {name} -> {resource_id}")
        for check_id, status in expectations:
            truth.append(
                {
                    "name": name,
                    "resource_id": resource_id,
                    "check_id": check_id,
                    "expected_status": status,
                }
            )
    ground_truth_path.parent.mkdir(parents=True, exist_ok=True)
    ground_truth_path.write_text(json.dumps({"resources": truth}, indent=2))
    print(f"\n  Ground truth ({len(truth)} expectations) -> {ground_truth_path}")
    return truth


def cleanup() -> None:
    """Stateless sweep: delete only resources whose name carries the prefix."""
    s3, ec2 = _s3(), _ec2()
    print("\n  Cleaning up mscan-demo-* resources...")
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        if not name.startswith(PREFIX):
            continue
        try:
            listing = s3.list_object_versions(Bucket=name)
            for v in listing.get("Versions", []) + listing.get("DeleteMarkers", []):
                s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
            s3.delete_bucket(Bucket=name)
            print(f"  [OK]   deleted bucket {name}")
        except ClientError as exc:
            print(f"  [skip] {name}: {exc.response['Error']['Code']}")
    groups = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [f"{PREFIX}*"]}]
    )["SecurityGroups"]
    for group in groups:
        if not group["GroupName"].startswith(PREFIX):
            continue
        try:
            ec2.delete_security_group(GroupId=group["GroupId"])
            print(f"  [OK]   deleted security group {group['GroupName']}")
        except ClientError as exc:
            print(f"  [skip] {group['GroupName']}: {exc.response['Error']['Code']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Seed mscan-demo- misconfigurations.")
    ap.add_argument("--execute", action="store_true", help="Create the resources.")
    ap.add_argument("--cleanup", action="store_true", help="Delete mscan-demo- ones.")
    ap.add_argument(
        "--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH, help="Output file."
    )
    args = ap.parse_args(argv)
    mode = "CLEANUP" if args.cleanup else "EXECUTE" if args.execute else "DRY-RUN"
    print(f"\n  Seed misconfigs | region {_region()} | mode {mode}")
    if args.cleanup:
        cleanup()
    elif args.execute:
        seed(args.ground_truth)
    else:
        plan()
    return 0


if __name__ == "__main__":
    sys.exit(main())
