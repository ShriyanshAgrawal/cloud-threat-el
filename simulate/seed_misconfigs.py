"""
Seed Misconfigurations
----------------------
Creates deliberately misconfigured AWS resources (all named mscan-demo-)
so the scanner has real findings to detect.

Default: dry-run — prints what would be created, makes no AWS calls.
--execute: actually creates the resources.
--cleanup: deletes all mscan-demo- resources.

Also creates COMPLIANT decoys that must NOT be flagged.

After --execute, writes simulate/ground_truth.json.
"""
from __future__ import annotations

import argparse, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()
AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")
PREFIX     = "mscan-demo-"


# ---------------------------------------------------------------------------
# Resources to seed
# ---------------------------------------------------------------------------

SEEDS = [
    # (label, type, expected_check_id, expected_status)
    ("mscan-demo-public-bucket-1",    "s3_bucket",   "s3.public_access_block", "FAIL"),
    ("mscan-demo-public-bucket-2",    "s3_bucket",   "s3.public_access_block", "FAIL"),
    ("mscan-demo-unversioned-bucket", "s3_bucket",   "s3.versioning",          "FAIL"),
    ("mscan-demo-open-sg-ssh",        "sg_ssh",      "ec2.sg_no_open_ssh",     "FAIL"),
    ("mscan-demo-open-sg-rdp",        "sg_rdp",      "ec2.sg_no_open_rdp",     "FAIL"),
    ("mscan-demo-open-sg-all",        "sg_all",      "ec2.sg_no_all_traffic",  "FAIL"),
    ("mscan-demo-secure-bucket",      "s3_compliant", "s3.public_access_block","PASS"),
    ("mscan-demo-locked-sg",          "sg_locked",   "ec2.sg_no_open_ssh",     "PASS"),
]


def _s3():  return boto3.client("s3",  region_name=AWS_REGION)
def _ec2(): return boto3.client("ec2", region_name=AWS_REGION)


def _plan():
    print("\n  Resources that would be created:\n")
    for label, rtype, check_id, expected in SEEDS:
        print(f"    [{rtype:<18}] {label:<40} expect={expected} ({check_id})")
    print(f"\n  Run with --execute to create them.")


def _create_s3_misconfigured(name: str):
    s3 = _s3()
    if AWS_REGION == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name,
                         CreateBucketConfiguration={"LocationConstraint": AWS_REGION})
    # Leave public access block absent → triggers FAIL


def _create_s3_unversioned(name: str):
    s3 = _s3()
    if AWS_REGION == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name,
                         CreateBucketConfiguration={"LocationConstraint": AWS_REGION})
    # Versioning left disabled


def _create_s3_compliant(name: str):
    s3 = _s3()
    if AWS_REGION == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name,
                         CreateBucketConfiguration={"LocationConstraint": AWS_REGION})
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _get_default_vpc():
    ec2  = _ec2()
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
    return vpcs[0]["VpcId"] if vpcs else None


def _create_sg(name: str, port: int | None, all_traffic: bool = False, locked: bool = False):
    ec2 = _ec2()
    vpc = _get_default_vpc()
    kwargs = {"GroupName": name, "Description": f"mscan demo SG {name}"}
    if vpc:
        kwargs["VpcId"] = vpc
    try:
        sg_id = ec2.create_security_group(**kwargs)["GroupId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidGroup.Duplicate":
            existing = ec2.describe_security_groups(
                Filters=[{"Name": "group-name", "Values": [name]}])["SecurityGroups"]
            if existing:
                return existing[0]["GroupId"]
        raise
    if locked:
        return sg_id
    if all_traffic:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    elif port:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    return sg_id


def _execute():
    created = []
    for label, rtype, check_id, expected in SEEDS:
        try:
            if rtype == "s3_bucket":
                _create_s3_misconfigured(label)
            elif rtype == "s3_unversioned":
                _create_s3_unversioned(label)
            elif rtype == "s3_compliant":
                _create_s3_compliant(label)
            elif rtype == "sg_ssh":
                _create_sg(label, port=22)
            elif rtype == "sg_rdp":
                _create_sg(label, port=3389)
            elif rtype == "sg_all":
                _create_sg(label, all_traffic=True)
            elif rtype == "sg_locked":
                _create_sg(label, port=None, locked=True)
            print(f"  [OK] {label}")
            created.append({"resource_id": label, "check_id": check_id, "expected_status": expected})
        except ClientError as exc:
            print(f"  [SKIP] {label}: {exc.response['Error']['Code']}")

    # Write ground truth
    out_path = os.path.join(os.path.dirname(__file__), "ground_truth.json")
    with open(out_path, "w") as f:
        json.dump({"resources": created}, f, indent=2)
    print(f"\n  Ground truth written to {out_path}")


def _cleanup():
    s3  = _s3()
    ec2 = _ec2()
    print("\n  Cleaning up mscan-demo-* resources...")

    # Buckets
    try:
        for b in s3.list_buckets().get("Buckets", []):
            name = b["Name"]
            if not name.startswith(PREFIX):
                continue
            try:
                # Empty bucket first
                objs = s3.list_object_versions(Bucket=name)
                for v in objs.get("Versions", []) + objs.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
                s3.delete_bucket(Bucket=name)
                print(f"  [OK] deleted bucket {name}")
            except ClientError as exc:
                print(f"  [skip] {name}: {exc.response['Error']['Code']}")
    except ClientError as exc:
        print(f"  [warn] Could not list buckets: {exc}")

    # Security groups
    try:
        for sg in ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [f"{PREFIX}*"]}]
        ).get("SecurityGroups", []):
            if not sg["GroupName"].startswith(PREFIX):
                continue
            try:
                ec2.delete_security_group(GroupId=sg["GroupId"])
                print(f"  [OK] deleted SG {sg['GroupName']}")
            except ClientError as exc:
                print(f"  [skip] {sg['GroupName']}: {exc.response['Error']['Code']}")
    except ClientError as exc:
        print(f"  [warn] Could not list SGs: {exc}")


def main():
    ap = argparse.ArgumentParser(description="Seed mscan-demo- misconfigurations.")
    ap.add_argument("--execute", action="store_true", help="Create real AWS resources.")
    ap.add_argument("--cleanup", action="store_true", help="Delete all mscan-demo- resources.")
    args = ap.parse_args()

    print(f"\n  Seed Misconfigs | Region: {AWS_REGION} | "
          f"Mode: {'CLEANUP' if args.cleanup else 'EXECUTE' if args.execute else 'DRY-RUN'}")

    if args.cleanup:
        _cleanup()
    elif args.execute:
        _execute()
    else:
        _plan()


if __name__ == "__main__":
    main()
