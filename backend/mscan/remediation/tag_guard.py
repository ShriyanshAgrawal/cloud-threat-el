"""Refuse to touch a resource that is tagged ``mscan:ignore=true``.

Tags are read live from AWS with the read-only scanner identity, not taken from the
stored finding, so a tag added after the scan is still honoured. The guard fails
closed: if the tags cannot be read, the resource is treated as ignored.
"""

from __future__ import annotations

from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from mscan.audit.hashchain import append_audit
from mscan.core.errors import SafetyError
from mscan.core.session import get_client, get_scanner_session

IGNORE_KEY = "mscan:ignore"
GLOBAL_REGION = "us-east-1"


class TagReadError(RuntimeError):
    """The live tags of a resource could not be determined."""


def _tag_map(items: list[dict] | None) -> dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in items or []}


def _is_untaggable(finding: Any) -> bool:
    """Account-wide settings carry no tags, so there is nothing to read."""
    rid = str(finding.resource_id)
    return (
        rid in {"account", "root"}
        or rid.startswith("ebs-default/")
        or rid.startswith("cloudtrail/")  # "no trail exists" in this region
    )


def _s3_tags(session: Any, bucket: str, region: str | None) -> dict[str, str]:
    if not region or region == "global":
        location = get_client(session, "s3", GLOBAL_REGION).get_bucket_location(
            Bucket=bucket
        )["LocationConstraint"]
        region = location or GLOBAL_REGION  # None means us-east-1
    try:
        got = get_client(session, "s3", region).get_bucket_tagging(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchTagSet":
            return {}  # readable, and simply has no tags
        raise
    return _tag_map(got.get("TagSet"))


def _ec2_tags(session: Any, rid: str, region: str) -> dict[str, str]:
    got = get_client(session, "ec2", region).describe_tags(
        Filters=[{"Name": "resource-id", "Values": [rid]}]
    )
    return _tag_map(got.get("Tags"))


def _iam_tags(session: Any, rid: str) -> dict[str, str]:
    iam = get_client(session, "iam", GLOBAL_REGION)
    if rid.startswith("arn:"):
        return _tag_map(iam.list_policy_tags(PolicyArn=rid).get("Tags"))
    user = rid.split("/")[0]  # access keys are reported as "<user>/key1"
    return _tag_map(iam.list_user_tags(UserName=user).get("Tags"))


def _rds_tags(session: Any, rid: str, region: str) -> dict[str, str]:
    rds = get_client(session, "rds", region)
    instances = rds.describe_db_instances(DBInstanceIdentifier=rid)["DBInstances"]
    arn = instances[0]["DBInstanceArn"]
    return _tag_map(rds.list_tags_for_resource(ResourceName=arn).get("TagList"))


def _trail_tags(session: Any, rid: str, region: str) -> dict[str, str]:
    ct = get_client(session, "cloudtrail", region)
    name = rid.split("/")[0]  # "<trail>/<bucket>" for bucket checks
    trails = ct.describe_trails(trailNameList=[name])["trailList"]
    # Match the name exactly instead of trusting the filter or the list order.
    match = [t for t in trails if t.get("Name") == name]
    if not match:
        raise TagReadError(f"trail {name} not found")
    tags = ct.list_tags(ResourceIdList=[match[0]["TrailARN"]])["ResourceTagList"]
    return _tag_map(tags[0].get("TagsList") if tags else [])


def live_tags(finding: Any) -> dict[str, str]:
    """Return the resource's current tags. Raises TagReadError on any failure."""
    if _is_untaggable(finding):
        return {}
    rid = str(finding.resource_id)
    service = finding.service
    region = finding.region if finding.region not in (None, "", "global") else None
    session = get_scanner_session()
    try:
        if service == "s3":
            return _s3_tags(session, rid, region)
        if service in {"ec2", "vpc"}:
            return _ec2_tags(session, rid, region or GLOBAL_REGION)
        if service == "iam":
            return _iam_tags(session, rid)
        if service == "rds":
            return _rds_tags(session, rid, region or GLOBAL_REGION)
        if service == "cloudtrail":
            return _trail_tags(session, rid, region or GLOBAL_REGION)
    except TagReadError:
        raise
    except (ClientError, BotoCoreError, KeyError, IndexError) as exc:
        raise TagReadError(f"cannot read tags for {rid}: {exc}") from exc
    raise TagReadError(f"no tag reader for service '{service}' ({rid})")


def assert_not_ignored(finding: Any, stage: str, actor: str = "mscan") -> None:
    """Raise SafetyError if the resource is tagged mscan:ignore=true or unreadable."""
    try:
        tags = live_tags(finding)
    except TagReadError as exc:
        reason = f"tags could not be read, refusing (fail closed): {exc}"
    else:
        if str(tags.get(IGNORE_KEY, "")).lower() != "true":
            return
        reason = f"tagged {IGNORE_KEY}=true"
    append_audit(
        "Finding",
        str(finding.id),
        "REFUSED_IGNORED",
        actor,
        {"stage": stage, "resource_id": str(finding.resource_id), "reason": reason},
    )
    raise SafetyError(f"Resource '{finding.resource_id}' {reason}.")


def live_security_group_name(finding: Any) -> str:
    """The current GroupName of the finding's security group, read from AWS.

    Uses the read-only scanner session. Fails closed: any read problem raises
    SafetyError. Note that the EC2 console's "Name" column is the Name *tag*; the
    GroupName is a separate value that cannot be changed after creation.
    """
    group_id = str(finding.resource_id)
    region = finding.region if finding.region not in (None, "", "global") else None
    try:
        groups = get_client(
            get_scanner_session(), "ec2", region or GLOBAL_REGION
        ).describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    except (ClientError, BotoCoreError) as exc:
        code = (
            exc.response.get("Error", {}).get("Code", "Unknown")
            if isinstance(exc, ClientError)
            else type(exc).__name__
        )
        raise SafetyError(
            f"Cannot read the name of security group {group_id} ({code}); refusing."
        ) from None
    match = [g for g in groups if g.get("GroupId") == group_id]
    if not match or not match[0].get("GroupName"):
        raise SafetyError(f"Security group {group_id} was not found; refusing.")
    return str(match[0]["GroupName"])
