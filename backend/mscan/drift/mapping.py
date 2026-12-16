"""Which checks to rerun, and on which resource, for each change event."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_S3_BUCKET = ("bucketName",)
_SG = ("groupId",)
_TRAIL = ("name", "trailName")  # CloudTrail uses "name"; it may be a trail ARN
_USER = ("userName",)
_RDS = ("dBInstanceIdentifier",)


@dataclass(frozen=True)
class EventSpec:
    """How one CloudTrail event name maps to a resource and a set of checks."""

    service: str
    checks: tuple[str, ...]
    param_keys: tuple[str, ...] = ()
    fixed_resource: str | None = None  # account-wide settings
    actor_fallback: bool = False  # the API defaults to the caller when omitted
    extra_resources: tuple[str, ...] = ()  # other ids a check may report; {region}


EVENT_SPECS: dict[str, EventSpec] = {
    # S3
    "PutBucketAcl": EventSpec("s3", ("s3.acl_no_public",), _S3_BUCKET),
    "PutBucketPolicy": EventSpec(
        "s3", ("s3.tls_policy", "s3.bucket_policy_no_star"), _S3_BUCKET
    ),
    "DeleteBucketPolicy": EventSpec("s3", ("s3.tls_policy",), _S3_BUCKET),
    "DeletePublicAccessBlock": EventSpec("s3", ("s3.public_access_block",), _S3_BUCKET),
    "PutBucketPublicAccessBlock": EventSpec(
        "s3", ("s3.public_access_block",), _S3_BUCKET
    ),
    # Security groups
    "AuthorizeSecurityGroupIngress": EventSpec(
        "ec2",
        (
            "ec2.sg_no_open_ssh",
            "ec2.sg_no_open_rdp",
            "ec2.sg_no_all_traffic",
            "ec2.sg_no_open_db_ports",
        ),
        _SG,
    ),
    "RevokeSecurityGroupIngress": EventSpec(
        "ec2",
        (
            "ec2.sg_no_open_ssh",
            "ec2.sg_no_open_rdp",
            "ec2.sg_no_all_traffic",
            "ec2.sg_no_open_db_ports",
        ),
        _SG,
    ),
    # CloudTrail: the trail name, or cloudtrail/<region> when no trail is left
    "StopLogging": EventSpec("cloudtrail", ("cloudtrail.trail_logging",), _TRAIL),
    "DeleteTrail": EventSpec(
        "cloudtrail",
        ("cloudtrail.multi_region", "cloudtrail.trail_logging"),
        _TRAIL,
        extra_resources=("cloudtrail/{region}",),
    ),
    "UpdateTrail": EventSpec(
        "cloudtrail",
        (
            "cloudtrail.log_validation",
            "cloudtrail.multi_region",
            "cloudtrail.kms_encrypted",
        ),
        _TRAIL,
    ),
    "PutEventSelectors": EventSpec("cloudtrail", ("cloudtrail.trail_logging",), _TRAIL),
    # IAM
    "CreateAccessKey": EventSpec(
        "iam",
        ("iam.access_key_rotation", "iam.unused_credentials"),
        _USER,
        actor_fallback=True,
    ),
    "AttachUserPolicy": EventSpec("iam", ("iam.no_admin_on_user",), _USER),
    "PutUserPolicy": EventSpec("iam", ("iam.no_admin_on_user",), _USER),
    "DeactivateMFADevice": EventSpec("iam", ("iam.user_mfa",), _USER),
    "CreatePolicyVersion": EventSpec(
        "iam", ("iam.no_star_star_policy",), ("policyArn",)
    ),
    "UpdateAccountPasswordPolicy": EventSpec(
        "iam", ("iam.password_policy",), fixed_resource="account"
    ),
    # RDS
    "ModifyDBInstance": EventSpec(
        "rds",
        (
            "rds.no_public_access",
            "rds.backup_retention",
            "rds.deletion_protection",
            "rds.auto_minor_upgrade",
        ),
        _RDS,
    ),
}

DRIFT_EVENTS = frozenset(EVENT_SPECS)


def resolve_resource(event_name: str, params: Any, actor: str | None) -> str | None:
    """Return the id of the resource an event changed, or None if it cannot be told."""
    spec = EVENT_SPECS.get(event_name)
    if spec is None:
        return None
    if spec.fixed_resource:
        return spec.fixed_resource
    if isinstance(params, dict):
        for key in spec.param_keys:
            value = params.get(key)
            if value:
                value = str(value)
                if spec.service == "cloudtrail" and value.startswith("arn:"):
                    value = value.rsplit("/", 1)[-1]
                return value
    if spec.actor_fallback and actor and actor != "unknown":
        return actor
    return None


def result_matches(
    event_name: str, target: str, result_resource: str, region: str
) -> bool:
    """True if a check result belongs to the resource the event touched.

    Sub-resources match too: access keys are reported as ``<user>/key1``.
    """
    spec = EVENT_SPECS[event_name]
    if result_resource == target or result_resource.startswith(f"{target}/"):
        return True
    return result_resource in {r.format(region=region) for r in spec.extra_resources}
