"""CloudTrail security checks — 5 checks, multi-region aware."""

from __future__ import annotations

from botocore.exceptions import ClientError

from mscan.checks._base import cis
from mscan.core.models import CheckResult, Severity, Status
from mscan.core.registry import check


def _ct(ctx):
    return ctx.cached(
        "cloudtrail", lambda: ctx.session.client("cloudtrail", region_name=ctx.region)
    )


def _s3(ctx):
    return ctx.cached(
        "s3_ct", lambda: ctx.session.client("s3", region_name="us-east-1")
    )


def _trails(ctx):
    return ctx.cached(
        "trails",
        lambda: (
            _ct(ctx).describe_trails(includeShadowTrails=False).get("trailList", [])
        ),
    )


@check("cloudtrail.multi_region", "cloudtrail", Severity.CRITICAL, scope="regional")
def _multi(ctx):
    c, sec = cis("cloudtrail.multi_region")
    trails = _trails(ctx)
    multi = [t for t in trails if t.get("IsMultiRegionTrail")]
    yield CheckResult(
        check_id="cloudtrail.multi_region",
        service="cloudtrail",
        region=ctx.region,
        resource_id=f"cloudtrail/{ctx.region}",
        status=Status.PASS if multi else Status.FAIL,
        severity=Severity.CRITICAL,
        cis_control=c,
        cis_section=sec,
        title="CloudTrail multi-region trail",
        evidence={
            "multi_region_trails": [t["Name"] for t in multi],
            "total_trails": len(trails),
        },
        explanation="" if multi else "No multi-region CloudTrail trail found.",
        remediation_text="Create a multi-region CloudTrail trail.",
    )


@check(
    "cloudtrail.trail_logging",
    "cloudtrail",
    Severity.CRITICAL,
    scope="regional",
    fixer_id="cloudtrail_start_logging",
)
def _logging(ctx):
    c, sec = cis("cloudtrail.trail_logging")
    ct = _ct(ctx)
    for trail in _trails(ctx):
        name = trail["Name"]
        try:
            status = ct.get_trail_status(Name=trail.get("TrailARN", name))
            logging_on = status.get("IsLogging", False)
            yield CheckResult(
                check_id="cloudtrail.trail_logging",
                service="cloudtrail",
                region=ctx.region,
                resource_id=name,
                status=Status.PASS if logging_on else Status.FAIL,
                severity=Severity.CRITICAL,
                cis_control=c,
                cis_section=sec,
                title="CloudTrail trail is logging",
                evidence={"trail": name, "is_logging": logging_on},
                explanation="" if logging_on else f"Trail '{name}' is not logging.",
                remediation_text=f"aws cloudtrail start-logging --name {name}",
                auto_fixable=not logging_on,
                fixer_id="cloudtrail_start_logging" if not logging_on else None,
            )
        except ClientError as exc:
            yield CheckResult(
                check_id="cloudtrail.trail_logging",
                service="cloudtrail",
                region=ctx.region,
                resource_id=name,
                status=Status.ERROR,
                severity=Severity.CRITICAL,
                cis_control=c,
                cis_section=sec,
                title="CloudTrail logging status check failed",
                evidence={"error": str(exc)},
                error_code=exc.response["Error"]["Code"],
            )


@check(
    "cloudtrail.log_validation",
    "cloudtrail",
    Severity.HIGH,
    scope="regional",
    fixer_id="cloudtrail_enable_log_validation",
)
def _validation(ctx):
    c, sec = cis("cloudtrail.log_validation")
    for trail in _trails(ctx):
        name = trail["Name"]
        ok = trail.get("LogFileValidationEnabled", False)
        yield CheckResult(
            check_id="cloudtrail.log_validation",
            service="cloudtrail",
            region=ctx.region,
            resource_id=name,
            status=Status.PASS if ok else Status.FAIL,
            severity=Severity.HIGH,
            cis_control=c,
            cis_section=sec,
            title="CloudTrail log file validation",
            evidence={"trail": name, "validation_enabled": ok},
            explanation="" if ok else f"Log file validation disabled for '{name}'.",
            remediation_text="Enable log file validation on the CloudTrail trail.",
            auto_fixable=not ok,
            fixer_id="cloudtrail_enable_log_validation" if not ok else None,
        )


@check("cloudtrail.bucket_public", "cloudtrail", Severity.CRITICAL, scope="regional")
def _bucket_public(ctx):
    c, sec = cis("cloudtrail.bucket_public")
    s3 = _s3(ctx)
    for trail in _trails(ctx):
        name = trail["Name"]
        bucket = trail.get("S3BucketName", "")
        if not bucket:
            continue
        try:
            status = s3.get_bucket_policy_status(Bucket=bucket)
            public = status.get("PolicyStatus", {}).get("IsPublic", False)
            yield CheckResult(
                check_id="cloudtrail.bucket_public",
                service="cloudtrail",
                region=ctx.region,
                resource_id=f"{name}/{bucket}",
                status=Status.FAIL if public else Status.PASS,
                severity=Severity.CRITICAL,
                cis_control=c,
                cis_section=sec,
                title="CloudTrail S3 bucket not public",
                evidence={"trail": name, "bucket": bucket, "is_public": public},
                explanation=f"CloudTrail log bucket '{bucket}' is publicly accessible."
                if public
                else "",
                remediation_text="Block public access on the CloudTrail S3 bucket.",
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucketPolicy":
                yield CheckResult(
                    check_id="cloudtrail.bucket_public",
                    service="cloudtrail",
                    region=ctx.region,
                    resource_id=f"{name}/{bucket}",
                    status=Status.PASS,
                    severity=Severity.CRITICAL,
                    cis_control=c,
                    cis_section=sec,
                    title="CloudTrail S3 bucket not public",
                    evidence={"bucket": bucket, "note": "no_policy"},
                )
            else:
                raise


@check("cloudtrail.kms_encrypted", "cloudtrail", Severity.HIGH, scope="regional")
def _kms(ctx):
    c, sec = cis("cloudtrail.kms_encrypted")
    for trail in _trails(ctx):
        name = trail["Name"]
        kms = trail.get("KMSKeyId")
        yield CheckResult(
            check_id="cloudtrail.kms_encrypted",
            service="cloudtrail",
            region=ctx.region,
            resource_id=name,
            status=Status.PASS if kms else Status.FAIL,
            severity=Severity.HIGH,
            cis_control=c,
            cis_section=sec,
            title="CloudTrail logs KMS encrypted",
            evidence={"trail": name, "kms_key_id": kms},
            explanation="" if kms else f"Trail '{name}' not encrypted with KMS.",
            remediation_text="Configure a KMS CMK for CloudTrail log encryption.",
        )
