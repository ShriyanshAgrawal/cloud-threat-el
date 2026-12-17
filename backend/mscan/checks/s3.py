"""S3 security checks, PASS/FAIL/ERROR per bucket, no swallowed errors."""

from __future__ import annotations

import json
from collections.abc import Iterator

from botocore.exceptions import ClientError

from mscan.checks._base import cis
from mscan.core.models import CheckResult, Exposure, Severity, Status
from mscan.core.registry import CheckContext, check
from mscan.core.session import get_client


def _s3(ctx):
    return ctx.cached("s3", lambda: ctx.session.client("s3", region_name="us-east-1"))


def _buckets(ctx):
    return ctx.cached("s3_buckets", lambda: _s3(ctx).list_buckets().get("Buckets", []))


@check(
    "s3.public_access_block",
    "s3",
    Severity.HIGH,
    scope="global",
    fixer_id="s3_block_public_access",
)
def _pub_block(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("s3.public_access_block")
    s3 = _s3(ctx)
    for b in _buckets(ctx):
        name = b["Name"]
        try:
            cfg = s3.get_public_access_block(Bucket=name)[
                "PublicAccessBlockConfiguration"
            ]
            all_on = all(
                [
                    cfg.get("BlockPublicAcls"),
                    cfg.get("IgnorePublicAcls"),
                    cfg.get("BlockPublicPolicy"),
                    cfg.get("RestrictPublicBuckets"),
                ]
            )
            yield CheckResult(
                check_id="s3.public_access_block",
                service="s3",
                region="global",
                resource_id=name,
                resource_arn=f"arn:aws:s3:::{name}",
                status=Status.PASS if all_on else Status.FAIL,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="S3 public access block",
                evidence={"config": cfg},
                explanation=""
                if all_on
                else f"Disabled: {[k for k, v in cfg.items() if not v]}",
                remediation_text="Enable all four PublicAccessBlock settings.",
                auto_fixable=not all_on,
                fixer_id="s3_block_public_access" if not all_on else None,
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchPublicAccessBlockConfiguration":
                yield CheckResult(
                    check_id="s3.public_access_block",
                    service="s3",
                    region="global",
                    resource_id=name,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    cis_control=c,
                    cis_section=sec,
                    title="S3 public access block not configured",
                    evidence={"config": "not_set"},
                    explanation="No public access block configured.",
                    remediation_text="Enable all four PublicAccessBlock settings.",
                    auto_fixable=True,
                    fixer_id="s3_block_public_access",
                )
            elif code in ("AccessDenied", "AccessDeniedException"):
                yield CheckResult(
                    check_id="s3.public_access_block",
                    service="s3",
                    region="global",
                    resource_id=name,
                    status=Status.ERROR,
                    severity=Severity.HIGH,
                    cis_control=c,
                    cis_section=sec,
                    title="S3 public access block check failed",
                    evidence={"error": str(exc)},
                    error_code=code,
                )
            else:
                raise


@check("s3.account_public_access", "s3", Severity.HIGH, scope="global")
def _account_pab(ctx: CheckContext) -> Iterator[CheckResult]:
    """Account-level S3 public access block (s3control)."""
    c, sec = cis("s3.account_public_access")
    try:
        account = ctx.session.client(
            "sts", region_name="us-east-1"
        ).get_caller_identity()["Account"]
        cfg = get_client(ctx.session, "s3control", "us-east-1").get_public_access_block(
            AccountId=account
        )["PublicAccessBlockConfiguration"]
        all_on = all(
            [
                cfg.get("BlockPublicAcls"),
                cfg.get("IgnorePublicAcls"),
                cfg.get("BlockPublicPolicy"),
                cfg.get("RestrictPublicBuckets"),
            ]
        )
        yield CheckResult(
            check_id="s3.account_public_access",
            service="s3",
            region="global",
            resource_id=account,
            status=Status.PASS if all_on else Status.FAIL,
            severity=Severity.HIGH,
            cis_control=c,
            cis_section=sec,
            title="S3 account-level public access block",
            evidence={"config": cfg},
            explanation=""
            if all_on
            else f"Disabled: {[k for k, v in cfg.items() if not v]}",
            remediation_text=(
                "Enable all four account-level PublicAccessBlock settings."
            ),
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NoSuchPublicAccessBlockConfiguration":
            yield CheckResult(
                check_id="s3.account_public_access",
                service="s3",
                region="global",
                resource_id="account",
                status=Status.FAIL,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="S3 account-level public access block not configured",
                evidence={"config": "not_set"},
                explanation="No account-level public access block.",
                remediation_text=(
                    "Enable all four account-level PublicAccessBlock settings."
                ),
            )
        else:
            yield CheckResult(
                check_id="s3.account_public_access",
                service="s3",
                region="global",
                resource_id="account",
                status=Status.ERROR,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="S3 account public access check failed",
                evidence={"error": str(exc)},
                error_code=code,
            )


@check("s3.bucket_policy_no_star", "s3", Severity.HIGH, scope="global")
def _policy_star(ctx: CheckContext) -> Iterator[CheckResult]:
    """Bucket policy must not make the bucket public (Principal '*')."""
    c, sec = cis("s3.bucket_policy_no_star")
    s3 = _s3(ctx)
    for b in _buckets(ctx):
        name = b["Name"]
        try:
            public = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"][
                "IsPublic"
            ]
            policy = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
            star = [
                st.get("Sid", "?")
                for st in policy.get("Statement", [])
                if st.get("Effect") == "Allow"
                and st.get("Principal") in ("*", {"AWS": "*"})
                and "Condition" not in st
            ]
            bad = public or bool(star)
            yield CheckResult(
                check_id="s3.bucket_policy_no_star",
                service="s3",
                region="global",
                resource_id=name,
                resource_arn=f"arn:aws:s3:::{name}",
                status=Status.FAIL if bad else Status.PASS,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="S3 bucket policy allows public principal",
                evidence={"is_public": public, "star_statements": star},
                explanation="Bucket policy grants access to Principal '*'."
                if bad
                else "",
                remediation_text="Restrict the policy Principal or add conditions.",
                exposure=Exposure(internet_reachable=bad),
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucketPolicy":
                yield CheckResult(
                    check_id="s3.bucket_policy_no_star",
                    service="s3",
                    region="global",
                    resource_id=name,
                    status=Status.PASS,
                    severity=Severity.HIGH,
                    cis_control=c,
                    cis_section=sec,
                    title="S3 bucket policy allows public principal",
                    evidence={"policy": "none"},
                )
            else:
                yield CheckResult(
                    check_id="s3.bucket_policy_no_star",
                    service="s3",
                    region="global",
                    resource_id=name,
                    status=Status.ERROR,
                    severity=Severity.HIGH,
                    cis_control=c,
                    cis_section=sec,
                    title="S3 bucket policy check failed",
                    evidence={"error": str(exc)},
                    error_code=code,
                )


@check("s3.acl_no_public", "s3", Severity.HIGH, scope="global")
def _acl(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("s3.acl_no_public")
    PUBLIC = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
    s3 = _s3(ctx)
    for b in _buckets(ctx):
        name = b["Name"]
        try:
            grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
            pub = [g for g in grants if g.get("Grantee", {}).get("URI") in PUBLIC]
            yield CheckResult(
                check_id="s3.acl_no_public",
                service="s3",
                region="global",
                resource_id=name,
                resource_arn=f"arn:aws:s3:::{name}",
                status=Status.FAIL if pub else Status.PASS,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="S3 bucket ACL public grants",
                evidence={"public_grants": pub},
                explanation="ACL grants public access." if pub else "",
                remediation_text="Remove AllUsers/AuthenticatedUsers grants.",
                exposure=Exposure(internet_reachable=bool(pub)),
            )
        except ClientError as exc:
            yield CheckResult(
                check_id="s3.acl_no_public",
                service="s3",
                region="global",
                resource_id=name,
                status=Status.ERROR,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="S3 ACL check failed",
                evidence={"error": str(exc)},
                error_code=exc.response["Error"]["Code"],
            )


@check(
    "s3.default_encryption",
    "s3",
    Severity.MEDIUM,
    scope="global",
    fixer_id="s3_enable_default_encryption",
)
def _enc(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("s3.default_encryption")
    s3 = _s3(ctx)
    for b in _buckets(ctx):
        name = b["Name"]
        try:
            rules = s3.get_bucket_encryption(Bucket=name)[
                "ServerSideEncryptionConfiguration"
            ]["Rules"]
            yield CheckResult(
                check_id="s3.default_encryption",
                service="s3",
                region="global",
                resource_id=name,
                status=Status.PASS,
                severity=Severity.MEDIUM,
                cis_control=c,
                cis_section=sec,
                title="S3 default encryption enabled",
                evidence={"rules": str(rules)},
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServerSideEncryptionConfigurationNotFoundError":
                yield CheckResult(
                    check_id="s3.default_encryption",
                    service="s3",
                    region="global",
                    resource_id=name,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    cis_control=c,
                    cis_section=sec,
                    title="S3 default encryption not enabled",
                    evidence={},
                    explanation="Objects stored unencrypted by default.",
                    remediation_text="Enable AES-256 or KMS default encryption.",
                    auto_fixable=True,
                    fixer_id="s3_enable_default_encryption",
                )
            else:
                raise


def _denies_insecure_transport(st: dict) -> bool:
    """A Deny on aws:SecureTransport = false (the documented TLS-only pattern)."""
    if st.get("Effect") != "Deny":
        return False
    condition = st.get("Condition") or {}
    for operator in ("Bool", "BoolIfExists"):
        value = (condition.get(operator) or {}).get("aws:SecureTransport")
        values = value if isinstance(value, list) else [value]
        if any(str(v).lower() == "false" for v in values):
            return True
    return False


@check(
    "s3.tls_policy",
    "s3",
    Severity.MEDIUM,
    scope="global",
    fixer_id="s3_enforce_tls_policy",
)
def _tls(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("s3.tls_policy")
    s3 = _s3(ctx)
    for b in _buckets(ctx):
        name = b["Name"]
        try:
            policy = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
            statements = policy.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]
            deny_tls = any(_denies_insecure_transport(st) for st in statements)
            yield CheckResult(
                check_id="s3.tls_policy",
                service="s3",
                region="global",
                resource_id=name,
                status=Status.PASS if deny_tls else Status.FAIL,
                severity=Severity.MEDIUM,
                cis_control=c,
                cis_section=sec,
                title="S3 TLS enforcement",
                evidence={"has_deny_non_tls": deny_tls},
                explanation=""
                if deny_tls
                else "No Deny for aws:SecureTransport=false.",
                remediation_text="Add Deny statement for aws:SecureTransport=false.",
                auto_fixable=not deny_tls,
                fixer_id="s3_enforce_tls_policy" if not deny_tls else None,
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucketPolicy":
                yield CheckResult(
                    check_id="s3.tls_policy",
                    service="s3",
                    region="global",
                    resource_id=name,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    cis_control=c,
                    cis_section=sec,
                    title="S3 no bucket policy (no TLS enforcement)",
                    evidence={},
                    explanation="No bucket policy means non-TLS access is not denied.",
                    remediation_text=(
                        "Create a bucket policy denying aws:SecureTransport=false."
                    ),
                    auto_fixable=True,
                    fixer_id="s3_enforce_tls_policy",
                )
            else:
                raise


@check(
    "s3.versioning", "s3", Severity.LOW, scope="global", fixer_id="s3_enable_versioning"
)
def _ver(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("s3.versioning")
    s3 = _s3(ctx)
    for b in _buckets(ctx):
        name = b["Name"]
        v = s3.get_bucket_versioning(Bucket=name)
        enabled = v.get("Status") == "Enabled"
        yield CheckResult(
            check_id="s3.versioning",
            service="s3",
            region="global",
            resource_id=name,
            status=Status.PASS if enabled else Status.FAIL,
            severity=Severity.LOW,
            cis_control=c,
            cis_section=sec,
            title="S3 versioning",
            evidence={"status": v.get("Status", "Disabled")},
            explanation="" if enabled else "Versioning disabled.",
            remediation_text="Enable S3 bucket versioning.",
            auto_fixable=not enabled,
            fixer_id="s3_enable_versioning" if not enabled else None,
        )


@check("s3.access_logging", "s3", Severity.LOW, scope="global")
def _log(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("s3.access_logging")
    s3 = _s3(ctx)
    for b in _buckets(ctx):
        name = b["Name"]
        resp = s3.get_bucket_logging(Bucket=name)
        enabled = "LoggingEnabled" in resp
        yield CheckResult(
            check_id="s3.access_logging",
            service="s3",
            region="global",
            resource_id=name,
            status=Status.PASS if enabled else Status.FAIL,
            severity=Severity.LOW,
            cis_control=c,
            cis_section=sec,
            title="S3 access logging",
            evidence={"logging": resp.get("LoggingEnabled", {})},
            explanation="" if enabled else "Server access logging not enabled.",
            remediation_text="Enable S3 server access logging.",
        )
