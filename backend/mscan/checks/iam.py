"""IAM security checks — 9 checks. Uses credential report for efficiency."""

from __future__ import annotations

import csv
import io
import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime

from botocore.exceptions import ClientError

from mscan.checks._base import cis
from mscan.core.models import CheckResult, Severity, Status
from mscan.core.registry import CheckContext, check

_KEY_AGE_DAYS = 90
_UNUSED_DAYS = 45


def _iam(ctx):
    return ctx.cached("iam", lambda: ctx.session.client("iam", region_name="us-east-1"))


def _cred_report(ctx) -> list[dict]:
    """Generate and cache the IAM credential report."""

    def _fetch():
        iam = _iam(ctx)
        for _ in range(10):
            try:
                resp = iam.get_credential_report()
                content = resp["Content"].decode("utf-8")
                reader = csv.DictReader(io.StringIO(content))
                return list(reader)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ReportNotPresent":
                    iam.generate_credential_report()
                    time.sleep(2)
                elif exc.response["Error"]["Code"] == "ReportInProgress":
                    time.sleep(2)
                else:
                    raise
        return []

    return ctx.cached("cred_report", _fetch)


def _age(ts_str: str) -> int | None:
    if not ts_str or ts_str in ("N/A", "no_information", "not_supported"):
        return None
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return (datetime.now(UTC) - dt).days
    except ValueError:
        return None


@check("iam.root_mfa", "iam", Severity.CRITICAL, scope="global")
def _root_mfa(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("iam.root_mfa")
    for row in _cred_report(ctx):
        if row.get("user") != "<root_account>":
            continue
        has_mfa = row.get("mfa_active", "false").lower() == "true"
        yield CheckResult(
            check_id="iam.root_mfa",
            service="iam",
            region="global",
            resource_id="root",
            status=Status.PASS if has_mfa else Status.FAIL,
            severity=Severity.CRITICAL,
            cis_control=c,
            cis_section=sec,
            title="Root account MFA",
            evidence={"mfa_active": has_mfa},
            explanation="" if has_mfa else "Root account has no MFA device.",
            remediation_text="Enable MFA on the root account immediately.",
        )


@check("iam.root_no_access_keys", "iam", Severity.CRITICAL, scope="global")
def _root_keys(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("iam.root_no_access_keys")
    for row in _cred_report(ctx):
        if row.get("user") != "<root_account>":
            continue
        key1 = row.get("access_key_1_active", "false").lower() == "true"
        key2 = row.get("access_key_2_active", "false").lower() == "true"
        has_keys = key1 or key2
        yield CheckResult(
            check_id="iam.root_no_access_keys",
            service="iam",
            region="global",
            resource_id="root",
            status=Status.FAIL if has_keys else Status.PASS,
            severity=Severity.CRITICAL,
            cis_control=c,
            cis_section=sec,
            title="Root account access keys",
            evidence={"key1_active": key1, "key2_active": key2},
            explanation="Root account has active access keys." if has_keys else "",
            remediation_text="Delete all root account access keys.",
        )


@check("iam.root_last_used", "iam", Severity.HIGH, scope="global")
def _root_used(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("iam.root_last_used")
    for row in _cred_report(ctx):
        if row.get("user") != "<root_account>":
            continue
        last = row.get("password_last_used", "N/A")
        age = _age(last)
        used_recently = age is not None and age < 30
        yield CheckResult(
            check_id="iam.root_last_used",
            service="iam",
            region="global",
            resource_id="root",
            status=Status.FAIL if used_recently else Status.PASS,
            severity=Severity.HIGH,
            cis_control=c,
            cis_section=sec,
            title="Root account not used recently",
            evidence={"last_used": last, "days_ago": age},
            explanation=f"Root account used {age} days ago." if used_recently else "",
            remediation_text="Use IAM roles instead of the root account for all tasks.",
        )


@check("iam.user_mfa", "iam", Severity.HIGH, scope="global")
def _user_mfa(ctx: CheckContext) -> Iterator[CheckResult]:
    """Flag console users without MFA. Skips users with no password (API-only)."""
    c, sec = cis("iam.user_mfa")
    for row in _cred_report(ctx):
        if row.get("user") == "<root_account>":
            continue
        # Only check users who have console (password) access — fixes defect (c)
        if row.get("password_enabled", "false").lower() != "true":
            yield CheckResult(
                check_id="iam.user_mfa",
                service="iam",
                region="global",
                resource_id=row["user"],
                status=Status.NA,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="IAM user MFA (no console access)",
                evidence={"user": row["user"], "password_enabled": False},
                explanation="User has no console password; MFA check not applicable.",
            )
            continue
        has_mfa = row.get("mfa_active", "false").lower() == "true"
        yield CheckResult(
            check_id="iam.user_mfa",
            service="iam",
            region="global",
            resource_id=row["user"],
            status=Status.PASS if has_mfa else Status.FAIL,
            severity=Severity.HIGH,
            cis_control=c,
            cis_section=sec,
            title="IAM user MFA",
            evidence={"user": row["user"], "mfa_active": has_mfa},
            explanation="" if has_mfa else f"Console user '{row['user']}' has no MFA.",
            remediation_text="Enable MFA for all console users.",
        )


@check("iam.access_key_rotation", "iam", Severity.MEDIUM, scope="global")
def _key_rotation(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("iam.access_key_rotation")
    for row in _cred_report(ctx):
        if row.get("user") == "<root_account>":
            continue
        for key_num in ("1", "2"):
            if row.get(f"access_key_{key_num}_active", "false").lower() != "true":
                continue
            last_rotated = row.get(f"access_key_{key_num}_last_rotated", "N/A")
            age = _age(last_rotated)
            if age is None:
                continue
            old = age > _KEY_AGE_DAYS
            yield CheckResult(
                check_id="iam.access_key_rotation",
                service="iam",
                region="global",
                resource_id=f"{row['user']}/key{key_num}",
                status=Status.FAIL if old else Status.PASS,
                severity=Severity.MEDIUM,
                cis_control=c,
                cis_section=sec,
                title=f"IAM access key rotation (key {key_num})",
                evidence={
                    "user": row["user"],
                    "age_days": age,
                    "threshold": _KEY_AGE_DAYS,
                },
                explanation=f"Key {key_num} for '{row['user']}' is {age} days old."
                if old
                else "",
                remediation_text=f"Rotate access keys every {_KEY_AGE_DAYS} days.",
            )


@check("iam.unused_credentials", "iam", Severity.MEDIUM, scope="global")
def _unused(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("iam.unused_credentials")
    for row in _cred_report(ctx):
        if row.get("user") == "<root_account>":
            continue
        last = row.get("password_last_used", "N/A")
        age = _age(last)
        stale = age is not None and age > _UNUSED_DAYS
        # Access keys count too. A key that was never used is aged from creation.
        for key_num in ("1", "2"):
            if row.get(f"access_key_{key_num}_active", "false").lower() != "true":
                continue
            used = row.get(f"access_key_{key_num}_last_used_date", "N/A")
            key_age = _age(used)
            if key_age is None:
                key_age = _age(row.get(f"access_key_{key_num}_last_rotated", "N/A"))
            if key_age is None:
                continue
            key_stale = key_age > _UNUSED_DAYS
            yield CheckResult(
                check_id="iam.unused_credentials",
                service="iam",
                region="global",
                resource_id=f"{row['user']}/key{key_num}",
                status=Status.FAIL if key_stale else Status.PASS,
                severity=Severity.MEDIUM,
                cis_control=c,
                cis_section=sec,
                title=f"IAM unused credentials (access key {key_num})",
                evidence={
                    "user": row["user"],
                    "days_since_use": key_age,
                    "never_used": _age(used) is None,
                },
                explanation=(
                    f"Access key {key_num} unused for {key_age} days."
                    if key_stale
                    else ""
                ),
                remediation_text=(
                    "Disable or delete credentials unused for more than 45 days."
                ),
            )
        if row.get("password_enabled", "false").lower() == "true":
            yield CheckResult(
                check_id="iam.unused_credentials",
                service="iam",
                region="global",
                resource_id=row["user"],
                status=Status.FAIL if stale else Status.PASS,
                severity=Severity.MEDIUM,
                cis_control=c,
                cis_section=sec,
                title="IAM unused credentials",
                evidence={"user": row["user"], "days_since_use": age},
                explanation=f"Credentials unused for {age} days." if stale else "",
                remediation_text=(
                    "Disable or delete credentials unused for more than 45 days."
                ),
            )


@check(
    "iam.password_policy",
    "iam",
    Severity.MEDIUM,
    scope="global",
    fixer_id="iam_password_policy_update",
)
def _pw_policy(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("iam.password_policy")
    iam = _iam(ctx)
    try:
        pol = iam.get_account_password_policy()["PasswordPolicy"]
        issues = []
        if int(pol.get("MinimumPasswordLength", 0)) < 14:
            issues.append(
                f"MinimumPasswordLength={pol.get('MinimumPasswordLength')} (need ≥14)"
            )
        if not pol.get("RequireUppercaseCharacters"):
            issues.append("RequireUppercaseCharacters=false")
        if not pol.get("RequireLowercaseCharacters"):
            issues.append("RequireLowercaseCharacters=false")
        if not pol.get("RequireNumbers"):
            issues.append("RequireNumbers=false")
        if not pol.get("RequireSymbols"):
            issues.append("RequireSymbols=false")
        if not pol.get("PasswordReusePrevention"):
            issues.append("PasswordReusePrevention not set")
        if not pol.get("ExpirePasswords"):
            issues.append("ExpirePasswords=false")
        yield CheckResult(
            check_id="iam.password_policy",
            service="iam",
            region="global",
            resource_id="account",
            status=Status.PASS if not issues else Status.FAIL,
            severity=Severity.MEDIUM,
            cis_control=c,
            cis_section=sec,
            title="IAM password policy",
            evidence={"policy": pol, "issues": issues},
            explanation="; ".join(issues) if issues else "",
            remediation_text="Update account password policy to CIS requirements.",
            auto_fixable=bool(issues),
            fixer_id="iam_password_policy_update" if issues else None,
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            yield CheckResult(
                check_id="iam.password_policy",
                service="iam",
                region="global",
                resource_id="account",
                status=Status.FAIL,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="No IAM password policy configured",
                evidence={},
                explanation="No account password policy is set.",
                remediation_text="Configure an account-level IAM password policy.",
                auto_fixable=True,
                fixer_id="iam_password_policy_update",
            )
        else:
            raise


@check("iam.no_admin_on_user", "iam", Severity.HIGH, scope="global")
def _admin_on_user(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("iam.no_admin_on_user")
    iam = _iam(ctx)
    pager = iam.get_paginator("list_users")
    for page in pager.paginate():
        for user in page.get("Users", []):
            uname = user["UserName"]
            attached = iam.list_attached_user_policies(UserName=uname)[
                "AttachedPolicies"
            ]
            admin = [
                p for p in attached if "AdministratorAccess" in p.get("PolicyArn", "")
            ]
            yield CheckResult(
                check_id="iam.no_admin_on_user",
                service="iam",
                region="global",
                resource_id=uname,
                status=Status.FAIL if admin else Status.PASS,
                severity=Severity.HIGH,
                cis_control=c,
                cis_section=sec,
                title="IAM user has AdministratorAccess directly attached",
                evidence={"admin_policies": [p["PolicyArn"] for p in admin]},
                explanation=f"'{uname}' has AdministratorAccess attached."
                if admin
                else "",
                remediation_text="Replace AdministratorAccess with scoped policies.",
            )


@check("iam.no_star_star_policy", "iam", Severity.CRITICAL, scope="global")
def _star_star(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("iam.no_star_star_policy")
    iam = _iam(ctx)
    pager = iam.get_paginator("list_policies")
    for page in pager.paginate(Scope="Local"):
        for pol in page.get("Policies", []):
            arn = pol["Arn"]  # list_policies returns "Arn", not "PolicyArn"
            version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
            doc = iam.get_policy_version(PolicyArn=arn, VersionId=version)[
                "PolicyVersion"
            ]["Document"]
            if isinstance(doc, str):
                doc = json.loads(doc)
            star_star = any(
                st.get("Effect") == "Allow"
                and st.get("Action") in ("*", ["*"])
                and st.get("Resource") in ("*", ["*"])
                for st in doc.get("Statement", [])
            )
            yield CheckResult(
                check_id="iam.no_star_star_policy",
                service="iam",
                region="global",
                resource_id=arn,
                status=Status.FAIL if star_star else Status.PASS,
                severity=Severity.CRITICAL,
                cis_control=c,
                cis_section=sec,
                title="IAM policy grants Action:* Resource:*",
                evidence={"policy_arn": arn, "star_star": star_star},
                explanation=f"Policy {arn} grants full admin." if star_star else "",
                remediation_text="Replace wildcard policies with scoped permissions.",
            )
