"""RDS security checks — 5 checks."""

from __future__ import annotations

from mscan.checks._base import cis
from mscan.core.models import CheckResult, Exposure, Severity, Status
from mscan.core.registry import check


def _rds(ctx):
    return ctx.cached("rds", lambda: ctx.session.client("rds", region_name=ctx.region))


def _instances(ctx):
    return ctx.cached(
        "rds_instances",
        lambda: [
            db
            for page in _rds(ctx).get_paginator("describe_db_instances").paginate()
            for db in page["DBInstances"]
        ],
    )


@check(
    "rds.no_public_access",
    "rds",
    Severity.CRITICAL,
    scope="regional",
    fixer_id="rds_disable_public_access",
)
def _pub(ctx):
    c, sec = cis("rds.no_public_access")
    for db in _instances(ctx):
        did = db["DBInstanceIdentifier"]
        public = db.get("PubliclyAccessible", False)
        yield CheckResult(
            check_id="rds.no_public_access",
            service="rds",
            region=ctx.region,
            resource_id=did,
            status=Status.FAIL if public else Status.PASS,
            severity=Severity.CRITICAL,
            cis_control=c,
            cis_section=sec,
            title="RDS instance publicly accessible",
            evidence={"publicly_accessible": public},
            explanation=f"RDS instance '{did}' is publicly accessible."
            if public
            else "",
            remediation_text="Set PubliclyAccessible=false on the RDS instance.",
            auto_fixable=public,
            fixer_id="rds_disable_public_access" if public else None,
            exposure=Exposure(internet_reachable=public),
        )


@check("rds.storage_encrypted", "rds", Severity.HIGH, scope="regional")
def _enc(ctx):
    c, sec = cis("rds.storage_encrypted")
    for db in _instances(ctx):
        did = db["DBInstanceIdentifier"]
        encrypted = db.get("StorageEncrypted", False)
        yield CheckResult(
            check_id="rds.storage_encrypted",
            service="rds",
            region=ctx.region,
            resource_id=did,
            status=Status.PASS if encrypted else Status.FAIL,
            severity=Severity.HIGH,
            cis_control=c,
            cis_section=sec,
            title="RDS storage encryption",
            evidence={"storage_encrypted": encrypted},
            explanation="" if encrypted else f"RDS '{did}' storage not encrypted.",
            remediation_text=(
                "Enable storage encryption (requires a new instance if unencrypted)."
            ),
        )


@check(
    "rds.backup_retention",
    "rds",
    Severity.MEDIUM,
    scope="regional",
    fixer_id="rds_enable_backup_retention",
)
def _backup(ctx):
    c, sec = cis("rds.backup_retention")
    for db in _instances(ctx):
        did = db["DBInstanceIdentifier"]
        days = db.get("BackupRetentionPeriod", 0)
        ok = days >= 7
        yield CheckResult(
            check_id="rds.backup_retention",
            service="rds",
            region=ctx.region,
            resource_id=did,
            status=Status.PASS if ok else Status.FAIL,
            severity=Severity.MEDIUM,
            cis_control=c,
            cis_section=sec,
            title="RDS backup retention ≥ 7 days",
            evidence={"backup_retention_period": days},
            explanation="" if ok else f"Backup retention is {days} days (need ≥7).",
            remediation_text="Set backup retention period to at least 7 days.",
            auto_fixable=not ok,
            fixer_id="rds_enable_backup_retention" if not ok else None,
        )


@check("rds.auto_minor_upgrade", "rds", Severity.LOW, scope="regional")
def _upgrade(ctx):
    c, sec = cis("rds.auto_minor_upgrade")
    for db in _instances(ctx):
        did = db["DBInstanceIdentifier"]
        ok = db.get("AutoMinorVersionUpgrade", False)
        yield CheckResult(
            check_id="rds.auto_minor_upgrade",
            service="rds",
            region=ctx.region,
            resource_id=did,
            status=Status.PASS if ok else Status.FAIL,
            severity=Severity.LOW,
            cis_control=c,
            cis_section=sec,
            title="RDS auto minor version upgrade",
            evidence={"auto_minor_version_upgrade": ok},
            explanation="" if ok else f"RDS '{did}' auto minor upgrade disabled.",
            remediation_text="Enable auto minor version upgrade on the RDS instance.",
        )


@check("rds.deletion_protection", "rds", Severity.LOW, scope="regional")
def _del_prot(ctx):
    c, sec = cis("rds.deletion_protection")
    for db in _instances(ctx):
        did = db["DBInstanceIdentifier"]
        ok = db.get("DeletionProtection", False)
        yield CheckResult(
            check_id="rds.deletion_protection",
            service="rds",
            region=ctx.region,
            resource_id=did,
            status=Status.PASS if ok else Status.FAIL,
            severity=Severity.LOW,
            cis_control=c,
            cis_section=sec,
            title="RDS deletion protection",
            evidence={"deletion_protection": ok},
            explanation="" if ok else f"RDS '{did}' deletion protection disabled.",
            remediation_text="Enable deletion protection on the RDS instance.",
        )
