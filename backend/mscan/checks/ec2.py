"""EC2 security checks — 5 checks, port-based severity, multi-region."""

from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from mscan.checks._base import cis
from mscan.core.models import CheckResult, Exposure, Severity, Status
from mscan.core.registry import CheckContext, check

_DB_PORTS = {
    3306: "MySQL",
    5432: "PostgreSQL",
    1521: "Oracle",
    27017: "MongoDB",
    6379: "Redis",
    1433: "MSSQL",
    5984: "CouchDB",
}
_ADMIN_PORTS = {22: "SSH", 3389: "RDP"}


def _ec2(ctx):
    return ctx.cached("ec2", lambda: ctx.session.client("ec2", region_name=ctx.region))


def _sgs(ctx):
    return ctx.cached(
        "sgs",
        lambda: [
            sg
            for page in _ec2(ctx).get_paginator("describe_security_groups").paginate()
            for sg in page["SecurityGroups"]
        ],
    )


def _open_to_world(rule) -> bool:
    return any(
        r.get("CidrIp") in ("0.0.0.0/0",) for r in rule.get("IpRanges", [])
    ) or any(r.get("CidrIpv6") in ("::/0",) for r in rule.get("Ipv6Ranges", []))


@check("ec2.sg_no_open_ssh", "ec2", Severity.CRITICAL, scope="regional")
def _no_ssh(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("ec2.sg_no_open_ssh")
    for sg in _sgs(ctx):
        gid = sg["GroupId"]
        flagged = any(
            _open_to_world(r)
            and r.get("IpProtocol") == "tcp"
            and r.get("FromPort", 0) <= 22 <= r.get("ToPort", 0)
            for r in sg.get("IpPermissions", [])
        )
        yield CheckResult(
            check_id="ec2.sg_no_open_ssh",
            service="ec2",
            region=ctx.region,
            resource_id=gid,
            status=Status.FAIL if flagged else Status.PASS,
            severity=Severity.CRITICAL,
            cis_control=c,
            cis_section=sec,
            title="Security group open SSH (22) to internet",
            evidence={"group_id": gid, "resource_name": sg.get("GroupName")},
            explanation=f"SG {gid} allows SSH from 0.0.0.0/0." if flagged else "",
            remediation_text="Restrict SSH to specific IP ranges or VPN.",
            auto_fixable=flagged,
            fixer_id="sg_revoke_open_admin_ports" if flagged else None,
            exposure=Exposure(
                internet_reachable=flagged, exposed_ports=[22] if flagged else []
            ),
        )


@check("ec2.sg_no_open_rdp", "ec2", Severity.CRITICAL, scope="regional")
def _no_rdp(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("ec2.sg_no_open_rdp")
    for sg in _sgs(ctx):
        gid = sg["GroupId"]
        flagged = any(
            _open_to_world(r)
            and r.get("IpProtocol") == "tcp"
            and r.get("FromPort", 0) <= 3389 <= r.get("ToPort", 0)
            for r in sg.get("IpPermissions", [])
        )
        yield CheckResult(
            check_id="ec2.sg_no_open_rdp",
            service="ec2",
            region=ctx.region,
            resource_id=gid,
            status=Status.FAIL if flagged else Status.PASS,
            severity=Severity.CRITICAL,
            cis_control=c,
            cis_section=sec,
            title="Security group open RDP (3389) to internet",
            evidence={"group_id": gid, "resource_name": sg.get("GroupName")},
            explanation=f"SG {gid} allows RDP from 0.0.0.0/0." if flagged else "",
            remediation_text="Restrict RDP to specific IP ranges or VPN.",
            auto_fixable=flagged,
            fixer_id="sg_revoke_open_admin_ports" if flagged else None,
            exposure=Exposure(
                internet_reachable=flagged, exposed_ports=[3389] if flagged else []
            ),
        )


@check("ec2.sg_no_all_traffic", "ec2", Severity.CRITICAL, scope="regional")
def _no_all(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("ec2.sg_no_all_traffic")
    for sg in _sgs(ctx):
        gid = sg["GroupId"]
        flagged = any(
            r.get("IpProtocol") == "-1" and _open_to_world(r)
            for r in sg.get("IpPermissions", [])
        )
        yield CheckResult(
            check_id="ec2.sg_no_all_traffic",
            service="ec2",
            region=ctx.region,
            resource_id=gid,
            status=Status.FAIL if flagged else Status.PASS,
            severity=Severity.CRITICAL,
            cis_control=c,
            cis_section=sec,
            title="Security group allows all inbound traffic",
            evidence={"group_id": gid, "resource_name": sg.get("GroupName")},
            explanation=f"SG {gid} allows all traffic from 0.0.0.0/0."
            if flagged
            else "",
            remediation_text="Remove the all-traffic ingress rule.",
            exposure=Exposure(internet_reachable=flagged),
        )


@check("ec2.sg_no_open_db_ports", "ec2", Severity.HIGH, scope="regional")
def _no_db(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("ec2.sg_no_open_db_ports")
    for sg in _sgs(ctx):
        gid = sg["GroupId"]
        exposed = []
        for r in sg.get("IpPermissions", []):
            if not _open_to_world(r):
                continue
            for port, name in _DB_PORTS.items():
                fp, tp = r.get("FromPort", 0), r.get("ToPort", 0)
                if fp <= port <= tp:
                    exposed.append(f"{name}:{port}")
        yield CheckResult(
            check_id="ec2.sg_no_open_db_ports",
            service="ec2",
            region=ctx.region,
            resource_id=gid,
            status=Status.FAIL if exposed else Status.PASS,
            severity=Severity.HIGH,
            cis_control=c,
            cis_section=sec,
            title="Security group exposes database ports to internet",
            evidence={
                "exposed_db_ports": exposed,
                "resource_name": sg.get("GroupName"),
            },
            explanation=f"DB ports exposed: {exposed}" if exposed else "",
            remediation_text="Restrict database ports to application subnets only.",
            exposure=Exposure(internet_reachable=bool(exposed)),
        )


@check(
    "ec2.ebs_default_encryption",
    "ec2",
    Severity.MEDIUM,
    scope="regional",
    fixer_id="ebs_enable_default_encryption",
)
def _ebs_enc(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("ec2.ebs_default_encryption")
    ec2 = _ec2(ctx)
    try:
        resp = ec2.get_ebs_encryption_by_default()
        enabled = resp["EbsEncryptionByDefault"]
        yield CheckResult(
            check_id="ec2.ebs_default_encryption",
            service="ec2",
            region=ctx.region,
            resource_id=f"ebs-default/{ctx.region}",
            status=Status.PASS if enabled else Status.FAIL,
            severity=Severity.MEDIUM,
            cis_control=c,
            cis_section=sec,
            title="EBS default encryption",
            evidence={"enabled": enabled},
            explanation="" if enabled else "EBS volumes are not encrypted by default.",
            remediation_text="Enable EBS default encryption for this region.",
            auto_fixable=not enabled,
            fixer_id="ebs_enable_default_encryption" if not enabled else None,
        )
    except ClientError as exc:
        yield CheckResult(
            check_id="ec2.ebs_default_encryption",
            service="ec2",
            region=ctx.region,
            resource_id=f"ebs-default/{ctx.region}",
            status=Status.ERROR,
            severity=Severity.MEDIUM,
            cis_control=c,
            cis_section=sec,
            title="EBS encryption check failed",
            evidence={"error": str(exc)},
            error_code=exc.response["Error"]["Code"],
        )
