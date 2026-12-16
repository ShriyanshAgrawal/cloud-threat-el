"""VPC security checks — flow logs, default SG, IMDSv2."""

from __future__ import annotations

from collections.abc import Iterator

from mscan.checks._base import cis
from mscan.core.models import CheckResult, Severity, Status
from mscan.core.registry import CheckContext, check


def _ec2(ctx):
    return ctx.cached("ec2", lambda: ctx.session.client("ec2", region_name=ctx.region))


@check("vpc.flow_logs_enabled", "vpc", Severity.MEDIUM, scope="regional")
def _flow_logs(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("vpc.flow_logs_enabled")
    ec2 = _ec2(ctx)
    vpcs = [
        v
        for page in ec2.get_paginator("describe_vpcs").paginate()
        for v in page["Vpcs"]
    ]
    logs_resp = ec2.describe_flow_logs()
    logged_vpcs = {fl["ResourceId"] for fl in logs_resp.get("FlowLogs", [])}
    for vpc in vpcs:
        vid = vpc["VpcId"]
        has_logs = vid in logged_vpcs
        yield CheckResult(
            check_id="vpc.flow_logs_enabled",
            service="vpc",
            region=ctx.region,
            resource_id=vid,
            status=Status.PASS if has_logs else Status.FAIL,
            severity=Severity.MEDIUM,
            cis_control=c,
            cis_section=sec,
            title="VPC flow logs",
            evidence={"vpc_id": vid, "is_default": vpc.get("IsDefault", False)},
            explanation="" if has_logs else f"VPC {vid} has no flow logs.",
            remediation_text="Enable VPC flow logs for all VPCs.",
        )


@check("ec2.default_sg_restricts", "ec2", Severity.MEDIUM, scope="regional")
def _default_sg(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("ec2.default_sg_restricts")
    ec2 = _ec2(ctx)
    for page in ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "group-name", "Values": ["default"]}]
    ):
        for sg in page["SecurityGroups"]:
            gid = sg["GroupId"]
            # Default egress is 0.0.0.0/0 which is non-compliant per CIS
            non_compliant = bool(sg.get("IpPermissions")) or any(
                r.get("IpRanges", [{}])[0].get("CidrIp") == "0.0.0.0/0"
                for r in sg.get("IpPermissionsEgress", [])
                if r.get("IpRanges")
            )
            yield CheckResult(
                check_id="ec2.default_sg_restricts",
                service="ec2",
                region=ctx.region,
                resource_id=gid,
                status=Status.FAIL if non_compliant else Status.PASS,
                severity=Severity.MEDIUM,
                cis_control=c,
                cis_section=sec,
                title="Default security group restricts all traffic",
                evidence={
                    "group_id": gid,
                    "inbound_rules": len(sg.get("IpPermissions", [])),
                },
                explanation=f"Default SG {gid} has open rules."
                if non_compliant
                else "",
                remediation_text=(
                    "Remove all inbound and egress rules from the default SG."
                ),
            )


@check("ec2.imdsv2_required", "ec2", Severity.MEDIUM, scope="regional")
def _imdsv2(ctx: CheckContext) -> Iterator[CheckResult]:
    c, sec = cis("ec2.imdsv2_required")
    ec2 = _ec2(ctx)
    for page in ec2.get_paginator("describe_instances").paginate():
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                iid = inst["InstanceId"]
                meta = inst.get("MetadataOptions", {})
                v2_required = meta.get("HttpTokens") == "required"
                yield CheckResult(
                    check_id="ec2.imdsv2_required",
                    service="ec2",
                    region=ctx.region,
                    resource_id=iid,
                    status=Status.PASS if v2_required else Status.FAIL,
                    severity=Severity.MEDIUM,
                    cis_control=c,
                    cis_section=sec,
                    title="EC2 instance requires IMDSv2",
                    evidence={
                        "instance_id": iid,
                        "http_tokens": meta.get("HttpTokens"),
                    },
                    explanation="" if v2_required else f"Instance {iid} allows IMDSv1.",
                    remediation_text=(
                        "Set HttpTokens=required on the instance metadata options."
                    ),
                )
