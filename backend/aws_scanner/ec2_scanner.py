"""
EC2 Security Scanner
--------------------
Checks EC2 security groups for overly permissive inbound rules
and verifies that CloudTrail is enabled.
"""
import os
import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()
AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")

SENSITIVE_PORTS = {
    22:   "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    445:  "SMB",
    23:   "Telnet",
}


def scan_ec2():
    ec2         = boto3.client("ec2", region_name=AWS_REGION)
    cloudtrail  = boto3.client("cloudtrail", region_name=AWS_REGION)
    findings    = []

    # --- Security Groups ---
    try:
        paginator = ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for group in page.get("SecurityGroups", []):
                group_id   = group["GroupId"]
                group_name = group.get("GroupName", group_id)

                for rule in group.get("IpPermissions", []):
                    from_port = rule.get("FromPort", 0)
                    to_port   = rule.get("ToPort", 65535)
                    protocol  = rule.get("IpProtocol", "tcp")

                    # IPv4 wildcard
                    for ip_range in rule.get("IpRanges", []):
                        cidr = ip_range.get("CidrIp", "")
                        if cidr in ("0.0.0.0/0", "::/0") or ip_range.get("CidrIpv6") in ("::/0",):
                            # All-port or all-traffic
                            if protocol == "-1" or (from_port == 0 and to_port == 65535):
                                findings.append({
                                    "resource":    group_id,
                                    "type":        "EC2 Security Group",
                                    "issue":       "All inbound traffic allowed from the internet",
                                    "severity":    "CRITICAL",
                                    "explanation": (
                                        f"Security group '{group_name}' ({group_id}) "
                                        f"allows ALL inbound traffic from {cidr}. "
                                        f"This exposes every port to the public internet."
                                    ),
                                    "remediation": (
                                        "Remove the 0.0.0.0/0 rule and restrict inbound "
                                        "access to specific ports and trusted IP ranges."
                                    ),
                                    "scan_status": "checked",
                                })
                            else:
                                # Check sensitive port ranges
                                severity = "HIGH"
                                port_names = []
                                for port, name in SENSITIVE_PORTS.items():
                                    if from_port <= port <= to_port:
                                        port_names.append(f"{name}:{port}")
                                        severity = "HIGH"

                                issue = (
                                    f"Port range {from_port}–{to_port} open to internet"
                                )
                                explanation = (
                                    f"Security group '{group_name}' ({group_id}) "
                                    f"allows inbound {protocol.upper()} {from_port}–{to_port} "
                                    f"from {cidr}."
                                )
                                if port_names:
                                    explanation += (
                                        f" This includes sensitive services: "
                                        f"{', '.join(port_names)}."
                                    )

                                findings.append({
                                    "resource":    group_id,
                                    "type":        "EC2 Security Group",
                                    "issue":       issue,
                                    "severity":    severity,
                                    "explanation": explanation,
                                    "remediation": (
                                        "Restrict this rule to specific source IP ranges "
                                        "or use a bastion host / VPN for administrative access."
                                    ),
                                    "scan_status": "checked",
                                })

                    # IPv6 wildcard
                    for ip_range in rule.get("Ipv6Ranges", []):
                        cidr6 = ip_range.get("CidrIpv6", "")
                        if cidr6 == "::/0":
                            findings.append({
                                "resource":    group_id,
                                "type":        "EC2 Security Group",
                                "issue":       f"IPv6 inbound port {from_port}–{to_port} open to internet",
                                "severity":    "HIGH",
                                "explanation": (
                                    f"Security group '{group_name}' allows inbound "
                                    f"traffic from ::/0 (all IPv6 addresses)."
                                ),
                                "remediation": (
                                    "Restrict IPv6 inbound rules to specific CIDRs."
                                ),
                                "scan_status": "checked",
                            })

    except ClientError as err:
        findings.append({
            "resource":    "EC2",
            "type":        "EC2 Security Group",
            "issue":       "Unable to describe security groups",
            "severity":    "INFO",
            "explanation": str(err),
            "remediation": "Ensure ec2:DescribeSecurityGroups permission is granted.",
            "scan_status": "permission_error",
        })

    # --- CloudTrail status ---
    try:
        trails = cloudtrail.describe_trails(includeShadowTrails=False).get("trailList", [])
        if not trails:
            findings.append({
                "resource":    "CloudTrail",
                "type":        "CloudTrail",
                "issue":       "No CloudTrail trails configured in this region",
                "severity":    "CRITICAL",
                "explanation": (
                    "Without CloudTrail, management API events are not logged. "
                    "Security investigations and compliance audits cannot be "
                    "performed without an audit trail."
                ),
                "remediation": (
                    "Create a CloudTrail trail that covers all AWS regions "
                    "and stores logs in a dedicated S3 bucket."
                ),
                "scan_status": "checked",
            })
        else:
            for trail in trails:
                trail_name = trail.get("Name", "unnamed")
                try:
                    status = cloudtrail.get_trail_status(Name=trail["TrailARN"])
                    if not status.get("IsLogging", False):
                        findings.append({
                            "resource":    trail_name,
                            "type":        "CloudTrail",
                            "issue":       "CloudTrail trail is not currently logging",
                            "severity":    "CRITICAL",
                            "explanation": (
                                f"Trail '{trail_name}' exists but logging is "
                                f"disabled. API activity is not being recorded."
                            ),
                            "remediation": (
                                "Re-enable logging: "
                                "aws cloudtrail start-logging --name " + trail_name
                            ),
                            "scan_status": "checked",
                        })
                except ClientError:
                    pass
    except ClientError as err:
        findings.append({
            "resource":    "CloudTrail",
            "type":        "CloudTrail",
            "issue":       "Unable to verify CloudTrail status",
            "severity":    "INFO",
            "explanation": str(err),
            "remediation": "Ensure cloudtrail:DescribeTrails permission is granted.",
            "scan_status": "permission_error",
        })

    return findings


if __name__ == "__main__":
    for f in scan_ec2():
        print(f)
