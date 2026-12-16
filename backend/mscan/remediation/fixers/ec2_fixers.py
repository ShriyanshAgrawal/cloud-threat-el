"""EC2 fixers — tier 2 (SG revoke) and tier 2 (EBS default encryption)."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from mscan.remediation.fixers._base import BaseFixer

_ADMIN_PORTS = {22, 3389}


class SGRevokeOpenAdminPorts(BaseFixer):
    """Revoke only the 0.0.0.0/0 rules for ports 22/3389; leave other rules."""

    def _ec2(self):
        return self._client("ec2", region=self.finding.region)

    def _open_admin_rules(self):
        sg = self._ec2().describe_security_groups(GroupIds=[self.resource_id])[
            "SecurityGroups"
        ][0]
        to_revoke = []
        for rule in sg.get("IpPermissions", []):
            fp, tp = rule.get("FromPort", 0), rule.get("ToPort", 0)
            if rule.get("IpProtocol") == "tcp":
                for port in _ADMIN_PORTS:
                    if fp <= port <= tp:
                        for r in rule.get("IpRanges", []):
                            if r.get("CidrIp") in ("0.0.0.0/0",):
                                to_revoke.append(
                                    {
                                        "IpProtocol": "tcp",
                                        "FromPort": fp,
                                        "ToPort": tp,
                                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                    }
                                )
                        for r in rule.get("Ipv6Ranges", []):
                            if r.get("CidrIpv6") == "::/0":
                                to_revoke.append(
                                    {
                                        "IpProtocol": "tcp",
                                        "FromPort": fp,
                                        "ToPort": tp,
                                        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                                    }
                                )
        return to_revoke

    def plan_diff(self):
        rules = self._open_admin_rules()
        self._planned_rules = rules  # lets to_terraform name the real ports
        return (
            {"open_admin_rules": rules},
            {"open_admin_rules": []},
            [
                f"SSH/RDP 0.0.0.0/0 rules will be revoked from SG {self.resource_id}.",
                "Connected sessions from public IPs will be interrupted.",
                "Ensure a bastion host or VPN is in place before applying.",
            ],
        )

    def snapshot_current(self):
        sg = self._ec2().describe_security_groups(GroupIds=[self.resource_id])[
            "SecurityGroups"
        ][0]
        return {"IpPermissions": sg.get("IpPermissions", [])}

    def apply(self):
        rules = self._open_admin_rules()
        if rules:
            self._ec2().revoke_security_group_ingress(
                GroupId=self.resource_id, IpPermissions=rules
            )

    def verify(self):
        return len(self._open_admin_rules()) == 0

    def rollback(self, snapshot: dict[str, Any]):
        # One call per rule: AWS rejects a whole request as a duplicate if any one
        # rule already exists, which would leave the revoked rule missing.
        for rule in snapshot.get("IpPermissions", []):
            try:
                self._ec2().authorize_security_group_ingress(
                    GroupId=self.resource_id, IpPermissions=[rule]
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidPermission.Duplicate":
                    raise

    def _admin_ports(self) -> list[int]:
        """Admin ports covered by the open rules found at plan time (22 and 3389
        when the plan has not been computed in this process)."""
        rules = getattr(self, "_planned_rules", None)
        if rules is None:
            return sorted(_ADMIN_PORTS)
        covered = {
            port
            for rule in rules
            for port in _ADMIN_PORTS
            if rule["FromPort"] <= port <= rule["ToPort"]
        }
        return sorted(covered) or sorted(_ADMIN_PORTS)

    def to_terraform(self):
        names = {22: "ssh", 3389: "rdp"}
        blocks = [
            'variable "admin_cidr" {\n'
            '  description = "Trusted CIDR allowed to reach SSH/RDP, e.g. a VPN or '
            'bastion range"\n'
            "  type        = string\n"
            "}\n"
        ]
        for port in self._admin_ports():
            blocks.append(
                f'resource "aws_vpc_security_group_ingress_rule" '
                f'"{self.resource_id}-{names[port]}-restricted" {{\n'
                f'  security_group_id = "{self.resource_id}"\n'
                f'  description       = "{names[port].upper()} from trusted CIDR"\n'
                f'  ip_protocol       = "tcp"\n'
                f"  from_port         = {port}\n"
                f"  to_port           = {port}\n"
                f"  cidr_ipv4         = var.admin_cidr\n"
                f"}}\n"
            )
        blocks.append(
            "# mscan only REVOKES the open rule. Also delete it from your Terraform,\n"
            "# or the next apply will re-open the port:\n"
            "#   - an aws_vpc_security_group_ingress_rule with "
            'cidr_ipv4 = "0.0.0.0/0" (or cidr_ipv6 = "::/0"), or\n'
            '#   - an ingress block with cidr_blocks = ["0.0.0.0/0"] inside\n'
            f'#     the aws_security_group for "{self.resource_id}".\n'
            "# Ports covered: " + ", ".join(str(p) for p in self._admin_ports()) + "."
        )
        return "\n".join(blocks)


class EBSEnableDefaultEncryption(BaseFixer):
    """Tier 2: affects new volumes only; existing volumes are unchanged."""

    def _ec2(self):
        return self._client("ec2", region=self.finding.region)

    def plan_diff(self):
        return (
            {"EbsEncryptionByDefault": False},
            {"EbsEncryptionByDefault": True},
            [
                "All new EBS volumes in this region will be encrypted by default.",
                "Existing unencrypted volumes are NOT changed.",
            ],
        )

    def snapshot_current(self):
        resp = self._ec2().get_ebs_encryption_by_default()
        return {"EbsEncryptionByDefault": resp.get("EbsEncryptionByDefault", False)}

    def apply(self):
        self._ec2().enable_ebs_encryption_by_default()

    def verify(self):
        return (
            self._ec2()
            .get_ebs_encryption_by_default()
            .get("EbsEncryptionByDefault", False)
        )

    def rollback(self, snapshot: dict[str, Any]):
        if not snapshot.get("EbsEncryptionByDefault", True):
            self._ec2().disable_ebs_encryption_by_default()

    def to_terraform(self):
        region = self.finding.region
        return f'''resource "aws_ebs_encryption_by_default" "{region}" {{
  enabled = true
}}'''
