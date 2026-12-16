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
        rules = snapshot.get("IpPermissions", [])
        if rules:
            try:
                self._ec2().authorize_security_group_ingress(
                    GroupId=self.resource_id, IpPermissions=rules
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidPermission.Duplicate":
                    raise

    def to_terraform(self):
        return f'''# Remove 0.0.0.0/0 ingress rules for port 22/3389 from your
# aws_security_group or aws_vpc_security_group_ingress_rule for "{self.resource_id}"'''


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
