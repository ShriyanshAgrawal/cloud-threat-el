"""RDS fixers — tier 1 (backup retention) and tier 2 (disable public access)."""

from __future__ import annotations

from typing import Any

from mscan.remediation.fixers._base import BaseFixer


class RDSEnableBackupRetention(BaseFixer):
    MIN_DAYS = 7

    def _rds(self):
        return self._client("rds", region=self.finding.region)

    def plan_diff(self):
        try:
            db = self._rds().describe_db_instances(
                DBInstanceIdentifier=self.resource_id
            )["DBInstances"][0]
            before = {"BackupRetentionPeriod": db.get("BackupRetentionPeriod", 0)}
        except Exception:
            before = {}
        return (
            before,
            {"BackupRetentionPeriod": self.MIN_DAYS},
            [f"RDS automated backup retention will be set to {self.MIN_DAYS} days."],
        )

    def snapshot_current(self):
        db = self._rds().describe_db_instances(DBInstanceIdentifier=self.resource_id)[
            "DBInstances"
        ][0]
        return {"BackupRetentionPeriod": db.get("BackupRetentionPeriod", 0)}

    def apply(self):
        self._rds().modify_db_instance(
            DBInstanceIdentifier=self.resource_id,
            BackupRetentionPeriod=self.MIN_DAYS,
            ApplyImmediately=True,
        )

    def verify(self):
        db = self._rds().describe_db_instances(DBInstanceIdentifier=self.resource_id)[
            "DBInstances"
        ][0]
        return db.get("BackupRetentionPeriod", 0) >= self.MIN_DAYS

    def rollback(self, snapshot: dict[str, Any]):
        days = snapshot.get("BackupRetentionPeriod", 0)
        self._rds().modify_db_instance(
            DBInstanceIdentifier=self.resource_id,
            BackupRetentionPeriod=days,
            ApplyImmediately=True,
        )

    def to_terraform(self):
        return f'''# In your aws_db_instance resource for "{self.resource_id}":
# backup_retention_period = {self.MIN_DAYS}'''


class RDSDisablePublicAccess(BaseFixer):
    """Tier 2 — may disconnect external clients."""

    def _rds(self):
        return self._client("rds", region=self.finding.region)

    def plan_diff(self):
        return (
            {"PubliclyAccessible": True},
            {"PubliclyAccessible": False},
            [
                "RDS instance will no longer be reachable from the public internet.",
                "Applications connecting from outside the VPC will lose access.",
            ],
        )

    def snapshot_current(self):
        db = self._rds().describe_db_instances(DBInstanceIdentifier=self.resource_id)[
            "DBInstances"
        ][0]
        return {"PubliclyAccessible": db.get("PubliclyAccessible", True)}

    def apply(self):
        self._rds().modify_db_instance(
            DBInstanceIdentifier=self.resource_id,
            PubliclyAccessible=False,
            ApplyImmediately=True,
        )

    def verify(self):
        db = self._rds().describe_db_instances(DBInstanceIdentifier=self.resource_id)[
            "DBInstances"
        ][0]
        return not db.get("PubliclyAccessible", True)

    def rollback(self, snapshot: dict[str, Any]):
        was_public = snapshot.get("PubliclyAccessible", False)
        self._rds().modify_db_instance(
            DBInstanceIdentifier=self.resource_id,
            PubliclyAccessible=was_public,
            ApplyImmediately=True,
        )

    def to_terraform(self):
        return f'''# In your aws_db_instance resource for "{self.resource_id}":
# publicly_accessible = false'''
