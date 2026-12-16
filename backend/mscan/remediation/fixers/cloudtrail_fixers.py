"""CloudTrail fixers — tier 1."""

from __future__ import annotations

from typing import Any

from mscan.remediation.fixers._base import BaseFixer


class CloudTrailStartLogging(BaseFixer):
    def _ct(self):
        return self._client("cloudtrail")

    def plan_diff(self):
        return (
            {"IsLogging": False},
            {"IsLogging": True},
            ["CloudTrail logging will be re-enabled."],
        )

    def snapshot_current(self):
        try:
            s = self._ct().get_trail_status(Name=self.resource_id)
            return {"IsLogging": s.get("IsLogging", False)}
        except Exception:
            return {"IsLogging": False}

    def apply(self):
        self._ct().start_logging(Name=self.resource_id)

    def verify(self):
        try:
            return (
                self._ct()
                .get_trail_status(Name=self.resource_id)
                .get("IsLogging", False)
            )
        except Exception:
            return False

    def rollback(self, snapshot: dict[str, Any]):
        if not snapshot.get("IsLogging", True):
            self._ct().stop_logging(Name=self.resource_id)

    def to_terraform(self):
        return f"""# Ensure your aws_cloudtrail resource has enable_logging = true
# Trail: {self.resource_id}"""


class CloudTrailEnableLogValidation(BaseFixer):
    def _ct(self):
        return self._client("cloudtrail")

    def plan_diff(self):
        return (
            {"LogFileValidationEnabled": False},
            {"LogFileValidationEnabled": True},
            ["Log file validation will detect tampered log files."],
        )

    def snapshot_current(self):
        try:
            t = self._ct().get_trail(Name=self.resource_id)["Trail"]
            return {
                "LogFileValidationEnabled": t.get("LogFileValidationEnabled", False)
            }
        except Exception:
            return {}

    def apply(self):
        self._ct().update_trail(Name=self.resource_id, EnableLogFileValidation=True)

    def verify(self):
        try:
            t = self._ct().get_trail(Name=self.resource_id)["Trail"]
            return t.get("LogFileValidationEnabled", False)
        except Exception:
            return False

    def rollback(self, snapshot: dict[str, Any]):
        was_enabled = snapshot.get("LogFileValidationEnabled", True)
        self._ct().update_trail(
            Name=self.resource_id, EnableLogFileValidation=was_enabled
        )

    def to_terraform(self):
        return f'''# In your aws_cloudtrail resource for "{self.resource_id}":
# enable_log_file_validation = true'''
