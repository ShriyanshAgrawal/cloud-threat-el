"""IAM fixers: tier 1 password policy only (key and admin removal are tier 3)."""

from __future__ import annotations

from typing import Any

from mscan.remediation.fixers._base import BaseFixer

_CIS_POLICY = dict(
    MinimumPasswordLength=14,
    RequireUppercaseCharacters=True,
    RequireLowercaseCharacters=True,
    RequireNumbers=True,
    RequireSymbols=True,
    MaxPasswordAge=90,
    PasswordReusePrevention=24,
    AllowUsersToChangePassword=True,
)


class IAMPasswordPolicyUpdate(BaseFixer):
    def _iam(self):
        return self._client("iam")

    def plan_diff(self):
        try:
            before = self._iam().get_account_password_policy()["PasswordPolicy"]
        except Exception:
            before = {}
        return (
            before,
            _CIS_POLICY,
            ["Account password policy will be updated to CIS requirements."],
        )

    def snapshot_current(self):
        try:
            return self._iam().get_account_password_policy()["PasswordPolicy"]
        except Exception:
            return {}

    def apply(self):
        self._iam().update_account_password_policy(**_CIS_POLICY)

    def verify(self):
        try:
            pol = self._iam().get_account_password_policy()["PasswordPolicy"]
            return int(pol.get("MinimumPasswordLength", 0)) >= 14
        except Exception:
            return False

    def rollback(self, snapshot: dict[str, Any]):
        if snapshot:
            allowed = {
                "MinimumPasswordLength",
                "RequireUppercaseCharacters",
                "RequireLowercaseCharacters",
                "RequireNumbers",
                "RequireSymbols",
                "AllowUsersToChangePassword",
                "MaxPasswordAge",
                "PasswordReusePrevention",
                "HardExpiry",
            }
            self._iam().update_account_password_policy(
                **{k: v for k, v in snapshot.items() if k in allowed}
            )
        else:
            self._iam().delete_account_password_policy()

    def to_terraform(self):
        return """resource "aws_iam_account_password_policy" "cis" {
  minimum_password_length        = 14
  require_uppercase_characters   = true
  require_lowercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  max_password_age               = 90
  password_reuse_prevention      = 24
  allow_users_to_change_password = true
}"""
