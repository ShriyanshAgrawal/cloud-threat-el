"""
IAM Security Scanner
--------------------
Checks IAM users for access key age, MFA status, administrator
policies, and other common misconfigurations.
"""
import boto3
from botocore.exceptions import ClientError
from datetime import datetime, timezone


MAX_KEY_AGE_DAYS = 90  # Flag keys older than this


def _days_since(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


def scan_iam():
    iam = boto3.client("iam")
    findings = []

    # --- Password policy ---
    try:
        policy = iam.get_account_password_policy().get("PasswordPolicy", {})
        if not policy.get("RequireUppercaseCharacters"):
            findings.append({
                "resource":    "IAM Account Password Policy",
                "type":        "IAM Password Policy",
                "issue":       "Password policy does not require uppercase characters",
                "severity":    "MEDIUM",
                "explanation": "Weak password policies make brute-force attacks easier.",
                "remediation": "Update the account password policy to require uppercase characters.",
                "scan_status": "checked",
            })
        if not policy.get("RequireNumbers"):
            findings.append({
                "resource":    "IAM Account Password Policy",
                "type":        "IAM Password Policy",
                "issue":       "Password policy does not require numbers",
                "severity":    "MEDIUM",
                "explanation": "Passwords without numbers are weaker against dictionary attacks.",
                "remediation": "Enable RequireNumbers in the IAM account password policy.",
                "scan_status": "checked",
            })
        if int(policy.get("MinimumPasswordLength", 0)) < 12:
            findings.append({
                "resource":    "IAM Account Password Policy",
                "type":        "IAM Password Policy",
                "issue":       "Minimum password length is below 12 characters",
                "severity":    "MEDIUM",
                "explanation": "Short passwords are significantly weaker.",
                "remediation": "Set minimum password length to at least 12 characters.",
                "scan_status": "checked",
            })
    except ClientError as err:
        code = err.response["Error"]["Code"]
        if code == "NoSuchEntity":
            findings.append({
                "resource":    "IAM Account Password Policy",
                "type":        "IAM Password Policy",
                "issue":       "No account password policy is configured",
                "severity":    "HIGH",
                "explanation": "Without a password policy, IAM users may set weak passwords.",
                "remediation": "Configure an account-level IAM password policy.",
                "scan_status": "checked",
            })

    # --- Per-user checks ---
    try:
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page.get("Users", []):
                username  = user["UserName"]
                user_arn  = user["Arn"]

                # MFA check
                try:
                    mfa_devices = iam.list_mfa_devices(
                        UserName=username
                    ).get("MFADevices", [])
                    if not mfa_devices:
                        findings.append({
                            "resource":    username,
                            "type":        "IAM User",
                            "issue":       "MFA is not enabled",
                            "severity":    "HIGH",
                            "explanation": (
                                f"IAM user '{username}' has no MFA device "
                                f"configured. If the password is compromised, "
                                f"the account has no second factor."
                            ),
                            "remediation": (
                                "Enable MFA for all IAM users with console access."
                            ),
                            "scan_status": "checked",
                        })
                except ClientError:
                    pass

                # Access key checks
                try:
                    keys = iam.list_access_keys(
                        UserName=username
                    ).get("AccessKeyMetadata", [])

                    for key in keys:
                        if key["Status"] == "Active":
                            created = key.get("CreateDate")
                            age_days = _days_since(created)
                            if age_days is not None and age_days > MAX_KEY_AGE_DAYS:
                                findings.append({
                                    "resource":    username,
                                    "type":        "IAM Access Key",
                                    "issue":       f"Active access key is {age_days} days old",
                                    "severity":    "MEDIUM",
                                    "explanation": (
                                        f"Access key '{key['AccessKeyId']}' for "
                                        f"'{username}' has not been rotated in "
                                        f"{age_days} days (threshold: {MAX_KEY_AGE_DAYS} days). "
                                        f"Old keys increase the risk window if compromised."
                                    ),
                                    "remediation": (
                                        "Rotate or disable access keys older than "
                                        f"{MAX_KEY_AGE_DAYS} days."
                                    ),
                                    "scan_status": "checked",
                                })
                except ClientError:
                    pass

                # Administrator policy check
                try:
                    attached = iam.list_attached_user_policies(
                        UserName=username
                    ).get("AttachedPolicies", [])
                    for policy in attached:
                        if "AdministratorAccess" in policy.get("PolicyArn", ""):
                            findings.append({
                                "resource":    username,
                                "type":        "IAM User Policy",
                                "issue":       "AdministratorAccess policy is attached",
                                "severity":    "HIGH",
                                "explanation": (
                                    f"User '{username}' has AdministratorAccess, "
                                    f"granting full AWS access. This violates the "
                                    f"principle of least privilege."
                                ),
                                "remediation": (
                                    "Replace AdministratorAccess with scoped policies "
                                    "that grant only the permissions the user needs."
                                ),
                                "scan_status": "checked",
                            })
                except ClientError:
                    pass

    except ClientError as err:
        findings.append({
            "resource":    "IAM",
            "type":        "IAM",
            "issue":       "Unable to list IAM users",
            "severity":    "INFO",
            "explanation": str(err),
            "remediation": "Ensure iam:ListUsers permission is granted.",
            "scan_status": "permission_error",
        })

    return findings


if __name__ == "__main__":
    for f in scan_iam():
        print(f)
