"""
AWS Behavioral Detection Engine
--------------------------------
Applies detection rules to CloudTrail events.

Findings indicate activity that warrants investigation.
A finding does NOT independently confirm malicious activity.

Each finding includes:
  - triggered_rule   : the rule name that matched
  - detection_reason : why the event was flagged
  - severity         : CRITICAL / HIGH / MEDIUM / LOW
  - category         : detection category
  - risk_explanation : how risk was assessed
"""
from backend.utils.risk_scoring import calculate_risk_score, explain_risk_score
from backend.honeytoken.honeytoken import is_honeytoken
from backend.database.db import save_honeytoken_ioc

DETECTION_RULES = {
    # --- IAM Credential Modifications ---
    "CreateAccessKey": {
        "severity": "HIGH",
        "category": "IAM Credential Modification",
        "reason": (
            "A new IAM access key was created. "
            "Verify the creation was authorized and the key is tracked."
        ),
    },
    "DeleteAccessKey": {
        "severity": "MEDIUM",
        "category": "IAM Credential Modification",
        "reason": (
            "An IAM access key was deleted. "
            "Confirm whether this was an authorized key rotation or revocation."
        ),
    },
    "UpdateAccessKey": {
        "severity": "MEDIUM",
        "category": "IAM Credential Modification",
        "reason": "An IAM access key status was changed (activated or deactivated).",
    },
    "CreateLoginProfile": {
        "severity": "HIGH",
        "category": "IAM Credential Modification",
        "reason": (
            "A new IAM console login profile was created for a user. "
            "This grants console password access where none existed before."
        ),
    },
    "UpdateLoginProfile": {
        "severity": "MEDIUM",
        "category": "IAM Credential Modification",
        "reason": "An IAM user's console password was changed.",
    },

    # --- Privilege Modifications ---
    "AttachUserPolicy": {
        "severity": "HIGH",
        "category": "Privilege Escalation Indicator",
        "reason": (
            "A managed IAM policy was attached to a user, expanding their permissions. "
            "Review the policy to confirm it aligns with least-privilege requirements."
        ),
    },
    "PutUserPolicy": {
        "severity": "HIGH",
        "category": "Privilege Escalation Indicator",
        "reason": (
            "An inline IAM user policy was created or modified. "
            "Inspect the policy document for excessive permissions."
        ),
    },
    "AttachRolePolicy": {
        "severity": "HIGH",
        "category": "Privilege Escalation Indicator",
        "reason": (
            "A managed policy was attached to an IAM role. "
            "Review whether the role's new permissions are justified."
        ),
    },
    "PutRolePolicy": {
        "severity": "HIGH",
        "category": "Privilege Escalation Indicator",
        "reason": "An inline IAM role policy was created or modified.",
    },
    "CreatePolicyVersion": {
        "severity": "HIGH",
        "category": "Privilege Escalation Indicator",
        "reason": (
            "A new version of an IAM policy was created. "
            "If set as default, it immediately changes permissions for all attached principals."
        ),
    },
    "SetDefaultPolicyVersion": {
        "severity": "HIGH",
        "category": "Privilege Escalation Indicator",
        "reason": (
            "The default version of an IAM policy was changed, "
            "immediately affecting all users and roles that use this policy."
        ),
    },
    "AddUserToGroup": {
        "severity": "MEDIUM",
        "category": "IAM Group Modification",
        "reason": (
            "A user was added to an IAM group, inheriting the group's permissions. "
            "Verify the group's policies match what the user requires."
        ),
    },

    # --- Network Security Modifications ---
    "AuthorizeSecurityGroupIngress": {
        "severity": "HIGH",
        "category": "Network Security Modification",
        "reason": (
            "A new inbound security group rule was added. "
            "Inspect the allowed port range and source CIDR for unintended exposure."
        ),
    },
    "CreateSecurityGroup": {
        "severity": "LOW",
        "category": "Network Security Modification",
        "reason": (
            "A new security group was created. "
            "Monitor subsequent rule additions to this group."
        ),
    },
    "RevokeSecurityGroupIngress": {
        "severity": "LOW",
        "category": "Network Security Modification",
        "reason": "An inbound security group rule was removed.",
    },

    # --- Logging and Monitoring Tampering ---
    "StopLogging": {
        "severity": "CRITICAL",
        "category": "Defense Evasion",
        "reason": (
            "CloudTrail logging was stopped. "
            "All subsequent API activity will not be recorded until logging resumes."
        ),
    },
    "DeleteTrail": {
        "severity": "CRITICAL",
        "category": "Defense Evasion",
        "reason": (
            "A CloudTrail trail was deleted. "
            "This destroys the audit trail configuration and may indicate "
            "an attempt to remove evidence."
        ),
    },
    "UpdateTrail": {
        "severity": "HIGH",
        "category": "Defense Evasion",
        "reason": (
            "CloudTrail trail configuration was modified. "
            "Inspect the change to verify logging scope was not reduced."
        ),
    },
    "PutEventSelectors": {
        "severity": "HIGH",
        "category": "Defense Evasion",
        "reason": (
            "CloudTrail event selectors were modified. "
            "This may exclude specific API calls from being logged."
        ),
    },

    # --- S3 Security Modifications ---
    "PutBucketPolicy": {
        "severity": "HIGH",
        "category": "S3 Security Modification",
        "reason": (
            "An S3 bucket policy was modified. "
            "Review the new policy for unintended public or cross-account access."
        ),
    },
    "DeleteBucketPolicy": {
        "severity": "HIGH",
        "category": "S3 Security Modification",
        "reason": (
            "An S3 bucket policy was deleted. "
            "Without a policy, bucket access is governed only by ACLs and account defaults."
        ),
    },
    "PutBucketAcl": {
        "severity": "HIGH",
        "category": "S3 Security Modification",
        "reason": (
            "An S3 bucket ACL was modified. "
            "Inspect the new ACL for unintended public grants."
        ),
    },

    # --- MFA Tampering ---
    "DeactivateMFADevice": {
        "severity": "HIGH",
        "category": "Defense Evasion",
        "reason": (
            "An MFA device was deactivated for an IAM user. "
            "This weakens authentication controls."
        ),
    },
}


def detect_aws_threats(events: list) -> list:
    """
    Apply detection rules to a list of CloudTrail events.

    Returns a list of finding dicts.  Each finding includes the original
    event fields plus detection-specific metadata.
    """
    findings = []

    for event in events:
        event_name = event.get("event", "Unknown")
        error_code = event.get("error_code")

        # -----------------------------------------------------------------
        # Honeytoken detection — checked FIRST, before any error_code skip.
        # Even a failed/AccessDenied call that touches a honeytoken value
        # is a confirmed trigger because it proves the credential was tried.
        # -----------------------------------------------------------------
        matched_token = is_honeytoken(event)
        if matched_token:
            source_ip = event.get("source_ip")

            # Automatically promote the source IP to the IOC table.
            if source_ip:
                save_honeytoken_ioc(source_ip)

            token_desc = (
                f"{matched_token['token_type'].replace('_', ' ').title()} "
                f"'{matched_token['token_value']}'"
            )
            label = matched_token.get("label")
            label_part = f" (label: {label})" if label else ""

            findings.append({
                **event,
                "requires_review":  True,
                "severity":         "CRITICAL",
                "category":         "Honeytoken Triggered",
                "triggered_rule":   "HONEYTOKEN",
                "detection_reason": (
                    f"A registered honeytoken was accessed: {token_desc}{label_part}. "
                    f"Honeytokens should never appear in legitimate activity. "
                    f"This indicates credential theft, insider misuse, or active intrusion."
                ),
                "risk_score":       100.0,
                "risk_factors":     [
                    f"Honeytoken {token_desc} was referenced in a CloudTrail event.",
                    "Honeytoken access is always CRITICAL — no false positives expected.",
                    f"Source IP {source_ip or 'unknown'} has been added to the IOC table.",
                ],
                "honeytoken_type":  matched_token["token_type"],
                "honeytoken_value": matched_token["token_value"],
                "honeytoken_label": matched_token.get("label", ""),
            })
            # Continue to allow the standard rules to also fire if applicable,
            # so we don't suppress a separate privilege-escalation finding.

        # -----------------------------------------------------------------
        # Failed console authentication
        # -----------------------------------------------------------------
        if event_name == "ConsoleLogin" and event.get("failed_auth"):
            risk_info = explain_risk_score(
                severity="MEDIUM",
                event_name=event_name,
            )
            findings.append({
                **event,
                "requires_review":    True,
                "severity":           "MEDIUM",
                "category":           "Authentication Failure",
                "triggered_rule":     "FAILED_CONSOLE_LOGIN",
                "detection_reason": (
                    "A console login attempt failed. "
                    "Repeated failures may indicate a brute-force or "
                    "credential-stuffing attack."
                ),
                "risk_score":         risk_info["risk_score"],
                "risk_factors":       risk_info["factors"],
            })
            continue

        # -----------------------------------------------------------------
        # Rule-based detection
        # -----------------------------------------------------------------
        rule = DETECTION_RULES.get(event_name)
        if not rule:
            continue

        # Completed console login with no prior failure = normal
        if event_name == "ConsoleLogin" and not error_code:
            continue

        # Failed API calls did not complete the requested change.
        # We do not raise a finding — the action was not taken.
        if error_code:
            continue

        severity = rule["severity"]
        risk_info = explain_risk_score(
            severity=severity,
            event_name=event_name,
        )

        findings.append({
            **event,
            "requires_review":  True,
            "severity":         severity,
            "category":         rule["category"],
            "triggered_rule":   event_name,
            "detection_reason": rule["reason"],
            "risk_score":       risk_info["risk_score"],
            "risk_factors":     risk_info["factors"],
        })

    return findings
