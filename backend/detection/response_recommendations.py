"""
Incident Response Recommendations
-----------------------------------
Returns a structured list of investigation steps and response actions
for each detected AWS CloudTrail event type.

IMPORTANT: No destructive or automated remediation is included.
All remediation steps require explicit human review and approval.
"""

RESPONSE_RECOMMENDATIONS = {
    # -------------------------------------------------------------------
    # IAM Credential Modifications
    # -------------------------------------------------------------------
    "CreateAccessKey": {
        "steps": [
            "Identify which IAM user owns the new key and who performed the creation.",
            "Verify the creation was authorized (check with the resource owner).",
            "Review all API calls made using the new key since creation.",
            "If unauthorized, disable the access key immediately — do not delete it yet "
            "(preserve evidence). Then notify the account owner.",
            "Rotate all credentials for the affected user if compromise is suspected.",
        ],
        "automated_safe": True,
        "aws_command": "aws iam update-access-key --access-key-id <KEY_ID> --status Inactive --user-name <USERNAME>",
    },
    "CreateLoginProfile": {
        "steps": [
            "Determine who created the console profile and whether the target user requested it.",
            "Review recent console activity for the user since the profile was created.",
            "If unauthorized, delete the login profile after documenting the evidence.",
            "Enable MFA on the account if it was not already configured.",
        ],
        "automated_safe": False,
        "aws_command": "aws iam delete-login-profile --user-name <USERNAME>",
    },
    "UpdateLoginProfile": {
        "steps": [
            "Verify the password change was requested by the account owner.",
            "Check whether the update was performed from an expected IP address.",
            "If suspicious, force a password reset and review recent account activity.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },
    "DeleteAccessKey": {
        "steps": [
            "Confirm the deletion was part of an authorized key rotation.",
            "Verify no active workloads depended on the deleted key.",
            "If unauthorized, determine whether a replacement key was created.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },

    # -------------------------------------------------------------------
    # Privilege Modifications
    # -------------------------------------------------------------------
    "AttachUserPolicy": {
        "steps": [
            "Identify the policy that was attached and review its permissions.",
            "Verify the change was authorized and aligns with the user's job function.",
            "Check whether the policy grants AdministratorAccess or similar broad permissions.",
            "If unauthorized or overly permissive, detach the policy after approval.",
            "Audit all activity performed by the user since the policy was attached.",
        ],
        "automated_safe": False,
        "aws_command": "aws iam detach-user-policy --user-name <USERNAME> --policy-arn <POLICY_ARN>",
    },
    "PutUserPolicy": {
        "steps": [
            "Retrieve and inspect the inline policy document.",
            "Identify any Allow * or sensitive action permissions.",
            "Verify the change was authorized.",
            "If unauthorized, delete the inline policy after preserving evidence.",
        ],
        "automated_safe": False,
        "aws_command": "aws iam delete-user-policy --user-name <USERNAME> --policy-name <POLICY_NAME>",
    },
    "AttachRolePolicy": {
        "steps": [
            "Review the policy attached to the role.",
            "Verify the change was authorized and aligns with the role's intended purpose.",
            "Check whether the role is used by EC2 instances, Lambda functions, or other services.",
            "Detach the policy after authorization if it grants excessive permissions.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },
    "CreatePolicyVersion": {
        "steps": [
            "Compare the new policy version against the previous version.",
            "Look for newly added Allow statements and sensitive actions.",
            "Verify the change was authorized.",
            "If the new version is unauthorized, revert to the previous default version.",
        ],
        "automated_safe": False,
        "aws_command": "aws iam set-default-policy-version --policy-arn <POLICY_ARN> --version-id <PREVIOUS_VERSION>",
    },
    "AddUserToGroup": {
        "steps": [
            "Review the IAM group's policies to understand what permissions the user has gained.",
            "Verify the group membership change was authorized.",
            "If unauthorized, remove the user from the group.",
        ],
        "automated_safe": False,
        "aws_command": "aws iam remove-user-from-group --user-name <USERNAME> --group-name <GROUP_NAME>",
    },

    # -------------------------------------------------------------------
    # Network Security
    # -------------------------------------------------------------------
    "AuthorizeSecurityGroupIngress": {
        "steps": [
            "Identify the security group, protocol, port range, and source CIDR in the new rule.",
            "Verify the rule change was authorized by the resource owner.",
            "Check whether the rule exposes sensitive ports (22, 3389, 3306, etc.) to 0.0.0.0/0.",
            "If unauthorized or overly permissive, revoke the rule after approval.",
        ],
        "automated_safe": False,
        "aws_command": "aws ec2 revoke-security-group-ingress --group-id <SG_ID> --ip-permissions <RULES>",
    },

    # -------------------------------------------------------------------
    # Logging and Monitoring Tampering
    # -------------------------------------------------------------------
    "StopLogging": {
        "steps": [
            "Immediately determine who stopped logging and why.",
            "Re-enable CloudTrail logging as an emergency action.",
            "Review all CloudTrail events recorded before logging was stopped.",
            "Assess what activity may have occurred during the logging gap.",
            "Escalate to security leadership if the action was unauthorized.",
        ],
        "automated_safe": True,
        "aws_command": "aws cloudtrail start-logging --name <TRAIL_NAME>",
    },
    "DeleteTrail": {
        "steps": [
            "Determine who deleted the trail and from which IP address.",
            "Re-create the CloudTrail trail to restore logging.",
            "Investigate what activity occurred between trail deletion and restoration.",
            "Treat this as a potential security incident requiring escalation.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },
    "UpdateTrail": {
        "steps": [
            "Compare the updated trail configuration to the previous configuration.",
            "Verify that the log file location has not been redirected.",
            "Confirm the event selector scope was not narrowed.",
            "Revert unauthorized configuration changes after approval.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },

    # -------------------------------------------------------------------
    # S3 Security Modifications
    # -------------------------------------------------------------------
    "PutBucketPolicy": {
        "steps": [
            "Retrieve the current bucket policy and check for public access grants.",
            "Compare against the previous policy if available.",
            "Verify the change was authorized by the bucket owner.",
            "If unauthorized or exposes the bucket publicly, restore a secure policy.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },
    "DeleteBucketPolicy": {
        "steps": [
            "Identify who deleted the policy and whether it was intended.",
            "Determine whether the bucket is now accessible via its ACL defaults.",
            "Restore a suitable bucket policy after authorization.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },
    "PutBucketAcl": {
        "steps": [
            "Review the new ACL for AllUsers or AuthenticatedUsers grants.",
            "Verify the change was authorized.",
            "Remove public grants from the ACL if unauthorized.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },

    # -------------------------------------------------------------------
    # Authentication Failures
    # -------------------------------------------------------------------
    "ConsoleLogin": {
        "steps": [
            "Identify how many login failures occurred for this account.",
            "Check whether the source IP is expected or anomalous.",
            "Review whether the account has MFA enabled.",
            "If multiple failures are observed from an unexpected IP, consider "
            "temporarily disabling the account pending investigation.",
        ],
        "automated_safe": False,
        "aws_command": None,
    },
}

DEFAULT_STEPS = [
    "Identify the IAM principal that performed the action.",
    "Verify the source IP address and user agent.",
    "Confirm the activity was authorized with the resource owner.",
    "Review related CloudTrail events within the same session.",
    "Document your investigation findings.",
]


def get_recommendations(event_name: str) -> dict:
    """
    Return response steps and metadata for a given event name.

    Returns a dict with:
      - steps          : list of investigation and response steps
      - automated_safe : whether a safe automated action is available
      - aws_command    : example AWS CLI command if applicable
    """
    rec = RESPONSE_RECOMMENDATIONS.get(event_name)
    if rec:
        return rec
    return {
        "steps":          DEFAULT_STEPS,
        "automated_safe": False,
        "aws_command":    None,
    }
